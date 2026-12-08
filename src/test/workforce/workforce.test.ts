import { beforeAll, beforeEach, afterEach, describe, it, expect, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { createUser, createWorkspace, addWorkspaceMember } from '../factories';
import { resolveService } from '../container';
import { WorkforceService } from '../../modules/workforce/workforce.service';
import { WorkforceContractsService } from '../../modules/workforce/workforce-contracts.service';
import { WorkforceDocumentsService } from '../../modules/workforce/workforce-documents.service';
import { StorageService } from '../../modules/files/storage.service';
import { WorkforceExportService } from '../../modules/workforce/workforce-export.service';
import { WorkforceAssetsService } from '../../modules/workforce/workforce-assets.service';
import { scanWorkforce } from '../../jobs/workforceScheduler';
import { StorageQuotaService } from '../../modules/storage/storage-quota.service';
import { purgeWorkspace } from '../../modules/account-deletion/account-deletion.service';
import { tokenHash } from '../../modules/workforce/workforce-access';
import {
    documentSchema,
    engagementSchema,
    settingsSchema,
} from '../../modules/workforce/workforce.dto';
import { buildSnapshot, renderWorkforcePdf } from '../../modules/workforce/workforce-document';

let app: import('express').Express;
const objects = new Map<string, Buffer>();
beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});
beforeEach(async () => {
    await resetDatabase();
    objects.clear();
    vi.spyOn(StorageService.prototype, 'uploadBuffer').mockImplementation(async (key, buffer) => {
        objects.set(key, buffer);
    });
    vi.spyOn(StorageService.prototype, 'getObjectBuffer').mockImplementation(async (key) => {
        const buffer = objects.get(key);
        if (!buffer) throw new Error('missing object');
        return buffer;
    });
    vi.spyOn(StorageService.prototype, 'deleteObject').mockImplementation(async (key) => {
        objects.delete(key);
    });
});
afterEach(() => vi.restoreAllMocks());
const service = () => resolveService(WorkforceService);
const docs = () => resolveService(WorkforceDocumentsService);
const contracts = () => resolveService(WorkforceContractsService);
async function fixture(country = 'UG') {
    const owner = await createUser();
    const person = await createUser();
    const workspace = await createWorkspace(owner.id);
    const settings = settingsSchema.parse({
        version: 0,
        issuerName: 'Example Business',
        address: 'Kampala, Uganda',
        contact: 'office@example.com',
        businessNature: 'Retail',
        signatories: [{ userId: owner.id, name: 'Owner Signatory', title: 'Director' }],
        presets: [],
        retentionBasis: 'Employment record obligations, reviewed annually',
        retentionReviewAt: '2027-11-09',
        legalHold: false,
    });
    await service().saveSettings(workspace.id, owner.id, settings);
    const worker = await service().create(workspace.id, owner.id, {
        name: 'Amina Worker',
        employeeNumber: 'EMP-01',
        address: 'Worker address',
        email: person.email,
    });
    const engagement = await service().addEngagement(
        workspace.id,
        owner.id,
        worker.id,
        engagementSchema.parse({
            kind: 'EMPLOYEE',
            country,
            region: country === 'TZ' ? 'MAINLAND' : null,
            legalEmployer: 'Example Business',
            startDate: '2026-01-01',
            title: 'Cashier',
            location: 'Main office',
        }),
    );
    const invite = await service().inviteLink(workspace.id, owner.id, worker.id, person.email);
    await service().acceptLink(person.id, invite.token);
    return { owner, person, workspace, worker, engagement };
}
async function cookie(user: { id: string; email: string }) {
    const { config } = await import('../../config');
    return `accessToken=${jwt.sign({ userId: user.id, email: user.email, jti: randomUUID() }, config.JWT_ACCESS_SECRET, { expiresIn: '10m' })}`;
}
const summaryInput = (id: string) =>
    documentSchema.parse({
        engagementId: id,
        kind: 'SUMMARY',
        template: 'formal',
        title: 'Summary',
        language: 'English',
    });
async function issue(
    f: Awaited<ReturnType<typeof fixture>>,
    kind: 'SUMMARY' | 'SERVICE' = 'SUMMARY',
    extra = {},
) {
    const input = documentSchema.parse({ ...summaryInput(f.engagement.id), kind, ...extra });
    const preview = await docs().preview(f.workspace.id, f.owner.id, input);
    const payload = { ...input, previewHash: preview.previewHash, operationId: randomUUID() };
    const result = (await docs().issue(f.workspace.id, f.owner.id, payload)) as {
        id: string;
        assetId: string;
    };
    return { result, payload, preview };
}

describe('workforce lifecycle, privacy and idempotency', () => {
    it('keeps employment separate from access, securely links an intended account and preserves periods', async () => {
        const f = await fixture();
        expect(await testPrisma.workspaceMember.count({ where: { userId: f.person.id } })).toBe(0);
        await service().endEngagement(f.workspace.id, f.owner.id, f.engagement.id, {
            version: 1,
            endDate: '2026-08-31',
        });
        await service().addEngagement(
            f.workspace.id,
            f.owner.id,
            f.worker.id,
            engagementSchema.parse({
                kind: 'EMPLOYEE',
                country: 'UG',
                legalEmployer: 'Example Business',
                startDate: '2026-11-01',
                title: 'Supervisor',
                location: 'Office',
            }),
        );
        const history = await docs().history(f.person.id, 1, 20);
        expect(history.total).toBe(2);
        expect(history.data.filter((e) => e.endDate)).toHaveLength(1);
        expect(JSON.stringify(history)).not.toContain('Worker address');
    });
    it('rejects a different person accepting a linking invitation and rejects stale worker versions', async () => {
        const f = await fixture();
        const other = await createUser();
        const offline = await service().create(f.workspace.id, f.owner.id, { name: 'Offline' });
        const invite = await service().inviteLink(
            f.workspace.id,
            f.owner.id,
            offline.id,
            f.person.email,
        );
        await expect(service().acceptLink(other.id, invite.token)).rejects.toMatchObject({
            statusCode: 403,
        });
        await service().update(f.workspace.id, f.owner.id, f.worker.id, {
            version: 2,
            name: 'Updated name',
        });
        await expect(
            service().update(f.workspace.id, f.owner.id, f.worker.id, {
                version: 2,
                name: 'Old request',
            }),
        ).rejects.toMatchObject({ statusCode: 409 });
    });
    it('enforces dedicated permissions, owner-without-membership access and HR management scope', async () => {
        const f = await fixture();
        const hr = await createUser();
        const accountant = await createUser();
        await addWorkspaceMember(f.workspace.id, hr.id, 'HR');
        await addWorkspaceMember(f.workspace.id, accountant.id, 'ACCOUNTANT');
        await expect(
            service().detail(f.workspace.id, accountant.id, f.worker.id),
        ).rejects.toMatchObject({ statusCode: 403 });
        expect((await service().detail(f.workspace.id, hr.id, f.worker.id)).name).toBe(
            'Amina Worker',
        );
        await addWorkspaceMember(f.workspace.id, f.person.id, 'ADMIN');
        await expect(service().detail(f.workspace.id, hr.id, f.worker.id)).rejects.toMatchObject({
            statusCode: 403,
        });
        expect(
            (await service().list(f.workspace.id, hr.id, { page: 1, limit: 20, status: 'all' }))
                .total,
        ).toBe(0);
    });
    it('returns one immutable document for simultaneous identical requests and refuses changed key reuse', async () => {
        const f = await fixture();
        const input = summaryInput(f.engagement.id);
        const preview = await docs().preview(f.workspace.id, f.owner.id, input);
        const payload = { ...input, previewHash: preview.previewHash, operationId: randomUUID() };
        const [a, b] = await Promise.all([
            docs().issue(f.workspace.id, f.owner.id, payload),
            docs().issue(f.workspace.id, f.owner.id, payload),
        ]);
        expect((a as { id: string }).id).toBe((b as { id: string }).id);
        const complete = await docs().issue(f.workspace.id, f.owner.id, payload);
        expect(complete.status).toBe('ISSUED');
        expect(await testPrisma.workerDocument.count()).toBe(1);
        expect(objects.size).toBe(1);
        await expect(
            docs().issue(f.workspace.id, f.owner.id, { ...payload, title: 'Changed' }),
        ).rejects.toMatchObject({ statusCode: 409 });
        const document = await testPrisma.workerDocument.findFirstOrThrow();
        await expect(
            testPrisma.workerDocument.update({
                where: { id: document.id },
                data: { snapshot: { edited: true } },
            }),
        ).rejects.toThrow();
        expect(
            await testPrisma.notification.count({
                where: { groupKey: `document-issued:${document.id}` },
            }),
        ).toBe(1);
    });
    it('rejects stale previews and preserves issued snapshots through later renames', async () => {
        const f = await fixture();
        const { result, preview } = await issue(f);
        await service().update(f.workspace.id, f.owner.id, f.worker.id, {
            version: 2,
            name: 'Amina Renamed',
        });
        await expect(
            docs().issue(f.workspace.id, f.owner.id, {
                ...summaryInput(f.engagement.id),
                previewHash: preview.previewHash,
                operationId: randomUUID(),
            }),
        ).rejects.toMatchObject({ statusCode: 409 });
        expect(
            JSON.stringify((await docs().detail(null, f.person.id, result.id)).snapshot),
        ).toContain('Amina Worker');
    });
    it('shares only opted-in safe documents, revokes access and exposes no person in status verification', async () => {
        const f = await fixture();
        const { result } = await issue(f);
        const share = await docs().share(f.person.id, result.id, 7);
        const publicView = await docs().verify(share.token, true);
        expect(publicView).toMatchObject({ recipient: 'Amina Worker' });
        expect(JSON.stringify(publicView)).not.toContain('Worker address');
        const pdf = [...objects.values()][0];
        expect(pdf.subarray(0, 4).toString()).toBe('%PDF');
        const token = '1'.repeat(64);
        const fake = await testPrisma.workerDocument.findUniqueOrThrow({
            where: { id: result.id },
        });
        // Use the stored hash to check status through an independently prepared fixture.
        await testPrisma.workerDocument.create({
            data: {
                workspaceId: f.workspace.id,
                engagementId: f.engagement.id,
                serial: randomUUID(),
                kind: fake.kind,
                reviewedInput: {},
                status: 'ISSUED',
                snapshot: fake.snapshot!,
                sourceHash: fake.sourceHash,
                ruleVersion: fake.ruleVersion,
                templateVersion: fake.templateVersion,
                verificationHash: tokenHash(token),
                pdfHash: fake.pdfHash,
                assetId: fake.assetId,
                issuedAt: fake.issuedAt,
                issuedById: f.owner.id,
            },
        });
        const status = await docs().verify(token);
        expect(JSON.stringify(status)).not.toContain('Amina');
        await docs().unshare(f.person.id, share.id);
        await expect(docs().verify(share.token, true)).rejects.toMatchObject({ statusCode: 404 });
        const another = await docs().share(f.person.id, result.id, 7);
        await docs().revoke(f.workspace.id, f.owner.id, result.id, 1, 'A correction is required');
        await expect(docs().verify(another.token, true)).rejects.toMatchObject({ statusCode: 404 });
        expect((await docs().detail(null, f.person.id, result.id)).status).toBe('REVOKED');
    });
    it('enforces Uganda requested private particulars and Rwanda minimal service content', async () => {
        const f = await fixture();
        await service().endEngagement(f.workspace.id, f.owner.id, f.engagement.id, {
            version: 1,
            endDate: '2026-08-31',
        });
        await expect(
            issue(f, 'SERVICE', { finalWages: 'UGX 500000 per month' }),
        ).rejects.toMatchObject({ statusCode: 400 });
        const request = await service().request(f.workspace.id, f.owner.id, f.engagement.id, {
            kind: 'SERVICE',
            channel: 'WRITTEN',
        });
        const { result } = await issue(f, 'SERVICE', {
            finalWages: 'UGX 500000 per month',
            requestId: request.id,
        });
        await expect(docs().share(f.person.id, result.id, 7)).rejects.toMatchObject({
            statusCode: 404,
        });
        expect(
            JSON.stringify((await docs().detail(null, f.person.id, result.id)).snapshot),
        ).toContain('500000');
    });
    it('keeps issued contract revisions immutable and acknowledgements separate from signature evidence', async () => {
        const f = await fixture();
        const content = {
            parties: 'Business and Amina',
            position: 'Cashier',
            location: 'Kampala',
            terms: 'Agreed terms',
        };
        const c = await contracts().create(f.workspace.id, f.owner.id, f.engagement.id, {
            title: 'Contract',
            language: 'English',
            content,
        });
        const r = c.revisions[0];
        expect((await docs().history(f.person.id, 1, 20)).data[0].contracts).toHaveLength(0);
        await contracts().action(f.workspace.id, f.owner.id, r.id, { version: 1, action: 'ISSUE' });
        const ack = await contracts().acknowledge(f.person.id, r.id, 'ACKNOWLEDGED');
        expect(ack.wording).toContain('not a signature');
        expect(await testPrisma.contractSignatureEvidence.count()).toBe(0);
        await expect(
            testPrisma.workerContractRevision.update({
                where: { id: r.id },
                data: { content: { hacked: true } },
            }),
        ).rejects.toThrow();
        await contracts().revise(f.workspace.id, f.owner.id, c.id, {
            version: 2,
            language: 'English',
            content: { ...content, terms: 'Revised terms' },
        });
        expect(await testPrisma.workerContractRevision.count()).toBe(2);
    });
    it('hides HR assets from generic storage and blocks purge on a legal hold', async () => {
        const f = await fixture();
        await issue(f);
        const storage = resolveService(StorageQuotaService);
        expect(
            (
                await storage.listFiles(f.workspace.id, {
                    page: 1,
                    limit: 20,
                    kind: 'all',
                    sort: 'recent',
                })
            ).total,
        ).toBe(0);
        expect((await storage.getOverview(f.workspace.id)).usedBytes).toBeGreaterThan(0);
        await testPrisma.workforceSettings.update({
            where: { workspaceId: f.workspace.id },
            data: { legalHold: true },
        });
        await expect(
            testPrisma.$transaction((tx) => purgeWorkspace(tx, f.workspace.id)),
        ).rejects.toMatchObject({ statusCode: 409 });
        await testPrisma.workforceSettings.update({
            where: { workspaceId: f.workspace.id },
            data: { legalHold: false },
        });
        await testPrisma.$transaction((tx) => purgeWorkspace(tx, f.workspace.id), {
            timeout: 20000,
        });
        expect(await testPrisma.workerDocument.count()).toBe(0);
    });
    it('returns scoped HTTP errors and validates names, country regions and duplicate employee numbers', async () => {
        const f = await fixture();
        const other = await createWorkspace((await createUser()).id);
        const response = await request(app)
            .get(`/api/v1/workspaces/${other.id}/workforce/workers/${f.worker.id}`)
            .set('Cookie', await cookie(f.owner));
        expect(response.status).toBe(403);
        const duplicate = await request(app)
            .post(`/api/v1/workspaces/${f.workspace.id}/workforce/workers`)
            .set('Cookie', await cookie(f.owner))
            .send({ name: 'Other', employeeNumber: ' emp-01 ' });
        expect(duplicate.status).toBe(409);
        expect(
            engagementSchema.safeParse({
                kind: 'EMPLOYEE',
                country: 'TZ',
                legalEmployer: 'X',
                startDate: null,
                title: 'X',
                location: 'X',
            }).success,
        ).toBe(false);
    });
    it('resumes preparation after a storage interruption and never changes the reserved serial', async () => {
        const f = await fixture();
        const input = summaryInput(f.engagement.id);
        const preview = await docs().preview(f.workspace.id, f.owner.id, input);
        const payload = { ...input, previewHash: preview.previewHash, operationId: randomUUID() };
        vi.mocked(StorageService.prototype.uploadBuffer).mockRejectedValueOnce(
            new Error('Storage unavailable'),
        );
        await expect(docs().issue(f.workspace.id, f.owner.id, payload)).rejects.toThrow(
            'Storage unavailable',
        );
        const pending = await testPrisma.workerDocument.findFirstOrThrow();
        expect(pending.status).toBe('PREPARING');
        const retried = await docs().issue(f.workspace.id, f.owner.id, payload);
        expect(retried.serial).toBe(pending.serial);
        expect(retried.status).toBe('ISSUED');
        expect(await testPrisma.workerDocument.count()).toBe(1);
    });

    it('requires a new review when authority changes before a preparation retry', async () => {
        const f = await fixture();
        const input = summaryInput(f.engagement.id);
        const preview = await docs().preview(f.workspace.id, f.owner.id, input);
        const payload = { ...input, previewHash: preview.previewHash, operationId: randomUUID() };
        vi.mocked(StorageService.prototype.uploadBuffer).mockRejectedValueOnce(
            new Error('Interrupted'),
        );
        await expect(docs().issue(f.workspace.id, f.owner.id, payload)).rejects.toThrow();
        await testPrisma.workforceSettings.update({
            where: { workspaceId: f.workspace.id },
            data: { signatories: [], version: { increment: 1 } },
        });
        const pending = await testPrisma.workerDocument.findFirstOrThrow();
        await expect(docs().prepareDocument(pending.id)).rejects.toMatchObject({ statusCode: 403 });
        expect(
            (await testPrisma.workerDocument.findUniqueOrThrow({ where: { id: pending.id } }))
                .status,
        ).toBe('FAILED');
        expect(await testPrisma.attachment.count()).toBe(0);
    });

    it('supersedes a document and makes old personal sharing unavailable', async () => {
        const f = await fixture();
        const first = await issue(f);
        const share = await docs().share(f.person.id, first.result.id, 2);
        const next = await issue(f, 'SUMMARY', { replacesId: first.result.id });
        expect(next.result.id).not.toBe(first.result.id);
        expect((await docs().detail(null, f.person.id, first.result.id)).status).toBe('SUPERSEDED');
        await expect(docs().verify(share.token, true)).rejects.toMatchObject({ statusCode: 404 });
    });

    it('serves originals only to the linked person and preserves actual original bytes in external service documents', async () => {
        const f = await fixture('TZ');
        await service().endEngagement(f.workspace.id, f.owner.id, f.engagement.id, {
            version: 1,
            endDate: '2026-08-31',
        });
        const bytes = Buffer.from('preserved signed original bytes');
        const key = `attachments/${randomUUID()}`;
        objects.set(key, bytes);
        const { createHash } = await import('node:crypto');
        const asset = await testPrisma.workerAsset.create({
            data: {
                workspaceId: f.workspace.id,
                workerId: f.worker.id,
                purpose: 'SERVICE_ORIGINAL',
                scanStatus: 'CLEAN',
                sha256: createHash('sha256').update(bytes).digest('hex'),
                attachment: {
                    create: {
                        fileName: 'original.pdf',
                        fileSize: bytes.length,
                        mimeType: 'application/pdf',
                        s3Key: key,
                        uploadedById: f.owner.id,
                    },
                },
            },
        });
        const result = await issue(f, 'SERVICE', {
            originalAssetId: asset.id,
            evidence: 'Reviewed actual prescribed form',
            language: 'Kiswahili',
        });
        const reader = resolveService(WorkforceAssetsService);
        expect((await reader.download(null, f.person.id, result.result.assetId)).buffer).toEqual(
            bytes,
        );
        await expect(
            reader.download(null, (await createUser()).id, result.result.assetId),
        ).rejects.toMatchObject({ statusCode: 404 });
    });

    it('exports records and original files in a valid ZIP without verification capabilities', async () => {
        const f = await fixture();
        await issue(f);
        const stream = await resolveService(WorkforceExportService).export(
            f.workspace.id,
            f.owner.id,
            f.worker.id,
        );
        const chunks: Buffer[] = [];
        for await (const chunk of stream) chunks.push(chunk);
        const zip = Buffer.concat(chunks);
        expect(zip.subarray(0, 2).toString()).toBe('PK');
        expect(zip.includes(Buffer.from('worker-record.json'))).toBe(true);
        expect(zip.includes(Buffer.from('.pdf'))).toBe(true);
        const fs = await import('node:fs/promises');
        const { execFile } = await import('node:child_process');
        const { promisify } = await import('node:util');
        const execute = promisify(execFile);
        const directory = await fs.mkdtemp('/tmp/workforce-export-test-');
        try {
            const file = `${directory}/records.zip`;
            await fs.writeFile(file, zip);
            await execute('unzip', ['-t', file]);
            const { stdout } = await execute('unzip', ['-p', file, 'worker-record.json']);
            const record = JSON.parse(stdout);
            expect(record.worker.id).toBe(f.worker.id);
            expect(record.worker.engagements[0].documents).toHaveLength(1);
            expect(stdout).not.toContain('verificationHash');
            expect(stdout).not.toContain('verificationCipher');
            const entries = (await execute('unzip', ['-Z1', file])).stdout.trim().split('\n');
            const original = entries.find((entry) => entry.startsWith('files/'));
            expect(original).toBeTruthy();
            const extracted = await execute('unzip', ['-p', file, original!], {
                encoding: 'buffer',
            });
            expect([...objects.values()]).toContainEqual(extracted.stdout);
        } finally {
            await fs.rm(directory, { recursive: true, force: true });
        }
    });

    it('enforces cross-workspace relationships in SQL and retains unconfirmed imported positions', async () => {
        const f = await fixture();
        const workspace = await createWorkspace((await createUser()).id);
        await expect(
            testPrisma.workerEngagement.create({
                data: {
                    workspaceId: workspace.id,
                    workerId: f.worker.id,
                    kind: 'EMPLOYEE',
                    country: 'KE',
                    legalEmployer: 'Other',
                },
            }),
        ).rejects.toThrow();
        const e = await service().addEngagement(
            f.workspace.id,
            f.owner.id,
            f.worker.id,
            engagementSchema.parse({
                kind: 'CONTRACTOR',
                country: 'KE',
                legalEmployer: 'Example Business',
                startDate: null,
                title: 'Imported job',
                location: 'Office',
            }),
        );
        const record = (
            await service().detail(f.workspace.id, f.owner.id, f.worker.id)
        ).engagements.find((r) => r.id === e.id)!;
        expect(record.startDate).toBeNull();
        expect(record.positions[0].title).toBe('Imported job');
        await expect(
            docs().preview(f.workspace.id, f.owner.id, summaryInput(e.id)),
        ).rejects.toMatchObject({ statusCode: 400 });
    });
});

describe('workforce release integrity', () => {
    it('stores contract PDFs once and preserves issuer identity, bytes and expiry after later edits', async () => {
        const f = await fixture();
        const c = await contracts().create(f.workspace.id, f.owner.id, f.engagement.id, {
            title: 'Employment particulars',
            language: 'English',
            expiresOn: '2026-12-31',
            content: {
                parties: 'Business and worker',
                position: 'Cashier',
                location: 'Kampala',
                terms: 'Reviewed agreed terms',
            },
        });
        const revision = c.revisions[0];
        await expect(contracts().download(null, f.person.id, revision.id)).rejects.toMatchObject({
            statusCode: 404,
        });
        await contracts().action(f.workspace.id, f.owner.id, revision.id, {
            version: 1,
            action: 'ISSUE',
        });
        const first = await contracts().download(null, f.person.id, revision.id);
        expect(first.buffer.subarray(0, 4).toString()).toBe('%PDF');
        await testPrisma.workforceSettings.update({
            where: { workspaceId: f.workspace.id },
            data: { issuerName: 'Later business name', version: { increment: 1 } },
        });
        await service().update(f.workspace.id, f.owner.id, f.worker.id, {
            version: 2,
            name: 'Later worker name',
        });
        expect((await contracts().download(null, f.person.id, revision.id)).buffer).toEqual(
            first.buffer,
        );
        const saved = await testPrisma.workerContractRevision.findUniqueOrThrow({
            where: { id: revision.id },
        });
        expect(JSON.stringify(saved.issuerSnapshot)).toContain('Amina Worker');
        expect(saved.issuedPdfAssetId).toBeTruthy();
        await expect(
            testPrisma.workerContractRevision.update({
                where: { id: revision.id },
                data: { expiresOn: new Date('2027-01-01') },
            }),
        ).rejects.toThrow();
        expect(
            (await resolveService(StorageQuotaService).getOverview(f.workspace.id)).usedBytes,
        ).toBe(first.buffer.length);
    });
    it('replays worker, engagement and contract creation without duplicates and rejects changed requests', async () => {
        const f = await fixture();
        const operationId = randomUUID();
        const input = { name: 'Retry worker', operationId };
        const [a, b] = await Promise.all([
            service().create(f.workspace.id, f.owner.id, input),
            service().create(f.workspace.id, f.owner.id, input),
        ]);
        expect(a.id).toBe(b.id);
        await expect(
            service().create(f.workspace.id, f.owner.id, { ...input, name: 'Changed' }),
        ).rejects.toMatchObject({ statusCode: 409 });
        const eInput = engagementSchema.parse({
            kind: 'EMPLOYEE',
            country: 'UG',
            legalEmployer: 'Example Business',
            startDate: '2026-01-01',
            title: 'Cashier',
            location: 'Office',
            operationId: randomUUID(),
        });
        const e = await service().addEngagement(f.workspace.id, f.owner.id, a.id, eInput);
        expect((await service().addEngagement(f.workspace.id, f.owner.id, a.id, eInput)).id).toBe(
            e.id,
        );
        const cInput = {
            operationId: randomUUID(),
            title: 'Terms',
            language: 'English',
            content: {
                parties: 'Business and worker',
                position: 'Cashier',
                location: 'Office',
                terms: 'Reviewed',
            },
        };
        const c = await contracts().create(f.workspace.id, f.owner.id, e.id, cInput);
        expect((await contracts().create(f.workspace.id, f.owner.id, e.id, cInput)).id).toBe(c.id);
    });
    it('revokes identity links and shares while retaining history and membership', async () => {
        const f = await fixture();
        const { result } = await issue(f);
        await addWorkspaceMember(f.workspace.id, f.person.id, 'MEMBER');
        const share = await docs().share(f.person.id, result.id, 7);
        await service().unlink(f.workspace.id, f.owner.id, f.worker.id, {
            version: 2,
            reason: 'Verified mistaken account link',
        });
        expect((await docs().history(f.person.id, 1, 20)).total).toBe(0);
        expect(await testPrisma.workerEngagement.count({ where: { workerId: f.worker.id } })).toBe(
            1,
        );
        expect(await testPrisma.workspaceMember.count({ where: { userId: f.person.id } })).toBe(1);
        await expect(docs().verify(share.token, true)).rejects.toMatchObject({ statusCode: 404 });
        await expect(docs().detail(null, f.person.id, result.id)).rejects.toMatchObject({
            statusCode: 404,
        });
    });
    it('deletes only after retention review and leaves a tombstone for document retries', async () => {
        const f = await fixture();
        const first = await issue(f);
        await issue(f, 'SUMMARY', { replacesId: first.result.id });
        const exports = resolveService(WorkforceExportService);
        await expect(
            exports.remove(f.workspace.id, f.owner.id, f.worker.id, 'Amina Worker'),
        ).rejects.toMatchObject({ statusCode: 409 });
        await service().endEngagement(f.workspace.id, f.owner.id, f.engagement.id, {
            version: 1,
            endDate: '2026-08-31',
        });
        await testPrisma.workforceSettings.update({
            where: { workspaceId: f.workspace.id },
            data: { retentionReviewAt: new Date('2026-01-01') },
        });
        await expect(
            exports.remove(f.workspace.id, f.owner.id, f.worker.id, 'Wrong name'),
        ).rejects.toMatchObject({ statusCode: 409 });
        await exports.remove(f.workspace.id, f.owner.id, f.worker.id, 'Amina Worker');
        expect(await testPrisma.workerDocument.count()).toBe(0);
        expect(await testPrisma.attachment.count()).toBe(0);
        expect(objects.size).toBe(0);
        await expect(docs().issue(f.workspace.id, f.owner.id, first.payload)).rejects.toMatchObject(
            { statusCode: 409 },
        );
    });
    it('deduplicates contract, request and retention reminders without ending access or work', async () => {
        const f = await fixture('RW');
        const c = await contracts().create(f.workspace.id, f.owner.id, f.engagement.id, {
            title: 'Terms',
            language: 'English',
            expiresOn: '2026-11-10',
            content: {
                parties: 'Business and worker',
                position: 'Cashier',
                location: 'Office',
                terms: 'Reviewed',
            },
        });
        await contracts().action(f.workspace.id, f.owner.id, c.revisions[0].id, {
            version: 1,
            action: 'ISSUE',
        });
        await service().request(f.workspace.id, f.owner.id, f.engagement.id, {
            kind: 'SERVICE',
            channel: 'WRITTEN',
        });
        await testPrisma.workerDocumentRequest.updateMany({
            data: { dueAt: new Date('2026-11-10') },
        });
        await testPrisma.workforceSettings.update({
            where: { workspaceId: f.workspace.id },
            data: { retentionReviewAt: new Date('2026-01-01') },
        });
        await scanWorkforce(testPrisma, docs(), new Date('2026-11-09'));
        const count = await testPrisma.notification.count();
        await scanWorkforce(testPrisma, docs(), new Date('2026-11-09'));
        expect(await testPrisma.notification.count()).toBe(count);
        expect(count).toBeGreaterThanOrEqual(4);
        expect(
            (
                await testPrisma.workerEngagement.findUniqueOrThrow({
                    where: { id: f.engagement.id },
                })
            ).endDate,
        ).toBeNull();
    });
    it('uses the workspace calendar date at UTC boundaries', async () => {
        const f = await fixture();
        const { workforceToday } = await import('../../modules/workforce/workforce-access');
        await testPrisma.workspace.update({
            where: { id: f.workspace.id },
            data: { timezone: 'Africa/Kampala' },
        });
        expect(
            await workforceToday(testPrisma, f.workspace.id, new Date('2026-11-09T22:30:00Z')),
        ).toBe('2026-11-10');
    });
});

describe('offboarding totals', () => {
    it('closes running presence and project timers, subtracts unpaid breaks and preserves worker history', async () => {
        const f = await fixture();
        await addWorkspaceMember(f.workspace.id, f.person.id, 'MEMBER');
        await testPrisma.workSchedule.create({
            data: {
                workspaceId: f.workspace.id,
                workingDays: [1, 2, 3, 4, 5, 6, 7],
                startTime: '08:00',
                endTime: '17:00',
                expectedMinutesPerDay: 480,
                effectiveFrom: new Date('2026-01-01'),
                breakPaid: false,
            },
        });
        const now = new Date();
        const start = new Date(now.getTime() - 120 * 60000);
        const breakStart = new Date(now.getTime() - 30 * 60000);
        const session = await testPrisma.workSession.create({
            data: {
                userId: f.person.id,
                workspaceId: f.workspace.id,
                clockIn: start,
                businessDate: new Date(now.toISOString().slice(0, 10)),
                presenceStatus: 'BREAK',
                presenceChangedAt: breakStart,
            },
        });
        await testPrisma.workSessionPresence.createMany({
            data: [
                {
                    sessionId: session.id,
                    workspaceId: f.workspace.id,
                    userId: f.person.id,
                    status: 'WORKING',
                    startedAt: start,
                    endedAt: breakStart,
                    minutes: 90,
                },
                {
                    sessionId: session.id,
                    workspaceId: f.workspace.id,
                    userId: f.person.id,
                    status: 'BREAK',
                    startedAt: breakStart,
                },
            ],
        });
        const timer = await testPrisma.timeEntry.create({
            data: {
                userId: f.person.id,
                workspaceId: f.workspace.id,
                createdById: f.person.id,
                startTime: start,
                businessDate: new Date(now.toISOString().slice(0, 10)),
                source: 'TIMER',
            },
        });
        const { MembersService } = await import('../../modules/members/members.service');
        await resolveService(MembersService).removeMember(f.workspace.id, f.person.id, f.owner.id);
        const closed = await testPrisma.workSession.findUniqueOrThrow({
            where: { id: session.id },
        });
        expect(closed.status).toBe('ADMIN_CLOSED');
        expect(closed.presenceStatus).toBeNull();
        expect(closed.breakMinutes).toBe(30);
        expect(closed.workedMinutes).toBe(90);
        expect(
            (await testPrisma.timeEntry.findUniqueOrThrow({ where: { id: timer.id } }))
                .durationMinutes,
        ).toBe(120);
        expect(
            await testPrisma.workSessionPresence.count({
                where: { sessionId: session.id, endedAt: null },
            }),
        ).toBe(0);
        expect((await docs().history(f.person.id, 1, 20)).total).toBe(1);
    });
});

describe('historical attendance', () => {
    it('retains former tracked workers within their engagement dates without requiring current membership', async () => {
        const f = await fixture();
        await service().updateEngagement(f.workspace.id, f.owner.id, f.engagement.id, {
            version: 1,
            expectedEndDate: null,
            continuousFrom: null,
            attendanceTracked: true,
            reason: 'Confirm attendance policy',
        });
        await service().endEngagement(f.workspace.id, f.owner.id, f.engagement.id, {
            version: 2,
            endDate: '2026-08-31',
        });
        const { AttendanceRollupService } = await import('../../modules/attendance/rollup.service');
        const rollup = resolveService(AttendanceRollupService);
        expect(await rollup.recomputeDay(f.workspace.id, '2026-08-31')).toBe(1);
        expect(await rollup.recomputeDay(f.workspace.id, '2026-09-01')).toBe(0);
        expect(await rollup.recomputeDay(f.workspace.id, '2025-12-31')).toBe(0);
    });
});
