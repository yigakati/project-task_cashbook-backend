import { workforceToday } from './workforce-access';
import { inject, injectable } from 'tsyringe';
import { PrismaClient, Prisma } from '@prisma/client';
import { randomUUID, createHash, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { config } from '../../config';
import sharp from 'sharp';
import { StorageService } from '../files/storage.service';
import { lockWorkspaceStorage, assertStorageAvailable } from '../storage/storage-quota.service';
import {
    AppError,
    AuthorizationError,
    ConflictError,
    NotFoundError,
} from '../../core/errors/AppError';
import { WorkspacePermission as P } from '../../core/types/workspace-permissions';
import {
    audit,
    authorize,
    checkVersion,
    digest,
    engagementAccess,
    json,
    newToken,
    notify,
    tokenHash,
} from './workforce-access';
import { buildSnapshot, DocumentSnapshot, renderWorkforcePdf } from './workforce-document';
import { DocumentInput, IssueInput, documentSchema, settingsSchema } from './workforce.dto';
import { logger } from '../../utils/logger';

// Purpose-separated encryption protects the preparation-only capability. Issued
// documents retain only its hash; rotating the server secret requires draining jobs.
const tokenKey = () =>
    createHash('sha256')
        .update(`workforce-document-token:v1:${config.JWT_REFRESH_SECRET}`)
        .digest();
function sealToken(value: string) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', tokenKey(), iv);
    return Buffer.concat([
        iv,
        cipher.update(value, 'utf8'),
        cipher.final(),
        cipher.getAuthTag(),
    ]).toString('base64');
}
function openToken(value: string) {
    const data = Buffer.from(value, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', tokenKey(), data.subarray(0, 12));
    decipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([decipher.update(data.subarray(12, -16)), decipher.final()]).toString(
        'utf8',
    );
}

type Db = PrismaClient | Prisma.TransactionClient;
const publicDocument = (d: {
    id: string;
    serial: string;
    kind: string;
    status: string;
    issuedAt: Date | null;
    pdfHash: string | null;
    snapshot: Prisma.JsonValue;
}) => {
    const s = d.snapshot as unknown as DocumentSnapshot;
    return {
        serial: d.serial,
        kind: d.kind,
        status: d.status,
        issuedAt: d.issuedAt,
        pdfHash: d.pdfHash,
        issuer: s.issuer.name,
        statement: `Issued by ${s.issuer.name}; record found. This does not independently verify the employer or the underlying claims.`,
    };
};

@injectable()
export class WorkforceDocumentsService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private storage: StorageService,
    ) {}

    private async source(
        db: Db,
        workspaceId: string,
        userId: string,
        input: DocumentInput,
        lock = false,
        reservationId?: string,
    ) {
        const engagement = await engagementAccess(
            db,
            workspaceId,
            userId,
            input.engagementId,
            P.ISSUE_WORKER_DOCUMENTS,
            lock,
        );
        const settings = await db.workforceSettings.findUnique({ where: { workspaceId } });
        if (!settings)
            throw new AppError(
                'Complete workforce issuer and retention settings first.',
                400,
                'WORKFORCE_SETTINGS_REQUIRED',
            );
        const { workspaceId: _settingsWorkspace, ...settingsInput } = settings;
        const parsed = settingsSchema.parse({
            ...settingsInput,
            retentionReviewAt: settings.retentionReviewAt.toISOString().slice(0, 10),
        });
        const signatory = parsed.signatories.find((s) => s.userId === userId);
        if (!signatory)
            throw new AuthorizationError(
                'An owner or administrator must assign you signatory authority before you can issue documents.',
            );
        if (engagement.worker.userId === userId)
            throw new AuthorizationError(
                'Another authorized signatory must issue your own document.',
            );
        const request = input.requestId
            ? await db.workerDocumentRequest.findFirst({
                  where: {
                      id: input.requestId,
                      workspaceId,
                      engagementId: input.engagementId,
                      kind: input.kind,
                      status: 'OPEN',
                  },
              })
            : null;
        if (input.requestId && !request) throw new NotFoundError('Open document request');
        if (
            input.requestedReason &&
            (!request?.note || !request.note.includes(input.requestedReason))
        )
            throw new AppError(
                'Record the worker’s explicit requested reason in the document request before including it.',
                400,
                'EXPLICIT_REQUEST_REQUIRED',
            );
        const snapshot = buildSnapshot(
            input,
            engagement,
            settings,
            signatory,
            !!request,
            await workforceToday(db, workspaceId),
        );
        const logo = await db.invoiceSettings.findUnique({
            where: { workspaceId },
            select: { logoKey: true },
        });
        if (input.replacesId) {
            const old = await db.workerDocument.findFirst({
                where: {
                    id: input.replacesId,
                    workspaceId,
                    engagementId: input.engagementId,
                    kind: input.kind,
                    status: { in: ['ISSUED', 'REVOKED'] },
                    OR: [
                        { replacement: null },
                        { replacement: { status: 'FAILED' } },
                        ...(reservationId ? [{ replacement: { id: reservationId } }] : []),
                    ],
                },
            });
            if (!old)
                throw new ConflictError(
                    'Select an existing document of the same type and engagement that has not already been replaced.',
                );
        }
        const original = input.originalAssetId
            ? await db.workerAsset.findFirst({
                  where: {
                      id: input.originalAssetId,
                      workspaceId,
                      workerId: engagement.workerId,
                      purpose: 'SERVICE_ORIGINAL',
                      scanStatus: 'CLEAN',
                  },
                  include: { attachment: true },
              })
            : null;
        if (input.originalAssetId && !original?.attachment)
            throw new NotFoundError('Reviewed service original');
        const sourceHash = digest({
            input,
            snapshot,
            originalHash: original?.sha256,
            workerVersion: engagement.worker.version,
            engagementVersion: engagement.version,
            settingsVersion: settings.version,
            logoKey: logo?.logoKey ?? null,
        });
        return { engagement, snapshot, sourceHash, logoKey: logo?.logoKey, original };
    }

    private async snapshotLogo(snapshot: DocumentSnapshot, logoKey?: string | null) {
        if (!logoKey) return snapshot;
        try {
            const bytes = await this.storage.getObjectBuffer(logoKey);
            const logo = await sharp(bytes, { limitInputPixels: 16000000 })
                .resize({ width: 300, height: 150, fit: 'inside', withoutEnlargement: true })
                .png()
                .toBuffer();
            return { ...snapshot, logoBase64: logo.toString('base64') };
        } catch {
            throw new AppError(
                'The business logo could not be read. Restore or remove it in invoice settings before reviewing the document.',
                409,
                'ISSUER_LOGO_UNAVAILABLE',
            );
        }
    }

    async preview(workspaceId: string, userId: string, input: DocumentInput) {
        const source = await this.source(this.prisma, workspaceId, userId, input);
        const snapshot = await this.snapshotLogo(source.snapshot, source.logoKey);
        return {
            snapshot,
            previewHash: digest({ sourceHash: source.sourceHash, snapshot }),
            sourceHash: source.sourceHash,
        };
    }

    async previewPdf(workspaceId: string, userId: string, input: DocumentInput) {
        const preview = await this.preview(workspaceId, userId, input);
        if (input.originalAssetId) {
            const source = await this.source(this.prisma, workspaceId, userId, input);
            if (source.original?.attachment?.mimeType !== 'application/pdf')
                throw new AppError(
                    'Download the original image to review it.',
                    400,
                    'REVIEW_ORIGINAL_IMAGE',
                );
            return this.storage.getObjectBuffer(source.original.attachment.s3Key);
        }
        return renderWorkforcePdf(
            preview.snapshot,
            'PREVIEW · NOT ISSUED',
            new Date().toISOString(),
        );
    }

    /** A durable reservation precedes rendering. A lease makes process crashes retryable. */
    async issue(workspaceId: string, userId: string, input: IssueInput) {
        const payloadHash = digest(input);
        await authorize(this.prisma, workspaceId, userId, P.ISSUE_WORKER_DOCUMENTS);
        const prior = await this.prisma.workforceOperation.findUnique({
            where: { workspaceId_requestId: { workspaceId, requestId: input.operationId } },
        });
        if (prior?.actorId === userId && (prior.result as { deleted?: boolean }).deleted)
            throw new ConflictError(
                'The original record was deleted after retention review. This request cannot be replayed.',
            );
        await engagementAccess(
            this.prisma,
            workspaceId,
            userId,
            input.engagementId,
            P.ISSUE_WORKER_DOCUMENTS,
        );
        let operation = await this.prisma.workforceOperation.findUnique({
            where: { workspaceId_requestId: { workspaceId, requestId: input.operationId } },
        });
        if (!operation) {
            const {
                operationId: _operationId,
                previewHash: _previewHash,
                ...documentInput
            } = input;
            const cleanInput = documentSchema.parse(documentInput);
            const preview = await this.preview(workspaceId, userId, cleanInput);
            if (preview.previewHash !== input.previewHash)
                throw new ConflictError(
                    'The reviewed document changed. Preview the current details before issuing.',
                );
            operation = await this.prisma.$transaction(async (tx) => {
                await authorize(tx, workspaceId, userId, P.ISSUE_WORKER_DOCUMENTS, true);
                const previous = await tx.workforceOperation.findUnique({
                    where: { workspaceId_requestId: { workspaceId, requestId: input.operationId } },
                });
                if (previous) return previous;
                const source = await this.source(tx, workspaceId, userId, cleanInput);
                if (source.sourceHash !== preview.sourceHash)
                    throw new ConflictError('Worker or issuer details changed. Preview again.');
                if (input.replacesId)
                    await tx.workerDocument.updateMany({
                        where: { replacesId: input.replacesId, status: 'FAILED' },
                        data: { replacesId: null },
                    });
                const id = randomUUID();
                const token = newToken();
                const doc = await tx.workerDocument.create({
                    data: {
                        id,
                        workspaceId,
                        engagementId: input.engagementId,
                        serial: `WF-${id.toUpperCase()}`,
                        kind: input.kind,
                        snapshot: json(preview.snapshot),
                        reviewedInput: json(cleanInput),
                        sourceHash: preview.sourceHash,
                        ruleVersion: preview.snapshot.ruleVersion,
                        templateVersion: `${input.template}:1`,
                        verificationHash: tokenHash(token),
                        verificationCipher: sealToken(token),
                        issuedById: userId,
                        replacesId: input.replacesId,
                    },
                });
                return tx.workforceOperation.create({
                    data: {
                        workspaceId,
                        actorId: userId,
                        requestId: input.operationId,
                        kind: 'ISSUE_DOCUMENT',
                        payloadHash,
                        result: { id: doc.id, serial: doc.serial, status: 'PREPARING' },
                    },
                });
            });
        }
        if (
            operation.actorId !== userId ||
            operation.payloadHash !== payloadHash ||
            operation.kind !== 'ISSUE_DOCUMENT'
        )
            throw new ConflictError('This request ID was already used with different content.');
        const result = operation.result as { id?: string; deleted?: boolean };
        if (result.deleted || !result.id)
            throw new ConflictError(
                'The original record was deleted after retention review. This request cannot be replayed.',
            );
        return this.prepareDocument(result.id);
    }

    async prepareDocument(id: string) {
        const leaseId = randomUUID();
        const claimed = await this.prisma.$transaction(async (tx) => {
            const probe = await tx.workerDocument.findUnique({ where: { id } });
            if (!probe) throw new NotFoundError('Document');
            await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${`workforce:${probe.workspaceId}`}, 0))`;
            const doc = await tx.workerDocument.findUniqueOrThrow({ where: { id } });
            if (doc.status !== 'PREPARING') return { doc, claimed: false };
            if (
                doc.leaseId &&
                doc.preparationStartedAt &&
                doc.preparationStartedAt.getTime() > Date.now() - 120000
            )
                return { doc, claimed: false };
            const updated = await tx.workerDocument.update({
                where: { id },
                data: { leaseId, preparationStartedAt: new Date(), failureCode: null },
            });
            return { doc: updated, claimed: true };
        });
        const resultFor = (doc: typeof claimed.doc) => ({
            id: doc.id,
            serial: doc.serial,
            status: doc.status,
            assetId: doc.assetId,
            pdfHash: doc.pdfHash,
            failureCode: doc.failureCode,
        });
        if (!claimed.claimed) {
            if (claimed.doc.status === 'FAILED')
                throw new ConflictError(
                    'The source or issuer authority changed. Prepare and review a new document.',
                );
            return resultFor(claimed.doc);
        }
        const doc = claimed.doc;
        const input = documentSchema.parse(doc.reviewedInput);
        const key = `attachments/workforce-${id}-${leaseId}.pdf`;
        let stored = false;
        let committed = false;
        try {
            const current = await this.source(
                this.prisma,
                doc.workspaceId,
                doc.issuedById,
                input,
                false,
                id,
            );
            if (current.sourceHash !== doc.sourceHash)
                throw new ConflictError('Source details changed. Preview a new document.');
            const issueTime = new Date();
            const buffer = current.original?.attachment
                ? await this.storage.getObjectBuffer(current.original.attachment.s3Key)
                : await renderWorkforcePdf(
                      doc.snapshot as unknown as DocumentSnapshot,
                      doc.serial,
                      issueTime.toISOString(),
                      openToken(doc.verificationCipher!),
                  );
            if (
                current.original &&
                createHash('sha256').update(buffer).digest('hex') !== current.original.sha256
            )
                throw new ConflictError('The preserved original failed its integrity check.');
            const pdfHash = createHash('sha256').update(buffer).digest('hex');
            const mimeType = current.original?.attachment?.mimeType || 'application/pdf';
            await this.storage.uploadBuffer(key, buffer, mimeType);
            stored = true;
            const result = await this.prisma.$transaction(
                async (tx) => {
                    const source = await this.source(
                        tx,
                        doc.workspaceId,
                        doc.issuedById,
                        input,
                        true,
                        id,
                    );
                    const currentDoc = await tx.workerDocument.findUniqueOrThrow({ where: { id } });
                    if (currentDoc.status !== 'PREPARING' || currentDoc.leaseId !== leaseId)
                        return resultFor(currentDoc);
                    if (source.sourceHash !== doc.sourceHash)
                        throw new ConflictError('Source details changed. Preview a new document.');
                    await lockWorkspaceStorage(tx, doc.workspaceId);
                    await assertStorageAvailable(tx, doc.workspaceId, buffer.length);
                    const asset = await tx.workerAsset.create({
                        data: {
                            workspaceId: doc.workspaceId,
                            workerId: source.engagement.workerId,
                            purpose: 'ISSUED_DOCUMENT',
                            scanStatus: 'CLEAN',
                            sha256: pdfHash,
                            attachment: {
                                create: {
                                    fileName:
                                        current.original?.attachment?.fileName ||
                                        `${doc.serial}.pdf`,
                                    fileSize: buffer.length,
                                    mimeType,
                                    uploadedById: doc.issuedById,
                                    s3Key: key,
                                },
                            },
                        },
                    });
                    const updated = await tx.workerDocument.update({
                        where: { id },
                        data: {
                            assetId: asset.id,
                            pdfHash,
                            issuedAt: issueTime,
                            status: 'ISSUED',
                            verificationCipher: null,
                            leaseId: null,
                        },
                    });
                    if (input.replacesId)
                        await tx.workerDocument.update({
                            where: { id: input.replacesId },
                            data: { status: 'SUPERSEDED', version: { increment: 1 } },
                        });
                    if (input.requestId)
                        await tx.workerDocumentRequest.update({
                            where: { id: input.requestId },
                            data: { status: 'RESOLVED', response: `Issued ${doc.serial}` },
                        });
                    const result = resultFor(updated);
                    await tx.workforceOperation.updateMany({
                        where: {
                            workspaceId: doc.workspaceId,
                            kind: 'ISSUE_DOCUMENT',
                            result: { path: ['id'], equals: id },
                        },
                        data: { result: json(result) },
                    });
                    await audit(tx, doc.workspaceId, doc.issuedById, id, 'DOCUMENT_ISSUED', {
                        serial: doc.serial,
                        pdfHash,
                        replacesId: input.replacesId,
                    });
                    await notify(
                        tx,
                        doc.workspaceId,
                        source.engagement.worker.userId,
                        id,
                        `document-issued:${id}`,
                        'A new work document is ready in your private library. Sharing is off until you choose to enable it.',
                    );
                    return result;
                },
                { timeout: 20000 },
            );
            committed = !!(await this.prisma.attachment.findFirst({
                where: { s3Key: key },
                select: { id: true },
            }));
            return result;
        } catch (error) {
            const permanent =
                error instanceof AppError && [400, 403, 404, 409].includes(error.statusCode);
            await this.prisma.workerDocument.updateMany({
                where: { id, status: 'PREPARING', leaseId },
                data: {
                    leaseId: null,
                    ...(permanent ? { status: 'FAILED', verificationCipher: null } : {}),
                    failureCode: permanent ? 'REVIEW_REQUIRED' : 'PREPARATION_RETRY',
                },
            });
            throw error;
        } finally {
            // After an ambiguous commit, only remove an object when SQL confirms
            // no attachment refers to it. Outages defer cleanup to the orphan job.
            if (stored && !committed) {
                const unreferenced = await this.prisma.attachment
                    .count({ where: { s3Key: key } })
                    .then((count) => count === 0)
                    .catch(() => false);
                if (unreferenced)
                    await this.storage
                        .deleteObject(key)
                        .catch(() => logger.error('Workforce object cleanup required', { key }));
            }
        }
    }

    async retry(workspaceId: string, userId: string, id: string) {
        const doc = await this.prisma.workerDocument.findFirst({
            where: { id, workspaceId, issuedById: userId },
        });
        if (!doc) throw new NotFoundError('Your document preparation');
        await engagementAccess(
            this.prisma,
            workspaceId,
            userId,
            doc.engagementId,
            P.ISSUE_WORKER_DOCUMENTS,
        );
        return this.prepareDocument(id);
    }

    async detail(workspaceId: string | null, userId: string, id: string) {
        const doc = await this.prisma.workerDocument.findFirst({
            where: {
                id,
                ...(workspaceId
                    ? { workspaceId }
                    : {
                          engagement: { worker: { userId } },
                          status: { in: ['ISSUED', 'REVOKED', 'SUPERSEDED'] },
                      }),
            },
            include: { engagement: { select: { workerId: true } } },
        });
        if (!doc) throw new NotFoundError('Document');
        if (workspaceId) await engagementAccess(this.prisma, workspaceId, userId, doc.engagementId);
        return {
            id: doc.id,
            serial: doc.serial,
            kind: doc.kind,
            status: doc.status,
            snapshot: doc.snapshot,
            pdfHash: doc.pdfHash,
            issuedAt: doc.issuedAt,
            assetId: doc.assetId,
            version: doc.version,
            replacesId: doc.replacesId,
        };
    }

    async revoke(workspaceId: string, userId: string, id: string, version: number, reason: string) {
        return this.prisma.$transaction(async (tx) => {
            const probe = await tx.workerDocument.findFirst({ where: { id, workspaceId } });
            if (!probe) throw new NotFoundError('Document');
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                probe.engagementId,
                P.REVOKE_WORKER_DOCUMENTS,
                true,
            );
            const doc = await tx.workerDocument.findUniqueOrThrow({ where: { id } });
            checkVersion(doc.version, version);
            if (doc.status !== 'ISSUED')
                throw new ConflictError('Only an issued document can be revoked.');
            await tx.workerDocument.update({
                where: { id },
                data: {
                    status: 'REVOKED',
                    privateReason: reason,
                    revokedAt: new Date(),
                    version: { increment: 1 },
                },
            });
            await tx.workerDocumentShare.updateMany({
                where: { documentId: id, revokedAt: null },
                data: { revokedAt: new Date() },
            });
            await audit(tx, workspaceId, userId, id, 'DOCUMENT_REVOKED');
            await notify(
                tx,
                workspaceId,
                e.worker.userId,
                id,
                `document-revoked:${id}`,
                'Your document’s validity changed. You can request a correction from your private work library.',
            );
            return { revoked: true };
        });
    }

    async notifications(userId: string, page: number, limit: number) {
        const where = { userId, type: 'WORKFORCE_UPDATED' as const };
        const [total, data] = await Promise.all([
            this.prisma.notification.count({ where }),
            this.prisma.notification.findMany({
                where,
                orderBy: { createdAt: 'desc' },
                skip: (page - 1) * limit,
                take: limit,
                select: { id: true, title: true, body: true, createdAt: true, isRead: true },
            }),
        ]);
        return { data, total, page, limit };
    }

    async history(userId: string, page: number, limit: number) {
        const where = { worker: { userId } };
        const [total, data] = await Promise.all([
            this.prisma.workerEngagement.count({ where }),
            this.prisma.workerEngagement.findMany({
                where,
                orderBy: { createdAt: 'desc' },
                skip: (page - 1) * limit,
                take: limit,
                select: {
                    id: true,
                    kind: true,
                    legalEmployer: true,
                    country: true,
                    region: true,
                    startDate: true,
                    endDate: true,
                    positions: {
                        select: { title: true, location: true, effectiveFrom: true },
                        orderBy: { effectiveFrom: 'asc' },
                    },
                    requests: {
                        select: {
                            id: true,
                            kind: true,
                            status: true,
                            response: true,
                            createdAt: true,
                            dueAt: true,
                        },
                    },
                    contracts: {
                        where: { revisions: { some: { status: { not: 'DRAFT' } } } },
                        select: {
                            id: true,
                            title: true,
                            revisions: {
                                where: { status: { not: 'DRAFT' } },
                                orderBy: { number: 'desc' },
                                select: {
                                    id: true,
                                    number: true,
                                    expiresOn: true,
                                    language: true,
                                    content: true,
                                    status: true,
                                    originalAssetId: true,
                                    issuedAt: true,
                                    contentHash: true,
                                    acknowledgement: {
                                        select: { decision: true, wording: true, createdAt: true },
                                    },
                                    evidence: {
                                        select: {
                                            assetId: true,
                                            signedOn: true,
                                            source: true,
                                            asset: { select: { sha256: true } },
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            }),
        ]);
        return { data, total, page, limit };
    }

    async library(userId: string, page: number, limit: number) {
        const where = {
            engagement: { worker: { userId } },
            status: { in: ['ISSUED', 'REVOKED', 'SUPERSEDED'] },
        };
        const [total, rows] = await Promise.all([
            this.prisma.workerDocument.count({ where }),
            this.prisma.workerDocument.findMany({
                where,
                orderBy: { issuedAt: 'desc' },
                skip: (page - 1) * limit,
                take: limit,
                include: {
                    shares: {
                        where: { userId },
                        select: { id: true, expiresAt: true, revokedAt: true },
                    },
                },
            }),
        ]);
        return {
            data: rows.map((d) => ({
                id: d.id,
                engagementId: d.engagementId,
                serial: d.serial,
                kind: d.kind,
                status: d.status,
                snapshot: d.snapshot,
                issuedAt: d.issuedAt,
                pdfHash: d.pdfHash,
                assetId: d.assetId,
                shares: d.shares,
            })),
            total,
            page,
            limit,
        };
    }

    async share(userId: string, documentId: string, days: number) {
        const token = newToken();
        return this.prisma.$transaction(async (tx) => {
            const target = await tx.workerDocument.findFirst({
                where: { id: documentId, engagement: { worker: { userId } } },
                select: { workspaceId: true },
            });
            if (!target) throw new NotFoundError('Shareable issued document');
            await tx.$queryRaw`SELECT id FROM workspaces WHERE id = ${target.workspaceId}::uuid FOR UPDATE`;
            await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${`workforce:${target.workspaceId}`}, 0))`;
            await tx.$queryRaw`SELECT id FROM worker_documents WHERE id = ${documentId}::uuid FOR UPDATE`;
            const doc = await tx.workerDocument.findFirst({
                where: { id: documentId, status: 'ISSUED', engagement: { worker: { userId } } },
            });
            if (!doc || !(doc.snapshot as unknown as DocumentSnapshot).shareable)
                throw new NotFoundError('Shareable issued document');
            const count = await tx.workerDocumentShare.count({
                where: { documentId, revokedAt: null, expiresAt: { gt: new Date() } },
            });
            if (count >= 20)
                throw new ConflictError(
                    'Revoke an existing share before creating another (20 active links per document).',
                );
            const share = await tx.workerDocumentShare.create({
                data: {
                    workspaceId: doc.workspaceId,
                    documentId,
                    userId,
                    tokenHash: tokenHash(token),
                    expiresAt: new Date(Date.now() + days * 86400000),
                },
            });
            await audit(tx, doc.workspaceId, userId, documentId, 'SHARE_CREATED');
            return { id: share.id, token, expiresAt: share.expiresAt };
        });
    }

    async unshare(userId: string, id: string) {
        const result = await this.prisma.workerDocumentShare.updateMany({
            where: { id, userId },
            data: { revokedAt: new Date() },
        });
        if (!result.count) throw new NotFoundError('Share');
        return { revoked: true };
    }

    async verify(token: string, sharing = false) {
        if (!sharing) {
            const doc = await this.prisma.workerDocument.findUnique({
                where: { verificationHash: tokenHash(token) },
            });
            if (!doc || !['ISSUED', 'REVOKED', 'SUPERSEDED'].includes(doc.status))
                throw new NotFoundError('Available record');
            return publicDocument(doc);
        }
        const grant = await this.prisma.workerDocumentShare.findUnique({
            where: { tokenHash: tokenHash(token) },
            include: {
                document: {
                    include: {
                        engagement: {
                            include: {
                                worker: {
                                    include: {
                                        user: { select: { isActive: true, deletedAt: true } },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        });
        if (
            !grant ||
            grant.revokedAt ||
            grant.expiresAt <= new Date() ||
            grant.document.status !== 'ISSUED' ||
            grant.document.engagement.worker.userId !== grant.userId ||
            !grant.document.engagement.worker.user?.isActive ||
            grant.document.engagement.worker.user.deletedAt
        )
            throw new NotFoundError('Available record');
        const s = grant.document.snapshot as unknown as DocumentSnapshot;
        if (!s.shareable) throw new NotFoundError('Available record');
        return {
            ...publicDocument(grant.document),
            recipient: s.recipient,
            title: s.title,
            paragraphs: s.paragraphs,
            signatory: s.signatory,
            expiresAt: grant.expiresAt,
        };
    }
}
