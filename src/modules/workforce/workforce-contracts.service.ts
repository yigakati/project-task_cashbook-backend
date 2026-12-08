import { inject, injectable } from 'tsyringe';
import { PrismaClient } from '@prisma/client';
import { z } from 'zod';
import { ConflictError, NotFoundError } from '../../core/errors/AppError';
import { WorkspacePermission as P } from '../../core/types/workspace-permissions';
import {
    replayOperation,
    recordOperation,
    engagementAccess,
    workerAccess,
    checkVersion,
    audit,
    digest,
    json,
    notify,
    workforceToday,
} from './workforce-access';
import * as dto from './workforce.dto';
import { renderWorkforcePdf, DocumentSnapshot } from './workforce-document';
import { StorageService } from '../files/storage.service';
import sharp from 'sharp';
import { randomUUID, createHash } from 'node:crypto';
import { lockWorkspaceStorage, assertStorageAvailable } from '../storage/storage-quota.service';
import { logger } from '../../utils/logger';

@injectable()
export class WorkforceContractsService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private storage: StorageService,
    ) {}

    async list(workspaceId: string, userId: string, workerId: string) {
        await workerAccess(this.prisma, workspaceId, userId, workerId, P.VIEW_WORKER_CONTRACTS);
        return this.prisma.workerContract.findMany({
            where: { workspaceId, engagement: { workerId } },
            orderBy: { createdAt: 'desc' },
            include: {
                revisions: {
                    orderBy: { number: 'desc' },
                    include: {
                        evidence: { include: { asset: { select: { sha256: true } } } },
                        acknowledgement: true,
                    },
                },
            },
        });
    }

    async create(
        workspaceId: string,
        userId: string,
        engagementId: string,
        input: z.infer<typeof dto.contractSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                engagementId,
                P.MANAGE_WORKER_CONTRACTS,
                true,
            );
            const previous = await replayOperation(
                tx,
                workspaceId,
                userId,
                input.operationId,
                'CREATE_CONTRACT',
                { engagementId, input },
            );
            if (previous)
                return tx.workerContract.findUniqueOrThrow({
                    where: { id: previous },
                    include: { revisions: true },
                });
            if (
                input.originalAssetId &&
                !(await tx.workerAsset.findFirst({
                    where: {
                        id: input.originalAssetId,
                        workspaceId,
                        workerId: e.workerId,
                        scanStatus: 'CLEAN',
                        purpose: 'CONTRACT',
                    },
                }))
            )
                throw new NotFoundError('Clean contract upload');
            const result = await tx.workerContract.create({
                data: {
                    workspaceId,
                    engagementId,
                    title: input.title,
                    revisions: {
                        create: {
                            number: 1,
                            language: input.language,
                            content: json(input.content),
                            contentHash: digest(input.content),
                            originalAssetId: input.originalAssetId,
                            createdById: userId,
                            expiresOn: input.expiresOn ? new Date(input.expiresOn) : null,
                        },
                    },
                },
                include: { revisions: true },
            });
            await recordOperation(
                tx,
                workspaceId,
                userId,
                input.operationId,
                'CREATE_CONTRACT',
                { engagementId, input },
                result.id,
                e.workerId,
            );
            await audit(tx, workspaceId, userId, result.id, 'CONTRACT_CREATED');
            return result;
        });
    }

    async revise(
        workspaceId: string,
        userId: string,
        contractId: string,
        input: z.infer<typeof dto.revisionSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const probe = await tx.workerContract.findFirst({
                where: { id: contractId, workspaceId },
            });
            if (!probe) throw new NotFoundError('Contract');
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                probe.engagementId,
                P.MANAGE_WORKER_CONTRACTS,
                true,
            );
            const contract = await tx.workerContract.findUniqueOrThrow({
                where: { id: contractId },
                include: { revisions: { orderBy: { number: 'desc' }, take: 1 } },
            });
            checkVersion(contract.version, input.version);
            if (
                input.originalAssetId &&
                !(await tx.workerAsset.findFirst({
                    where: {
                        id: input.originalAssetId,
                        workspaceId,
                        workerId: e.workerId,
                        scanStatus: 'CLEAN',
                        purpose: 'CONTRACT',
                    },
                }))
            )
                throw new NotFoundError('Clean contract upload');
            if (contract.revisions[0]?.status === 'DRAFT') {
                const result = await tx.workerContractRevision.update({
                    where: { id: contract.revisions[0].id },
                    data: {
                        content: json(input.content),
                        contentHash: digest(input.content),
                        originalAssetId: input.originalAssetId ?? null,
                        language: input.language,
                        expiresOn: input.expiresOn ? new Date(input.expiresOn) : null,
                        version: { increment: 1 },
                    },
                });
                await tx.workerContract.update({
                    where: { id: contractId },
                    data: { version: { increment: 1 } },
                });
                await audit(tx, workspaceId, userId, result.id, 'DRAFT_UPDATED');
                return result;
            }
            const result = await tx.workerContractRevision.create({
                data: {
                    workspaceId,
                    contractId,
                    number: (contract.revisions[0]?.number ?? 0) + 1,
                    content: json(input.content),
                    contentHash: digest(input.content),
                    language: input.language,
                    originalAssetId: input.originalAssetId,
                    createdById: userId,
                    expiresOn: input.expiresOn ? new Date(input.expiresOn) : null,
                },
            });
            await tx.workerContract.update({
                where: { id: contractId },
                data: { version: { increment: 1 } },
            });
            await audit(tx, workspaceId, userId, result.id, 'REVISION_CREATED');
            return result;
        });
    }

    async download(workspaceId: string | null, userId: string, revisionId: string) {
        const revision = await this.prisma.workerContractRevision.findFirst({
            where: {
                id: revisionId,
                ...(workspaceId
                    ? { workspaceId }
                    : {
                          status: { not: 'DRAFT' },
                          contract: { engagement: { worker: { userId } } },
                      }),
            },
            include: { contract: { include: { engagement: { include: { worker: true } } } } },
        });
        if (!revision) throw new NotFoundError('Contract revision');
        if (workspaceId)
            await workerAccess(
                this.prisma,
                workspaceId,
                userId,
                revision.contract.engagement.workerId,
                P.VIEW_WORKER_CONTRACTS,
            );
        if (revision.issuedPdfAssetId) {
            const asset = await this.prisma.workerAsset.findUniqueOrThrow({
                where: { id: revision.issuedPdfAssetId },
                include: { attachment: true },
            });
            if (!asset.attachment || asset.attachment.isDeleted)
                throw new NotFoundError('Issued contract file');
            return {
                buffer: await this.storage.getObjectBuffer(asset.attachment.s3Key),
                mimeType: 'application/pdf',
                fileName: asset.attachment.fileName,
            };
        }
        let snapshot = revision.issuerSnapshot as unknown as DocumentSnapshot | null;
        if (!snapshot)
            snapshot = await this.contractSnapshot(
                revision.workspaceId,
                userId,
                revision.contract.title,
                revision.language,
                dto.contractContentSchema.parse(revision.content),
                revision.contract.engagement.worker.name,
            );
        const buffer = await renderWorkforcePdf(
            snapshot,
            `CONTRACT-${revision.contractId} · Revision ${revision.number}${revision.status === 'DRAFT' ? ' · DRAFT' : ''}`,
            (revision.issuedAt || revision.createdAt).toISOString(),
        );
        return {
            buffer,
            mimeType: 'application/pdf',
            fileName: `contract-${revision.contractId}-revision-${revision.number}.pdf`,
        };
    }

    private async contractSnapshot(
        workspaceId: string,
        userId: string,
        title: string,
        language: string,
        content: z.infer<typeof dto.contractContentSchema>,
        recipient: string,
    ): Promise<DocumentSnapshot> {
        const settings = await this.prisma.workforceSettings.findUnique({ where: { workspaceId } });
        if (!settings)
            throw new ConflictError(
                'Complete workforce issuer settings before preparing a contract PDF.',
            );
        if (!settings.issuerName.trim() || !settings.address.trim() || !settings.contact.trim())
            throw new ConflictError(
                'Complete the issuer name, address and contact before issuing a contract.',
            );
        const signatories = settings.signatories as {
            userId: string;
            name: string;
            title: string;
        }[];
        const author = signatories.find((s) => s.userId === userId);
        const snapshot: DocumentSnapshot = {
            title,
            kind: 'CONTRACT',
            language,
            template: 'formal',
            font: 'sans',
            accent: '#174c66',
            issuer: {
                name: settings.issuerName,
                address: settings.address,
                contact: settings.contact,
            },
            recipient,
            signatory: {
                name: author?.name || settings.issuerName,
                title: 'Issued for receipt; signature evidence recorded separately',
            },
            paragraphs: Object.entries(content)
                .filter(([, value]) => value)
                .map(([key, value]) => `${key.charAt(0).toUpperCase() + key.slice(1)}: ${value}`),
            ruleVersion: 'business-contract-v1',
            eligibility: 'Business-authored contract; acknowledgement records receipt only',
            asOf: await workforceToday(this.prisma, workspaceId),
            shareable: false,
        };
        const logo = await this.prisma.invoiceSettings.findUnique({
            where: { workspaceId },
            select: { logoKey: true },
        });
        if (logo?.logoKey)
            snapshot.logoBase64 = (
                await sharp(await this.storage.getObjectBuffer(logo.logoKey))
                    .resize({ width: 300, height: 150, fit: 'inside' })
                    .png()
                    .toBuffer()
            ).toString('base64');
        return snapshot;
    }

    async action(
        workspaceId: string,
        userId: string,
        revisionId: string,
        input: z.infer<typeof dto.contractActionSchema>,
    ) {
        let issuerSnapshot: DocumentSnapshot | undefined;
        let settingsVersion: number | undefined;
        let workerVersion: number | undefined;
        let revisionVersion: number | undefined;
        let logoKey: string | null | undefined;
        const issueTime = new Date();
        let prepared: { key: string; buffer: Buffer; hash: string } | undefined;
        if (input.action === 'ISSUE') {
            const probe = await this.prisma.workerContractRevision.findFirst({
                where: { id: revisionId, workspaceId },
                include: { contract: { include: { engagement: { include: { worker: true } } } } },
            });
            if (!probe) throw new NotFoundError('Revision');
            await engagementAccess(
                this.prisma,
                workspaceId,
                userId,
                probe.contract.engagementId,
                P.MANAGE_WORKER_CONTRACTS,
            );
            workerVersion = probe.contract.engagement.worker.version;
            revisionVersion = probe.version;
            checkVersion(probe.version, input.version);
            if (probe.status !== 'DRAFT')
                throw new ConflictError('Only a draft revision can be issued.');
            logoKey = (
                await this.prisma.invoiceSettings.findUnique({
                    where: { workspaceId },
                    select: { logoKey: true },
                })
            )?.logoKey;
            settingsVersion = (
                await this.prisma.workforceSettings.findUnique({ where: { workspaceId } })
            )?.version;
            issuerSnapshot = await this.contractSnapshot(
                workspaceId,
                userId,
                probe.contract.title,
                probe.language,
                dto.contractContentSchema.parse(probe.content),
                probe.contract.engagement.worker.name,
            );
            const buffer = await renderWorkforcePdf(
                issuerSnapshot,
                `CONTRACT-${probe.contractId} · Revision ${probe.number}`,
                issueTime.toISOString(),
            );
            prepared = {
                key: `attachments/workforce-contract-${randomUUID()}`,
                buffer,
                hash: createHash('sha256').update(buffer).digest('hex'),
            };
            await this.storage.uploadBuffer(prepared.key, buffer, 'application/pdf');
        }
        try {
            return await this.prisma.$transaction(async (tx) => {
                const probe = await tx.workerContractRevision.findFirst({
                    where: { id: revisionId, workspaceId },
                    include: { contract: true },
                });
                if (!probe) throw new NotFoundError('Revision');
                const e = await engagementAccess(
                    tx,
                    workspaceId,
                    userId,
                    probe.contract.engagementId,
                    P.MANAGE_WORKER_CONTRACTS,
                    true,
                );
                const revision = await tx.workerContractRevision.findUniqueOrThrow({
                    where: { id: revisionId },
                });
                checkVersion(revision.version, input.version);
                if (input.action === 'ISSUE') {
                    if (
                        (await tx.workforceSettings.findUnique({ where: { workspaceId } }))
                            ?.version !== settingsVersion
                    )
                        throw new ConflictError(
                            'Issuer details changed. Review the contract before issuing.',
                        );
                    if (
                        e.worker.version !== workerVersion ||
                        revision.version !== revisionVersion ||
                        (
                            await tx.invoiceSettings.findUnique({
                                where: { workspaceId },
                                select: { logoKey: true },
                            })
                        )?.logoKey !== logoKey
                    )
                        throw new ConflictError(
                            'Contract, worker or branding details changed. Reload and review before issuing.',
                        );
                    if (revision.status !== 'DRAFT')
                        throw new ConflictError('Only a draft revision can be issued.');
                    await tx.workerContractRevision.updateMany({
                        where: { contractId: revision.contractId, status: 'ISSUED' },
                        data: { status: 'SUPERSEDED', version: { increment: 1 } },
                    });
                } else if (revision.status !== 'ISSUED')
                    throw new ConflictError('Only an issued revision can be withdrawn or ended.');
                if (
                    input.action === 'WITHDRAW' &&
                    (await tx.contractSignatureEvidence.count({ where: { revisionId } }))
                )
                    throw new ConflictError(
                        'Signed evidence is recorded; record the contract end instead of withdrawing an unexecuted offer.',
                    );
                let issuedPdfAssetId: string | undefined;
                if (prepared) {
                    await lockWorkspaceStorage(tx, workspaceId);
                    await assertStorageAvailable(tx, workspaceId, prepared.buffer.length);
                    const asset = await tx.workerAsset.create({
                        data: {
                            workspaceId,
                            workerId: e.workerId,
                            purpose: 'ISSUED_CONTRACT',
                            scanStatus: 'CLEAN',
                            sha256: prepared.hash,
                            attachment: {
                                create: {
                                    uploadedById: userId,
                                    fileName: `contract-${revision.contractId}-revision-${revision.number}.pdf`,
                                    mimeType: 'application/pdf',
                                    fileSize: prepared.buffer.length,
                                    s3Key: prepared.key,
                                },
                            },
                        },
                    });
                    issuedPdfAssetId = asset.id;
                }
                const result = await tx.workerContractRevision.update({
                    where: { id: revisionId },
                    data: {
                        status:
                            input.action === 'ISSUE'
                                ? 'ISSUED'
                                : input.action === 'WITHDRAW'
                                  ? 'WITHDRAWN'
                                  : 'ENDED',
                        ...(input.action === 'ISSUE'
                            ? {
                                  issuedAt: issueTime,
                                  issuerSnapshot: json(issuerSnapshot),
                                  issuedPdfAssetId,
                              }
                            : {}),
                        version: { increment: 1 },
                    },
                });
                await tx.workerContract.update({
                    where: { id: revision.contractId },
                    data: { version: { increment: 1 } },
                });
                await audit(tx, workspaceId, userId, revisionId, `CONTRACT_${input.action}`);
                await notify(
                    tx,
                    workspaceId,
                    e.worker.userId,
                    revisionId,
                    `contract:${revisionId}:${input.action}`,
                    'A contract revision is available or its status changed. Acknowledging receipt does not sign or agree to its terms.',
                );
                return result;
            });
        } catch (error) {
            if (prepared) {
                const key = prepared.key;
                const unused = await this.prisma.attachment
                    .count({ where: { s3Key: key } })
                    .then((n) => n === 0)
                    .catch(() => false);
                if (unused)
                    await this.storage
                        .deleteObject(key)
                        .catch(() => logger.error('Contract object cleanup required', { key }));
            }
            throw error;
        }
    }

    async evidence(
        workspaceId: string,
        userId: string,
        revisionId: string,
        input: z.infer<typeof dto.evidenceSchema>,
    ) {
        return this.prisma.$transaction(async (tx) => {
            const revision = await tx.workerContractRevision.findFirst({
                where: { id: revisionId, workspaceId },
                include: { contract: true },
            });
            if (!revision) throw new NotFoundError('Revision');
            const e = await engagementAccess(
                tx,
                workspaceId,
                userId,
                revision.contract.engagementId,
                P.MANAGE_WORKER_CONTRACTS,
                true,
            );
            const current = await tx.workerContractRevision.findUniqueOrThrow({
                where: { id: revisionId },
            });
            if (
                !['ISSUED', 'ENDED', 'SUPERSEDED'].includes(current.status) ||
                input.signedOn > (await workforceToday(tx, workspaceId))
            )
                throw new ConflictError(
                    'Record evidence against an issued revision with a signing date on or before today.',
                );
            const asset = await tx.workerAsset.findFirst({
                where: {
                    id: input.assetId,
                    workspaceId,
                    workerId: e.workerId,
                    scanStatus: 'CLEAN',
                    purpose: 'SIGNED_CONTRACT',
                },
            });
            if (!asset) throw new NotFoundError('Clean signed original');
            const result = await tx.contractSignatureEvidence.create({
                data: {
                    ...input,
                    signedOn: new Date(input.signedOn),
                    workspaceId,
                    revisionId,
                    recordedById: userId,
                },
            });
            await audit(tx, workspaceId, userId, result.id, 'SIGNATURE_EVIDENCE_RECORDED', {
                sha256: asset.sha256,
            });
            return result;
        });
    }

    async acknowledge(userId: string, revisionId: string, decision: 'ACKNOWLEDGED' | 'DECLINED') {
        return this.prisma.$transaction(async (tx) => {
            const target = await tx.workerContractRevision.findFirst({
                where: { id: revisionId, contract: { engagement: { worker: { userId } } } },
                select: { workspaceId: true },
            });
            if (!target) throw new NotFoundError('Issued revision');
            await tx.$queryRaw`SELECT id FROM workspaces WHERE id = ${target.workspaceId}::uuid FOR UPDATE`;
            await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${`workforce:${target.workspaceId}`}, 0))`;
            await tx.$queryRaw`SELECT id FROM worker_contract_revisions WHERE id = ${revisionId}::uuid FOR UPDATE`;
            const revision = await tx.workerContractRevision.findFirst({
                where: { id: revisionId, contract: { engagement: { worker: { userId } } } },
            });
            if (!revision || revision.status !== 'ISSUED')
                throw new NotFoundError('Issued revision');
            const existing = await tx.contractAcknowledgement.findUnique({ where: { revisionId } });
            if (existing) {
                if (existing.decision !== decision)
                    throw new ConflictError(
                        'Receipt response is already recorded. Request a correction if it is wrong.',
                    );
                return existing;
            }
            const result = await tx.contractAcknowledgement.create({
                data: {
                    workspaceId: revision.workspaceId,
                    revisionId,
                    userId,
                    decision,
                    wording:
                        decision === 'ACKNOWLEDGED'
                            ? 'I acknowledge receipt of this exact revision. This is not a signature or agreement to its terms.'
                            : 'I decline to acknowledge receipt of this revision. This is not a decision about the legal validity of the contract.',
                },
            });
            await audit(tx, revision.workspaceId, userId, revisionId, 'RECEIPT_ACKNOWLEDGED', {
                decision,
            });
            return result;
        });
    }
}
