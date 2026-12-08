import { ZipFile } from 'yazl';
import { inject, injectable } from 'tsyringe';
import { PrismaClient } from '@prisma/client';
import { PassThrough, Readable } from 'node:stream';
import { StorageService } from '../files/storage.service';
import { workerAccess, audit, authorize } from './workforce-access';
import { WorkspacePermission as P } from '../../core/types/workspace-permissions';
import { ConflictError } from '../../core/errors/AppError';
import { logger } from '../../utils/logger';

@injectable()
export class WorkforceExportService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private storage: StorageService,
    ) {}

    async export(workspaceId: string, userId: string, workerId: string) {
        await workerAccess(this.prisma, workspaceId, userId, workerId, P.VIEW_WORKER_CONTRACTS);
        const worker = await this.prisma.workerProfile.findUniqueOrThrow({
            where: { id: workerId },
            include: {
                engagements: {
                    include: {
                        positions: true,
                        requests: true,
                        contracts: {
                            include: {
                                revisions: { include: { acknowledgement: true, evidence: true } },
                            },
                        },
                        documents: {
                            select: {
                                id: true,
                                serial: true,
                                kind: true,
                                status: true,
                                snapshot: true,
                                reviewedInput: true,
                                pdfHash: true,
                                assetId: true,
                                issuedAt: true,
                                ruleVersion: true,
                                templateVersion: true,
                                replacesId: true,
                            },
                        },
                    },
                },
            },
        });
        const assets = await this.prisma.workerAsset.findMany({
            where: { workspaceId, workerId },
            include: { attachment: true },
            orderBy: { id: 'asc' },
        });
        await audit(this.prisma, workspaceId, userId, workerId, 'EXPORT_STARTED');
        const stream = new PassThrough();
        const archive = new ZipFile();
        const output = archive.outputStream as Readable;
        let activeInput: Readable | undefined;
        archive.on('error', (error) => stream.destroy(error));
        output.on('error', (error) => stream.destroy(error));
        stream.on('close', () => {
            activeInput?.destroy();
            output.destroy();
        });
        output.pipe(stream);
        archive.addBuffer(
            Buffer.from(JSON.stringify({ exportedAt: new Date().toISOString(), worker }, null, 2)),
            'worker-record.json',
            { compressionLevel: 1 },
        );
        for (const asset of assets) {
            const attachment = asset.attachment;
            if (!attachment || attachment.isDeleted) continue;
            const name = `files/${asset.id}-${attachment.fileName.replace(/[^\w. -]/g, '_')}`;
            // Lazy reads keep memory bounded to one original and honor download backpressure.
            archive.addReadStreamLazy(name, { compressionLevel: 1 }, (callback) => {
                void (async () => {
                    if (stream.destroyed) throw new Error('Export connection closed');
                    await workerAccess(
                        this.prisma,
                        workspaceId,
                        userId,
                        workerId,
                        P.VIEW_WORKER_CONTRACTS,
                    );
                    const buffer = await this.storage.getObjectBuffer(attachment.s3Key);
                    if (stream.destroyed) throw new Error('Export connection closed');
                    activeInput = Readable.from(buffer);
                    callback(null, activeInput);
                })().catch((error) => {
                    stream.destroy(error);
                });
            });
        }
        archive.end();
        return stream;
    }

    async remove(workspaceId: string, userId: string, workerId: string, confirmation: string) {
        const keys = await this.prisma.$transaction(async (tx) => {
            await authorize(tx, workspaceId, userId, P.MANAGE_WORKFORCE_SETTINGS, true);
            const worker = await workerAccess(
                tx,
                workspaceId,
                userId,
                workerId,
                P.MANAGE_WORKER_RECORDS,
            );
            const settings = await tx.workforceSettings.findUnique({ where: { workspaceId } });
            if (!settings || settings.legalHold || settings.retentionReviewAt > new Date())
                throw new ConflictError(
                    'Review the retention basis and due review date, and resolve legal holds before deleting workforce records.',
                );
            if (confirmation !== worker.name)
                throw new ConflictError(
                    'Type the worker’s full recorded name to confirm permanent deletion after retention review.',
                );
            if (await tx.workerEngagement.count({ where: { workerId, endDate: null } }))
                throw new ConflictError(
                    'An ongoing engagement must be reviewed before deleting its records.',
                );
            const assets = await tx.workerAsset.findMany({
                where: { workerId, workspaceId },
                include: { attachment: true },
            });
            const documentWhere = { workspaceId, engagement: { workerId } };
            const documents = await tx.workerDocument.findMany({
                where: documentWhere,
                select: { id: true },
            });
            // Keep request-key tombstones so an old retry cannot recreate deleted records.
            if (documents.length)
                await tx.workforceOperation.updateMany({
                    where: {
                        workspaceId,
                        kind: 'ISSUE_DOCUMENT',
                        OR: documents.map(({ id }) => ({ result: { path: ['id'], equals: id } })),
                    },
                    data: { result: { deleted: true } },
                });
            await tx.workforceOperation.updateMany({
                where: { workspaceId, result: { path: ['workerId'], equals: workerId } },
                data: { result: { deleted: true } },
            });
            await tx.workerDocument.deleteMany({ where: documentWhere });
            await tx.workerContract.deleteMany({ where: documentWhere });
            await tx.workerEngagement.deleteMany({ where: { workerId, workspaceId } });
            await tx.workerAsset.deleteMany({ where: { workerId, workspaceId } });
            await tx.workerProfile.delete({ where: { id: workerId } });
            await audit(tx, workspaceId, userId, workerId, 'RETENTION_DELETION_APPROVED', {
                basis: settings.retentionBasis,
            });
            return assets.flatMap((a) => (a.attachment ? [a.attachment.s3Key] : []));
        });
        for (const key of keys)
            await this.storage
                .deleteObject(key)
                .catch(() => logger.error('Workforce retention cleanup will retry', { key }));
        return { deleted: true };
    }
}
