import { inject, injectable } from 'tsyringe';
import { PrismaClient } from '@prisma/client';
import { createHash, randomUUID } from 'node:crypto';
import { createConnection } from 'node:net';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import sharp from 'sharp';
import { StorageService } from '../files/storage.service';
import { lockWorkspaceStorage, assertStorageAvailable } from '../storage/storage-quota.service';
import { AppError, NotFoundError } from '../../core/errors/AppError';
import { workerAccess, audit } from './workforce-access';
import { WorkspacePermission as P } from '../../core/types/workspace-permissions';
import { logger } from '../../utils/logger';

const run = promisify(execFile);
const MAX = 10 * 1024 * 1024;
/** Fail closed if the scanner is unavailable; files never become downloadable before CLEAN. */
export async function scanWorkforceFile(buffer: Buffer): Promise<void> {
    const host = process.env.WORKFORCE_CLAMD_HOST || '127.0.0.1';
    const port = Number(process.env.WORKFORCE_CLAMD_PORT || '3310');
    await new Promise<void>((resolve, reject) => {
        const socket = createConnection({ host, port });
        let response = '';
        const fail = () => {
            socket.destroy();
            reject(
                new AppError(
                    'Document scanning is unavailable. Please retry when the scanner is running.',
                    503,
                    'SCANNER_UNAVAILABLE',
                ),
            );
        };
        socket.setTimeout(15000, fail);
        socket.on('error', fail);
        socket.on('connect', () => {
            socket.write('zINSTREAM\0');
            for (let offset = 0; offset < buffer.length; offset += 65536) {
                const chunk = buffer.subarray(offset, offset + 65536);
                const length = Buffer.alloc(4);
                length.writeUInt32BE(chunk.length);
                socket.write(length);
                socket.write(chunk);
            }
            socket.write(Buffer.alloc(4));
        });
        socket.on('data', (chunk) => {
            response += chunk.toString();
            if (response.length > 2000) return fail();
            if (!response.includes('\0')) return;
            socket.destroy();
            if (/^stream: OK\0/.test(response)) resolve();
            else if (response.includes('FOUND'))
                reject(
                    new AppError(
                        'The upload was rejected by the malware scanner.',
                        400,
                        'UNSAFE_DOCUMENT',
                    ),
                );
            else fail();
        });
        socket.on('end', () => {
            if (!response.includes('\0')) fail();
        });
    });
}

export async function inspectWorkforceFile(buffer: Buffer): Promise<string> {
    if (!buffer.length || buffer.length > MAX)
        throw new AppError(
            'Upload a PDF, PNG or JPEG no larger than 10 MB.',
            400,
            'INVALID_DOCUMENT',
        );
    if (buffer.subarray(0, 5).toString() === '%PDF-') {
        // Poppler inspects the original; no transformation is written back to it.
        const dir = await mkdtemp(join(tmpdir(), 'workforce-inspect-'));
        try {
            const path = join(dir, 'original.pdf');
            await writeFile(path, buffer, { mode: 0o600 });
            const { stdout } = await run('pdfinfo', [path], { timeout: 10000, maxBuffer: 512000 });
            if (
                !/^Encrypted:\s+no\b/m.test(stdout) ||
                Number(stdout.match(/^Pages:\s+(\d+)/m)?.[1] ?? 0) < 1
            )
                throw new Error('Unreadable or encrypted');
            if (Number(stdout.match(/^Pages:\s+(\d+)/m)?.[1]) > 200)
                throw new Error('Too many pages');
            return 'application/pdf';
        } catch (error) {
            if ((error as NodeJS.ErrnoException).code === 'ENOENT')
                throw new AppError(
                    'PDF inspection is unavailable. Install Poppler on the server before uploading PDFs.',
                    503,
                    'PDF_INSPECTOR_UNAVAILABLE',
                );
            throw new AppError(
                'Use a readable, unencrypted PDF with at most 200 pages.',
                400,
                'INVALID_PDF',
            );
        } finally {
            await rm(dir, { recursive: true, force: true });
        }
    }
    try {
        const meta = await sharp(buffer, { limitInputPixels: 40000000 }).metadata();
        if (!['png', 'jpeg'].includes(meta.format ?? '') || (meta.pages ?? 1) !== 1)
            throw new Error();
        return meta.format === 'png' ? 'image/png' : 'image/jpeg';
    } catch {
        throw new AppError('Use a PDF, PNG or JPEG document.', 400, 'INVALID_DOCUMENT');
    }
}

@injectable()
export class WorkforceAssetsService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private storage: StorageService,
    ) {}

    async upload(
        workspaceId: string,
        userId: string,
        workerId: string,
        purpose: 'CONTRACT' | 'SIGNED_CONTRACT' | 'SERVICE_ORIGINAL',
        file: Express.Multer.File,
    ) {
        await workerAccess(this.prisma, workspaceId, userId, workerId, P.MANAGE_WORKER_CONTRACTS);
        if (!file) throw new AppError('Select a document to upload.', 400, 'FILE_REQUIRED');
        const mimeType = await inspectWorkforceFile(file.buffer);
        await scanWorkforceFile(file.buffer);
        const key = `attachments/workforce-${randomUUID()}`;
        await this.storage.uploadBuffer(key, file.buffer, mimeType);
        try {
            return await this.prisma.$transaction(async (tx) => {
                await workerAccess(
                    tx,
                    workspaceId,
                    userId,
                    workerId,
                    P.MANAGE_WORKER_CONTRACTS,
                    true,
                );
                await lockWorkspaceStorage(tx, workspaceId);
                await assertStorageAvailable(tx, workspaceId, file.buffer.length);
                const asset = await tx.workerAsset.create({
                    data: {
                        workspaceId,
                        workerId,
                        purpose,
                        scanStatus: 'CLEAN',
                        sha256: createHash('sha256').update(file.buffer).digest('hex'),
                        attachment: {
                            create: {
                                uploadedById: userId,
                                fileName: file.originalname
                                    .replace(/[\x00-\x1f\x7f/\\]/g, '_')
                                    .slice(0, 200),
                                mimeType,
                                fileSize: file.buffer.length,
                                s3Key: key,
                            },
                        },
                    },
                    select: { id: true, purpose: true, sha256: true, scanStatus: true },
                });
                await audit(tx, workspaceId, userId, asset.id, 'FILE_RECORDED', {
                    sha256: asset.sha256,
                });
                return asset;
            });
        } catch (error) {
            const unreferenced = await this.prisma.attachment
                .count({ where: { s3Key: key } })
                .then((count) => count === 0)
                .catch(() => false);
            if (unreferenced)
                await this.storage
                    .deleteObject(key)
                    .catch(() => logger.error('Workforce object cleanup required', { key }));
            throw error;
        }
    }

    async download(workspaceId: string | null, userId: string, assetId: string) {
        const asset = await this.prisma.workerAsset.findFirst({
            where: {
                id: assetId,
                scanStatus: 'CLEAN',
                ...(workspaceId ? { workspaceId } : { worker: { userId } }),
            },
            include: { attachment: true },
        });
        if (!asset?.attachment || asset.attachment.isDeleted)
            throw new NotFoundError('Document file');
        if (workspaceId)
            await workerAccess(
                this.prisma,
                workspaceId,
                userId,
                asset.workerId,
                P.VIEW_WORKER_CONTRACTS,
            );
        else {
            const visible =
                (await this.prisma.workerDocument.count({
                    where: { assetId, status: { in: ['ISSUED', 'REVOKED', 'SUPERSEDED'] } },
                })) ||
                (await this.prisma.workerContractRevision.count({
                    where: {
                        OR: [{ originalAssetId: assetId }, { issuedPdfAssetId: assetId }],
                        status: { not: 'DRAFT' },
                    },
                })) ||
                (await this.prisma.contractSignatureEvidence.count({
                    where: { assetId, revision: { status: { not: 'DRAFT' } } },
                }));
            if (!visible) throw new NotFoundError('Released file');
        }
        return {
            buffer: await this.storage.getObjectBuffer(asset.attachment.s3Key),
            mimeType: asset.attachment.mimeType,
            fileName: asset.attachment.fileName,
        };
    }
}
