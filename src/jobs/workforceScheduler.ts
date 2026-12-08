import { PrismaClient } from '@prisma/client';
import { container } from 'tsyringe';
import { getPrismaClient } from '../config/database';
import { WorkforceDocumentsService } from '../modules/workforce/workforce-documents.service';
import { notify, day } from '../modules/workforce/workforce-access';
import { logger } from '../utils/logger';

/** Bounded, serial batches avoid taking over a small host. Notifications are deduplicated in SQL. */
export async function scanWorkforce(
    prisma: PrismaClient,
    documents: WorkforceDocumentsService,
    now = new Date(),
    includeReminders = true,
) {
    const pending = await prisma.workerDocument.findMany({
        where: {
            status: 'PREPARING',
            OR: [
                { preparationStartedAt: null },
                { preparationStartedAt: { lt: new Date(now.getTime() - 120000) } },
            ],
        },
        orderBy: { createdAt: 'asc' },
        take: 10,
        select: { id: true },
    });
    for (const item of pending) {
        try {
            await documents.prepareDocument(item.id);
        } catch (error) {
            logger.warn('Workforce preparation will be reviewed or retried', {
                documentId: item.id,
                error: error instanceof Error ? error.message : 'Preparation failed',
            });
        }
    }
    if (!includeReminders) return;
    let expiryCursor: string | undefined;
    for (;;) {
        const expiring = await prisma.workerContractRevision.findMany({
            where: {
                status: 'ISSUED',
                expiresOn: { lte: new Date(now.getTime() + 30 * 86400000) },
            },
            orderBy: { id: 'asc' },
            ...(expiryCursor ? { cursor: { id: expiryCursor }, skip: 1 } : {}),
            take: 100,
            include: {
                contract: {
                    include: {
                        engagement: {
                            include: {
                                worker: { include: { workspace: { select: { ownerId: true } } } },
                            },
                        },
                    },
                },
            },
        });
        for (const revision of expiring)
            await notify(
                prisma,
                revision.workspaceId,
                revision.contract.engagement.worker.workspace.ownerId,
                revision.id,
                `revision-expiry:${revision.id}:${day(revision.expiresOn!)}`,
                'A contract revision is approaching or has passed its recorded expiry. Review renewal and employment status; nothing has been ended automatically.',
            );
        if (expiring.length < 100) break;
        expiryCursor = expiring[expiring.length - 1].id;
    }
    const cutoff = new Date(now.getTime() + 30 * 86400000);
    let cursor: string | undefined;
    for (;;) {
        const rows = await prisma.workerEngagement.findMany({
            where: {
                endDate: null,
                expectedEndDate: { lte: cutoff },
                worker: { workspace: { isActive: true } },
            },
            take: 100,
            orderBy: { id: 'asc' },
            ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
            include: {
                worker: { include: { workspace: { select: { ownerId: true } } } },
                contracts: {
                    include: { revisions: { where: { status: 'ISSUED' }, select: { id: true } } },
                },
            },
        });
        if (!rows.length) break;
        for (const e of rows) {
            for (const revision of e.contracts.flatMap((c) => c.revisions)) {
                await notify(
                    prisma,
                    e.workspaceId,
                    e.worker.workspace.ownerId,
                    revision.id,
                    `contract-review:${revision.id}:${day(e.expectedEndDate!)}`,
                    `An engagement's expected end is ${day(e.expectedEndDate!)}. Review its contract and actual work status. No employment or access was ended automatically.`,
                );
            }
        }
        cursor = rows[rows.length - 1].id;
    }
    let requestCursor: string | undefined;
    for (;;) {
        const requests = await prisma.workerDocumentRequest.findMany({
            where: {
                status: 'OPEN',
                dueAt: { lte: new Date(now.getTime() + 3 * 86400000) },
                engagement: { worker: { workspace: { isActive: true } } },
            },
            orderBy: { id: 'asc' },
            ...(requestCursor ? { cursor: { id: requestCursor }, skip: 1 } : {}),
            take: 100,
            include: {
                engagement: {
                    include: { worker: { include: { workspace: { select: { ownerId: true } } } } },
                },
            },
        });
        for (const request of requests)
            await notify(
                prisma,
                request.workspaceId,
                request.engagement.worker.workspace.ownerId,
                request.id,
                `worker-request-due:${request.id}`,
                'A service-document request requires follow-up. Review the worker’s request promptly; this reminder does not extend the duty to issue.',
            );
        if (requests.length < 100) break;
        requestCursor = requests[requests.length - 1].id;
    }
    let settingsCursor: string | undefined;
    for (;;) {
        const settings = await prisma.workforceSettings.findMany({
            where: { retentionReviewAt: { lte: now }, workspace: { isActive: true } },
            include: { workspace: { select: { ownerId: true } } },
            take: 100,
            orderBy: { workspaceId: 'asc' },
            ...(settingsCursor ? { cursor: { workspaceId: settingsCursor }, skip: 1 } : {}),
        });
        for (const item of settings)
            await notify(
                prisma,
                item.workspaceId,
                item.workspace.ownerId,
                item.workspaceId,
                `workforce-retention:${item.workspaceId}:${day(item.retentionReviewAt)}`,
                'Review workforce retention, legal holds and export requirements. No records have been deleted automatically.',
            );
        if (settings.length < 100) break;
        settingsCursor = settings[settings.length - 1].workspaceId;
    }
}
export function startWorkforceScheduler() {
    let running = false;
    let remindersScannedAt = 0;
    const run = async () => {
        if (running) return;
        running = true;
        try {
            const now = new Date();
            const includeReminders = now.getTime() - remindersScannedAt >= 3600000;
            await scanWorkforce(
                getPrismaClient(),
                container.resolve(WorkforceDocumentsService),
                now,
                includeReminders,
            );
            if (includeReminders) remindersScannedAt = now.getTime();
        } catch (error) {
            logger.error('Workforce scheduler failed', { error });
        } finally {
            running = false;
        }
    };
    void run();
    return setInterval(() => void run(), 60000);
}
