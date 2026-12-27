import { getPrismaClient } from '../config/database';
import { keepWhereFeatureEnabled } from '../core/features/feature-access';
import { taskDueBounds, type TaskDueBounds } from '../core/time/task-due';
import { notificationsQueue } from '../config/queues';
import { NotificationType, Prisma, TaskStatus } from '@prisma/client';
import { logger } from '../utils/logger';

const prisma = getPrismaClient();

const DUE_SOON_COOLDOWN_H = 24;                     // don't re-notify within 24 h
const OVERDUE_COOLDOWN_H  = 6;                      // don't re-notify within 6 h
const SCAN_INTERVAL_MS    = 15 * 60 * 1000;         // scan every 15 minutes

/**
 * Dispatch a notification job, guarded by a cooldown window so users
 * are not spammed. Returns true if the job was dispatched.
 */
async function dispatchIfNotCoolingDown(
    userId: string,
    task: { id: string; title: string; workspaceId: string },
    type: NotificationType,
    cooldownHours: number,
    now: Date,
    content?: { title: string; body: string },
): Promise<boolean> {
    const since = new Date(now.getTime() - cooldownHours * 3_600_000);
    const recent = await prisma.notification.findFirst({
        where: { userId, workspaceId: task.workspaceId, taskId: task.id, type, createdAt: { gte: since } },
    });
    if (recent) return false;

    await notificationsQueue.add(type, {
        type,
        userId,
        workspaceId: task.workspaceId,
        taskId: task.id,
        taskTitle: task.title,
        ...content,
    });
    return true;
}

/**
 * Unfinished tasks whose due date `range` accepts, each judged by the date in
 * its own workspace: at 22:00 UTC it is already tomorrow in Kampala. One query,
 * with a branch per time zone in use.
 */
async function findUnfinishedDue(
    now: Date,
    range: (bounds: TaskDueBounds) => Prisma.DateTimeNullableFilter,
) {
    const zones = await prisma.workspace.findMany({
        where: { isActive: true },
        distinct: ['timezone'],
        select: { timezone: true },
    });
    if (zones.length === 0) return [];

    const tasks = await prisma.task.findMany({
        where: {
            status: { not: TaskStatus.DONE },
            OR: zones.map(({ timezone }) => ({
                workspace: { timezone, isActive: true },
                dueDate: range(taskDueBounds(timezone, now)),
            })),
        },
        include: {
            assignments: { select: { userId: true } },
            workspace: { select: { timezone: true } },
        },
    });
    // Projects & Tasks switched off in a workspace: no deadline nudges there.
    return keepWhereFeatureEnabled('PROJECTS_TASKS', tasks, (t) => t.workspaceId, prisma);
}

/** Tell assignees about work due today or tomorrow. */
export async function scanDueSoon(now = new Date()): Promise<void> {
    const tasks = await findUnfinishedDue(now, ({ startOfToday, endOfTomorrow }) => ({
        gte: startOfToday,
        lte: endOfTomorrow,
    }));

    let dispatched = 0;
    for (const task of tasks) {
        const { startOfTomorrow } = taskDueBounds(task.workspace.timezone, now);
        const day = task.dueDate! < startOfTomorrow ? 'today' : 'tomorrow';
        for (const { userId } of task.assignments) {
            const sent = await dispatchIfNotCoolingDown(
                userId,
                task,
                NotificationType.TASK_DUE_SOON,
                DUE_SOON_COOLDOWN_H,
                now,
                { title: `Task due ${day}`, body: `"${task.title}" is due ${day}` },
            );
            if (sent) dispatched++;
        }
    }

    if (dispatched > 0) logger.info(`[Scheduler] Dispatched ${dispatched} DUE_SOON notifications`);
}

/** Tell assignees about work whose due day has passed. */
export async function scanOverdue(now = new Date()): Promise<void> {
    const tasks = await findUnfinishedDue(now, ({ startOfToday }) => ({ lt: startOfToday }));

    let dispatched = 0;
    for (const task of tasks) {
        for (const { userId } of task.assignments) {
            const sent = await dispatchIfNotCoolingDown(
                userId,
                task,
                NotificationType.TASK_OVERDUE,
                OVERDUE_COOLDOWN_H,
                now,
            );
            if (sent) dispatched++;
        }
    }

    if (dispatched > 0) logger.info(`[Scheduler] Dispatched ${dispatched} TASK_OVERDUE notifications`);
}

async function runScan(): Promise<void> {
    try {
        await Promise.all([scanDueSoon(), scanOverdue()]);
    } catch (err: any) {
        logger.error('[Scheduler] Deadline scan error', { error: err?.message });
    }
}

/**
 * Start the deadline scheduler. Runs a scan every 15 minutes.
 * Returns the interval handle so it can be cleared on graceful shutdown.
 */
export function startDeadlineScheduler(): NodeJS.Timeout {
    logger.info('[Scheduler] Starting deadline scheduler (interval: 15 min)');

    // Run once immediately on startup, then repeat
    void runScan();

    return setInterval(runScan, SCAN_INTERVAL_MS);
}
