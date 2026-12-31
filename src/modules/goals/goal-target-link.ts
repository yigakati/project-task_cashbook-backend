/**
 * What a goal and its targets owe each other, for whichever module is making
 * the change (docs/goals-architecture.md §3).
 *
 * Kept apart from both services so TargetsService can keep a goal in step
 * without depending on GoalsService, which depends on it.
 *
 * Lock order, everywhere: the goal's row, then a target's. Deleting a target
 * also writes to the goal pointing at it, so that locks the goal first too.
 */
import { Prisma } from '@prisma/client';
import { BusinessDate } from '../targets/target-progress';
import { toDateColumn } from '../../core/time/workspace-clock';

type Tx = Prisma.TransactionClient;

export async function lockGoal(tx: Tx, goalId: string): Promise<void> {
    await tx.$queryRaw`SELECT id FROM goals WHERE id = ${goalId}::uuid FOR UPDATE`;
}

/**
 * Lock the goal a target belongs to, if any, and say which one it is.
 *
 * The link is read before there is a lock to protect it, so it is read again
 * after: a target unlinked, or moved to another goal, in between is followed.
 */
export async function lockGoalOfTarget(tx: Tx, targetId: string): Promise<string | null> {
    const read = async () =>
        (await tx.target.findUnique({ where: { id: targetId }, select: { goalId: true } }))?.goalId ?? null;
    let goalId = await read();
    while (goalId) {
        await lockGoal(tx, goalId);
        const now = await read();
        if (now === goalId) return goalId;
        goalId = now;
    }
    return null;
}

/** The primary target is the goal's only one that isn't archived, so the two move together. */
export async function isOneToOne(tx: Tx, goalId: string, targetId: string): Promise<boolean> {
    const goal = await tx.goal.findUnique({
        where: { id: goalId },
        select: { primaryTargetId: true, targets: { where: { archivedAt: null }, select: { id: true } } },
    });
    return goal?.primaryTargetId === targetId && goal.targets.length === 1 && goal.targets[0].id === targetId;
}

/** Copy what changed on a one-to-one target to its goal. */
export async function followTarget(
    tx: Tx,
    goalId: string,
    target: { startDate: BusinessDate },
    changed: { name?: string; startDate?: BusinessDate; endDate?: BusinessDate },
): Promise<void> {
    if (changed.name === undefined && changed.startDate === undefined && changed.endDate === undefined) return;
    const goal = await tx.goal.findUniqueOrThrow({ where: { id: goalId }, select: { startDate: true, targetDate: true } });

    let start = changed.startDate ? toDateColumn(changed.startDate) : goal.startDate;
    const end = changed.endDate ? toDateColumn(changed.endDate) : goal.targetDate;
    // Dates set while the goal had several targets can be anywhere; the goal
    // still can't end before it starts.
    if (end && start > end) start = toDateColumn(target.startDate);

    await tx.goal.update({
        where: { id: goalId },
        data: {
            ...(changed.name !== undefined && { title: changed.name }),
            startDate: start,
            // A new deadline is due its own reminder.
            ...(changed.endDate !== undefined && { targetDate: end, deadlineSoonNotifiedAt: null }),
        },
    });
}

/** A goal and all its targets are for the same person; see §3.3. */
export async function assignGoalAndTargets(tx: Tx, goalId: string, assigneeId: string | null): Promise<void> {
    await tx.goal.update({ where: { id: goalId }, data: { assigneeId } });
    await tx.target.updateMany({ where: { goalId }, data: { assigneeId } });
}

/**
 * Take back what a goal is no longer at: the checkpoints above `percent` and,
 * short of 100%, that it was achieved. What still holds is left alone, so
 * nobody is told the same thing twice. Hold the goal's lock.
 *
 * Only for something that shows it was never reached (a record corrected or
 * deleted) or that changes the question (the goal, or a target, set to
 * something else). An amount taken out later is neither: see §2.5.
 */
export async function takeBack(
    tx: Tx, goalId: string, { percent, reached }: { percent: number; reached: boolean },
): Promise<void> {
    await tx.goalMilestone.updateMany({
        where: { goalId, completedAt: { not: null }, autoThresholdPercent: { gt: Math.floor(percent) } },
        data: { completedAt: null, completedById: null },
    });
    if (!reached) {
        await tx.goal.updateMany({ where: { id: goalId, achievedAt: { not: null } }, data: { achievedAt: null } });
    }
}
