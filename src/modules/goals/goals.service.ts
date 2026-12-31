import { injectable, inject } from 'tsyringe';
import {
    GoalCheckInKind,
    GoalMetricDirection,
    GoalStatus,
    GoalTrackingMode,
    NotificationEntityType,
    NotificationType,
    Prisma,
    PrismaClient,
    TargetMetric,
    TargetSource,
    TaskStatus,
} from '@prisma/client';
import { Decimal } from '@prisma/client/runtime/library';
import { config } from '../../config';
import { sendEmail } from '../../config/email';
import { AppError, AuthorizationError, NotFoundError } from '../../core/errors/AppError';
import {
    assertWorkspaceFeature,
    checkWorkspaceFeature,
    keepWhereFeatureEnabled,
} from '../../core/features/feature-access';
import { AuditAction } from '../../core/types';
import { WorkspacePermission, hasWorkspacePermission } from '../../core/types/workspace-permissions';
import { clockFor, toDateColumn } from '../../core/time/workspace-clock';
import { goalAlertEmailTemplate } from '../../utils/emailTemplates';
import { logger } from '../../utils/logger';
import { alertRecipients } from '../notifications/alert-recipients';
import { NotificationsService } from '../notifications/notifications.service';
import { assertAssignable } from '../targets/assignee';
import { BusinessDate } from '../targets/target-progress';
import { CreateTargetDto, UpdateTargetDto } from '../targets/targets.dto';
import { SYSTEM, TargetsService, Viewer, countsFrom, formatAmount } from '../targets/targets.service';
import { GoalProgress, computeGoalProgress, daysInclusive, directionOf, isMilestoneDone, plain } from './goal-pace';
import { isOneToOne, lockGoal, takeBack } from './goal-target-link';
import {
    AddGoalTargetDto,
    CheckInListQuery,
    CreateCheckInDto,
    CreateGoalDto,
    CreateMilestoneDto,
    GoalListQuery,
    LinkedTargetsAction,
    UpdateCheckInDto,
    UpdateGoalDto,
    UpdateMilestoneDto,
} from './goals.dto';

type Tx = Prisma.TransactionClient;
type Db = PrismaClient | Tx;

const MAX_TARGETS = 20;
const MAX_MILESTONES = 100;
const QUARTILES = [25, 50, 75, 100];
/** Check-ins that come with a goal's detail; the rest are a page away. */
const DETAIL_CHECK_INS = 50;
/** A deadline is "soon" from this many days before it. */
const DEADLINE_SOON_DAYS = 7;
const DAY_MS = 86_400_000;
/** A target whose figure can only go down because something behind it was wrong. */
const ONLY_FALLS_BY_CORRECTION = { source: TargetSource.BOOKS, metric: TargetMetric.MONEY_IN };

const PERSON = { select: { id: true, firstName: true, lastName: true } } as const;

const GOAL_INCLUDE = {
    assignee: PERSON,
    createdBy: PERSON,
    milestones: {
        include: { completedBy: PERSON },
        orderBy: [{ sortOrder: 'asc' }, { createdAt: 'asc' }, { id: 'asc' }],
    },
} satisfies Prisma.GoalInclude;
type GoalRow = Prisma.GoalGetPayload<{ include: typeof GOAL_INCLUDE }>;

const CHECK_IN_INCLUDE = { recordedBy: PERSON } satisfies Prisma.GoalCheckInInclude;
type CheckInRow = Prisma.GoalCheckInGetPayload<{ include: typeof CHECK_IN_INCLUDE }>;

type LinkedTargets = NonNullable<ReturnType<Awaited<ReturnType<TargetsService['linkedTo']>>['get']>>;

interface Measured {
    goal: GoalRow;
    targets: LinkedTargets;
    progress: GoalProgress;
}

const dateOf = (column: Date): BusinessDate => column.toISOString().slice(0, 10);
/** The same category, whatever its case. The database matches a pattern here, so what has a meaning in one is escaped. */
const sameCategory = (name: string) => ({ equals: name.replace(/[\\%_]/g, '\\$&'), mode: 'insensitive' as const });
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** What one check-in adds to the number it counts. */
const signedValue = (kind: GoalCheckInKind, value: Decimal) => (kind === GoalCheckInKind.REDUCTION ? value.negated() : value);
/**
 * Whether changing the total by this much leaves less done than before. Only
 * then can correcting a record mean the goal never got where it said.
 */
const setsBack = (goal: GoalRow, change: Decimal) =>
    (goal.metricDirection === GoalMetricDirection.DECREASE ? change.gt(0) : change.lt(0));

/**
 * Goals: what somebody wants to get done, and how far along it is.
 *
 * Measured by the money in its target(s), by a number moved with check-ins, or
 * by a list of steps. Nothing about progress is stored except the moments it
 * got somewhere: checkpoints ticked and `achievedAt`. Every rule here is
 * written down in docs/goals-architecture.md.
 *
 * Every change to a goal locks its row first and settles it last, in one
 * transaction (`change`), so checkpoints and "achieved" can't miss or repeat.
 */
@injectable()
export class GoalsService {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private targets: TargetsService,
    ) { }

    // ─── Reading ───────────────────────────────────────

    async list(workspaceId: string, viewer: Viewer, query: GoalListQuery) {
        // Someone who cannot see every book only ever sees their own goals;
        // no filter in the query can widen that.
        const assignee: Prisma.GoalWhereInput = !this.seesAll(viewer) || query.assignee === 'me'
            ? { assigneeId: viewer.userId }
            : query.assignee === 'business'
                ? { assigneeId: null }
                : query.assignee
                    ? { assigneeId: query.assignee }
                    : {};
        const where: Prisma.GoalWhereInput = {
            workspaceId,
            ...assignee,
            ...(query.status !== 'all' && { status: query.status.toUpperCase() as GoalStatus }),
            ...(query.category && { category: sameCategory(query.category) }),
            ...(query.trackingMode && { trackingMode: query.trackingMode }),
            // Only a live target measures a goal, except on an archived goal,
            // whose targets may have been archived along with it.
            ...(query.cashbookId && {
                AND: [
                    { trackingMode: GoalTrackingMode.FINANCIAL },
                    {
                        OR: [
                            { targets: { some: { ...countsFrom(query.cashbookId), archivedAt: null } } },
                            { status: GoalStatus.ARCHIVED, targets: { some: countsFrom(query.cashbookId) } },
                        ],
                    },
                ],
            }),
        };

        // The viewer's own first, then the soonest deadline. Two slices, so the
        // limit can never cut the viewer's own goals for others'.
        const orderBy: Prisma.GoalOrderByWithRelationInput[] = [
            { targetDate: { sort: 'asc', nulls: 'last' } },
            { createdAt: 'desc' },
            { id: 'asc' },
        ];
        const mine = await this.prisma.goal.findMany({
            where: { AND: [where, { assigneeId: viewer.userId }] },
            include: GOAL_INCLUDE,
            orderBy,
            take: query.limit,
        });
        const others = mine.length < query.limit
            ? await this.prisma.goal.findMany({
                where: { AND: [where, { OR: [{ assigneeId: null }, { assigneeId: { not: viewer.userId } }] }] },
                include: GOAL_INCLUDE,
                orderBy,
                take: query.limit - mine.length,
            })
            : [];

        const goals = [...mine, ...others];
        const [{ today, measured }, projects, categories] = await Promise.all([
            this.measure(workspaceId, goals, viewer),
            this.visibleProjects(workspaceId, viewer, goals),
            this.categories(workspaceId, viewer),
        ]);
        return {
            data: measured.map((m) => ({
                ...this.toView(m, viewer, projects),
                linkedTargets: m.targets.map((t) => ({
                    id: t.id,
                    name: t.name,
                    source: t.source,
                    metric: t.metric,
                    cashbooks: t.cashbooks,
                    currency: t.currency,
                    amount: t.amount,
                    achieved: t.progress.achieved,
                    remaining: t.progress.remaining,
                    percent: t.progress.percent,
                    status: t.progress.status,
                    startDate: t.startDate,
                    endDate: t.endDate,
                    archivedAt: t.archivedAt,
                    isPrimary: t.id === m.goal.primaryTargetId,
                })),
            })),
            today,
            canManage: this.manages(viewer),
            categories,
        };
    }

    async get(workspaceId: string, goalId: string, viewer: Viewer) {
        const goal = await this.findVisible(this.prisma, workspaceId, goalId, viewer);
        const [{ today, measured }, projects, checkIns] = await Promise.all([
            this.measure(workspaceId, [goal], viewer, { withSeries: true }),
            this.visibleProjects(workspaceId, viewer, [goal]),
            this.checkInPage(goal, viewer, { limit: DETAIL_CHECK_INS }),
        ]);
        const [m] = measured;
        return {
            ...this.toView(m, viewer, projects),
            today,
            milestones: this.milestoneViews(m),
            checkIns: checkIns.data,
            checkInsNextCursor: checkIns.nextCursor,
            linkedTargets: m.targets.map((t) => ({ ...t, isPrimary: t.id === goal.primaryTargetId })),
        };
    }

    // ─── Goals ─────────────────────────────────────────

    async create(workspaceId: string, viewer: Viewer, dto: CreateGoalDto) {
        const mode = dto.trackingMode as GoalTrackingMode;
        if (mode === GoalTrackingMode.FINANCIAL) {
            await assertWorkspaceFeature(workspaceId, 'TARGETS', viewer.userId, { db: this.prisma });
        }
        await this.assertProject(workspaceId, viewer, dto.linkedProjectId);
        this.assertModeFields(mode, dto);

        const { goalId, news } = await this.prisma.$transaction(async (tx) => {
            const now = new Date();
            const workspace = await tx.workspace.findUnique({
                where: { id: workspaceId },
                select: { id: true, type: true, ownerId: true, isActive: true },
            });
            if (!workspace?.isActive) throw new NotFoundError('Workspace');
            await assertAssignable(tx, workspace, dto.assigneeId, 'goal');

            const startDate = dto.startDate ?? (await clockFor(tx, workspaceId)).businessDate(now);
            const targetDate = dto.targetDate ?? null;
            this.assertDates(mode, startDate, targetDate);

            const goal = await tx.goal.create({
                data: {
                    workspaceId,
                    title: dto.title,
                    description: dto.description || null,
                    category: await this.asSpelt(tx, workspaceId, dto.category),
                    trackingMode: mode,
                    startDate: toDateColumn(startDate),
                    targetDate: targetDate && toDateColumn(targetDate),
                    why: dto.why || null,
                    obstacle: dto.obstacle || null,
                    obstaclePlan: dto.obstaclePlan || null,
                    assigneeId: dto.assigneeId,
                    linkedProjectId: dto.linkedProjectId,
                    alertsEnabled: dto.alertsEnabled,
                    emailAlerts: dto.emailAlerts,
                    createdById: viewer.userId,
                    ...(mode === GoalTrackingMode.METRIC && this.metricColumns({
                        unit: dto.metricUnit,
                        startValue: dto.metricStartValue ?? '0',
                        targetValue: dto.metricTargetValue,
                        direction: dto.metricDirection,
                    })),
                },
            });
            await tx.goalMilestone.createMany({
                data: [
                    ...dto.milestones.map((title) => ({ title, autoThresholdPercent: null })),
                    ...(dto.autoGenerateQuartiles ? QUARTILES.map(checkpoint) : []),
                ].map((milestone, sortOrder) => ({ goalId: goal.id, sortOrder, ...milestone })),
            });
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_CREATED, 'goal', goal.id, {
                    title: dto.title, trackingMode: mode, category: goal.category, startDate, targetDate,
                }),
            });

            if (mode === GoalTrackingMode.FINANCIAL) {
                const target = await this.targets.createWithin(
                    tx, workspaceId, viewer.userId,
                    this.targetFor(goal, dto.target!, { startDate, endDate: targetDate! }),
                    goal.id,
                );
                await tx.goal.update({ where: { id: goal.id }, data: { primaryTargetId: target.id } });
            }
            return { goalId: goal.id, news: await this.settle(tx, workspaceId, goal.id, now, false) };
        });

        await this.announce(news);
        return this.get(workspaceId, goalId, viewer);
    }

    async update(workspaceId: string, goalId: string, viewer: Viewer, dto: UpdateGoalDto) {
        if (dto.target) await assertWorkspaceFeature(workspaceId, 'TARGETS', viewer.userId, { db: this.prisma });
        await this.assertProject(workspaceId, viewer, dto.linkedProjectId ?? null);

        await this.change(workspaceId, goalId, viewer, async (tx, goal) => {
            const mode = (dto.trackingMode as GoalTrackingMode | undefined) ?? goal.trackingMode;
            const modeChanged = mode !== goal.trackingMode;
            const linked = await tx.target.findMany({
                where: { goalId },
                select: { id: true, startDate: true, endDate: true, archivedAt: true },
                orderBy: { id: 'asc' },
            });
            if (modeChanged && linked.length > 0) {
                throw new AppError('This goal is measured by its targets. Unlink them first.', 400, 'GOAL_HAS_TARGETS');
            }
            this.assertModeFields(mode, dto);

            const oneToOne = goal.primaryTargetId !== null && await isOneToOne(tx, goalId, goal.primaryTargetId);
            if (dto.target && !oneToOne) {
                throw new AppError(this.whyNotOneToOne(linked), 400, 'GOAL_NOT_ONE_TO_ONE');
            }

            const before = { startDate: dateOf(goal.startDate), targetDate: goal.targetDate && dateOf(goal.targetDate) };
            const startDate = dto.startDate ?? before.startDate;
            const targetDate = dto.targetDate !== undefined ? dto.targetDate : before.targetDate;
            const startChanged = startDate !== before.startDate;
            const endChanged = targetDate !== before.targetDate;
            const titleChanged = dto.title !== undefined && dto.title !== goal.title;
            const assigneeChanged = dto.assigneeId !== undefined && dto.assigneeId !== goal.assigneeId;
            if (startChanged || endChanged || modeChanged) this.assertDates(mode, startDate, targetDate);
            if (assigneeChanged) {
                const workspace = await tx.workspace.findUniqueOrThrow({
                    where: { id: workspaceId }, select: { id: true, type: true, ownerId: true },
                });
                await assertAssignable(tx, workspace, dto.assigneeId!, 'goal');
            }

            const category = dto.category !== undefined
                ? await this.asSpelt(tx, workspaceId, dto.category, goalId)
                : undefined;
            const metricTouched = mode === GoalTrackingMode.METRIC && (
                modeChanged || dto.metricUnit !== undefined || dto.metricStartValue !== undefined
                || dto.metricTargetValue !== undefined || dto.metricDirection !== undefined
            );
            const metric = metricTouched
                ? this.metricColumns({
                    unit: dto.metricUnit ?? goal.metricUnit ?? undefined,
                    startValue: dto.metricStartValue ?? goal.metricStartValue?.toString() ?? '0',
                    targetValue: dto.metricTargetValue ?? goal.metricTargetValue?.toString(),
                    direction: dto.metricDirection,
                })
                : null;

            await tx.goal.update({
                where: { id: goalId },
                data: {
                    ...(dto.title !== undefined && { title: dto.title }),
                    ...(category !== undefined && { category }),
                    ...(dto.description !== undefined && { description: dto.description || null }),
                    ...(dto.why !== undefined && { why: dto.why || null }),
                    ...(dto.obstacle !== undefined && { obstacle: dto.obstacle || null }),
                    ...(dto.obstaclePlan !== undefined && { obstaclePlan: dto.obstaclePlan || null }),
                    ...(dto.alertsEnabled !== undefined && { alertsEnabled: dto.alertsEnabled }),
                    ...(dto.emailAlerts !== undefined && { emailAlerts: dto.emailAlerts }),
                    ...(dto.linkedProjectId !== undefined && { linkedProjectId: dto.linkedProjectId }),
                    ...(dto.status !== undefined && { status: dto.status as GoalStatus }),
                    ...(assigneeChanged && { assigneeId: dto.assigneeId }),
                    ...(startChanged && { startDate: toDateColumn(startDate) }),
                    // A new deadline is due its own reminder.
                    ...(endChanged && {
                        targetDate: targetDate && toDateColumn(targetDate),
                        deadlineSoonNotifiedAt: null,
                    }),
                    ...(modeChanged && { trackingMode: mode }),
                    ...metric,
                },
            });

            // Steps have no percentage of their own to wait for: what were
            // checkpoints become ordinary steps, ticked or not as they stood.
            if (modeChanged && mode === GoalTrackingMode.MILESTONE) {
                await tx.goalMilestone.updateMany({ where: { goalId }, data: { autoThresholdPercent: null } });
            }
            if (mode === GoalTrackingMode.METRIC) {
                if (startChanged || modeChanged) await this.assertCheckInsFit(tx, goalId, startDate);
                if (metricTouched) await this.assertNotBelowZero(tx, goalId);
            }

            let measuredAnew = metric !== null && (
                goal.metricStartValue === null || !metric.metricStartValue.eq(goal.metricStartValue)
                || goal.metricTargetValue === null || !metric.metricTargetValue.eq(goal.metricTargetValue)
            );
            for (const target of linked) {
                const change: UpdateTargetDto = {
                    ...(assigneeChanged && { assigneeId: dto.assigneeId }),
                    ...(oneToOne && target.id === goal.primaryTargetId && {
                        ...(titleChanged && { name: dto.title }),
                        ...((startChanged || endChanged) && {
                            period: {
                                kind: 'custom' as const,
                                startDate: startChanged ? startDate : dateOf(target.startDate),
                                endDate: endChanged ? targetDate! : dateOf(target.endDate),
                            },
                        }),
                        ...dto.target,
                    }),
                };
                if (Object.keys(change).length > 0) {
                    const { changed } = await this.targets.updateWithin(tx, workspaceId, target.id, viewer.userId, change);
                    measuredAnew ||= changed.measure;
                }
            }

            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_UPDATED, 'goal', goalId, {
                    ...dto, ...(category !== undefined && { category }),
                }),
            });
            return {
                result: undefined,
                // What it takes to be reached is different, so whether it has been is asked again.
                recheck: modeChanged || measuredAnew
                    || (mode === GoalTrackingMode.MILESTONE && dto.status !== undefined && dto.status !== goal.status),
            };
        });
        return this.get(workspaceId, goalId, viewer);
    }

    async archive(workspaceId: string, goalId: string, viewer: Viewer, action: LinkedTargetsAction) {
        await this.prisma.$transaction(async (tx) => {
            const goal = await this.lockVisible(tx, workspaceId, goalId, viewer);
            if (goal.archivedAt) return;
            const now = new Date();
            // Targets go first and share the moment: that is how restoring
            // tells them from ones archived on their own.
            const targetIds = await this.releaseTargets(tx, goal, viewer, action, now, action === 'ARCHIVE_TARGETS');
            await tx.goal.update({
                where: { id: goalId },
                data: { status: GoalStatus.ARCHIVED, archivedFromStatus: goal.status, archivedAt: now },
            });
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_ARCHIVED, 'goal', goalId, {
                    linkedTargetsAction: action, targetIds,
                }),
            });
        });
        return this.get(workspaceId, goalId, viewer);
    }

    async restore(workspaceId: string, goalId: string, viewer: Viewer, restoreLinkedTargets: boolean) {
        await this.prisma.$transaction(async (tx) => {
            const goal = await this.lockVisible(tx, workspaceId, goalId, viewer);
            if (!goal.archivedAt) return;

            const targets = restoreLinkedTargets
                ? await tx.target.findMany({ where: { goalId, archivedAt: goal.archivedAt }, select: { id: true } })
                : [];
            const targetIds = targets.map((t) => t.id);
            await tx.target.updateMany({ where: { id: { in: targetIds } }, data: { archivedAt: null } });
            await tx.goal.update({
                where: { id: goalId },
                data: {
                    status: goal.archivedFromStatus ?? GoalStatus.ACTIVE,
                    archivedFromStatus: null,
                    archivedAt: null,
                },
            });
            await tx.auditLog.createMany({
                data: [
                    this.audit(workspaceId, viewer, AuditAction.GOAL_RESTORED, 'goal', goalId, { targetIds }),
                    ...targetIds.map((id) => this.audit(workspaceId, viewer, AuditAction.TARGET_RESTORED, 'target', id, { goalId })),
                ],
            });
        });
        return this.get(workspaceId, goalId, viewer);
    }

    /** The goal, its steps and its check-ins go. Its targets, and everything recorded on them, never do. */
    async remove(workspaceId: string, goalId: string, viewer: Viewer, action: LinkedTargetsAction) {
        await this.prisma.$transaction(async (tx) => {
            const goal = await this.lockVisible(tx, workspaceId, goalId, viewer);
            const targetIds = await this.releaseTargets(tx, goal, viewer, action, new Date(), false);
            const checkIns = await tx.goalCheckIn.count({ where: { goalId } });
            await tx.goal.delete({ where: { id: goalId } });
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_DELETED, 'goal', goalId, {
                    title: goal.title, linkedTargetsAction: action, targetIds, checkIns,
                }),
            });
        });
    }

    // ─── Targets ───────────────────────────────────────

    /** Link a standalone target or make a new one. The first turns any goal into a financial one. */
    async addTarget(workspaceId: string, goalId: string, viewer: Viewer, dto: AddGoalTargetDto) {
        await assertWorkspaceFeature(workspaceId, 'TARGETS', viewer.userId, { db: this.prisma });

        await this.change(workspaceId, goalId, viewer, async (tx, goal, now) => {
            const linked = await tx.target.findMany({
                where: { goalId },
                select: { id: true, archivedAt: true, currency: true },
            });
            if (dto.existingTargetId && linked.some((t) => t.id === dto.existingTargetId)) {
                return { result: undefined, recheck: false };
            }
            if (linked.length >= MAX_TARGETS) {
                throw new AppError(`A goal can have at most ${MAX_TARGETS} targets.`, 400, 'LIMIT_REACHED');
            }

            const target = dto.existingTargetId
                ? await this.takeTarget(tx, workspaceId, goal, dto.existingTargetId)
                : await this.newTarget(tx, workspaceId, goal, viewer, dto.target!, now);
            if (linked.some((t) => t.currency !== target.currency)) {
                throw new AppError("This target is in another currency than the goal's others.", 400, 'CURRENCY_MISMATCH');
            }

            // On its own it is the goal's money side: they share a deadline from
            // now on. The start only moves if it has to.
            const only = linked.every((t) => t.archivedAt !== null);
            await tx.goal.update({
                where: { id: goalId },
                data: {
                    trackingMode: GoalTrackingMode.FINANCIAL,
                    ...(only && {
                        primaryTargetId: target.id,
                        targetDate: target.endDate,
                        ...(target.startDate < goal.startDate && { startDate: target.startDate }),
                        ...(goal.targetDate?.getTime() !== target.endDate.getTime() && { deadlineSoonNotifiedAt: null }),
                    }),
                },
            });
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_TARGET_LINKED, 'goal', goalId, {
                    targetId: target.id,
                    created: !dto.existingTargetId,
                    ...(goal.trackingMode !== GoalTrackingMode.FINANCIAL && { upgradedFrom: goal.trackingMode }),
                }),
            });
            return { result: undefined, recheck: true };
        });
        return this.get(workspaceId, goalId, viewer);
    }

    async unlinkTarget(workspaceId: string, goalId: string, targetId: string, viewer: Viewer) {
        await this.change(workspaceId, goalId, viewer, async (tx, goal) => {
            const { count: unlinked } = await tx.target.updateMany({
                where: { id: targetId, workspaceId, goalId },
                data: { goalId: null },
            });
            if (unlinked === 0) throw new NotFoundError('Target');
            if (goal.primaryTargetId === targetId) {
                await tx.goal.update({ where: { id: goalId }, data: { primaryTargetId: null } });
            }
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_TARGET_UNLINKED, 'goal', goalId, { targetId }),
            });
            return { result: undefined, recheck: true };
        });
        return this.get(workspaceId, goalId, viewer);
    }

    // ─── Milestones ────────────────────────────────────

    async addMilestone(workspaceId: string, goalId: string, viewer: Viewer, dto: CreateMilestoneDto) {
        const threshold = dto.autoThresholdPercent ?? null;
        const id = await this.change(workspaceId, goalId, viewer, async (tx, goal) => {
            this.assertRoomForMilestones(goal, 1);
            if (threshold !== null) {
                this.assertHasCheckpoints(goal.trackingMode);
                if (goal.milestones.some((m) => m.autoThresholdPercent === threshold)) {
                    throw new AppError(`There is already a checkpoint at ${threshold}%.`, 409, 'CHECKPOINT_EXISTS');
                }
            }
            const created = await tx.goalMilestone.create({
                data: { goalId, title: dto.title, autoThresholdPercent: threshold, sortOrder: nextPosition(goal) },
            });
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_MILESTONE_CREATED, 'goal_milestone', created.id, {
                    goalId, title: dto.title, autoThresholdPercent: threshold,
                }),
            });
            return { result: created.id, recheck: goal.trackingMode === GoalTrackingMode.MILESTONE };
        });
        return this.milestone(workspaceId, goalId, viewer, id);
    }

    /** Add whichever of the 25, 50, 75 and 100% checkpoints are missing. */
    async generateQuartiles(workspaceId: string, goalId: string, viewer: Viewer) {
        await this.change(workspaceId, goalId, viewer, async (tx, goal) => {
            this.assertHasCheckpoints(goal.trackingMode);
            const missing = QUARTILES.filter((percent) => !goal.milestones.some((m) => m.autoThresholdPercent === percent));
            if (missing.length > 0) {
                this.assertRoomForMilestones(goal, missing.length);
                const first = nextPosition(goal);
                await tx.goalMilestone.createMany({
                    data: missing.map((percent, i) => ({ goalId, sortOrder: first + i, ...checkpoint(percent) })),
                });
                await tx.auditLog.create({
                    data: this.audit(workspaceId, viewer, AuditAction.GOAL_MILESTONE_CREATED, 'goal', goalId, { checkpoints: missing }),
                });
            }
            return { result: undefined, recheck: false };
        });
        return this.milestones(workspaceId, goalId, viewer);
    }

    async updateMilestone(
        workspaceId: string, goalId: string, milestoneId: string, viewer: Viewer, dto: UpdateMilestoneDto,
    ) {
        await this.change(workspaceId, goalId, viewer, async (tx, goal, now) => {
            const existing = goal.milestones.find((m) => m.id === milestoneId);
            if (!existing) throw new NotFoundError('Milestone');
            if ((dto.title !== undefined || dto.sortOrder !== undefined) && !this.manages(viewer)) {
                throw new AuthorizationError('Only a manager can rename or move steps.');
            }
            if (dto.completed !== undefined) {
                this.assertCanRecord(goal, viewer);
                if (existing.autoThresholdPercent !== null) {
                    await this.assertCanUntick(tx, workspaceId, goal, existing.autoThresholdPercent, dto.completed);
                }
            }

            const toggled = dto.completed !== undefined && dto.completed !== (existing.completedAt !== null);
            await tx.goalMilestone.update({
                where: { id: milestoneId },
                data: {
                    ...(dto.title !== undefined && { title: dto.title }),
                    ...(toggled && {
                        completedAt: dto.completed ? now : null,
                        completedById: dto.completed ? viewer.userId : null,
                    }),
                },
            });
            if (dto.sortOrder !== undefined) await this.moveMilestone(tx, goal, milestoneId, dto.sortOrder);
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_MILESTONE_UPDATED, 'goal_milestone', milestoneId, {
                    goalId, before: { title: existing.title, completed: existing.completedAt !== null }, after: dto,
                }),
            });
            return { result: undefined, recheck: toggled && !dto.completed };
        });
        return this.milestone(workspaceId, goalId, viewer, milestoneId);
    }

    async removeMilestone(workspaceId: string, goalId: string, milestoneId: string, viewer: Viewer) {
        await this.change(workspaceId, goalId, viewer, async (tx, goal) => {
            const existing = goal.milestones.find((m) => m.id === milestoneId);
            if (!existing) throw new NotFoundError('Milestone');
            await tx.goalMilestone.delete({ where: { id: milestoneId } });
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_MILESTONE_DELETED, 'goal_milestone', milestoneId, {
                    goalId, title: existing.title, completed: existing.completedAt !== null,
                }),
            });
            return { result: undefined, recheck: goal.trackingMode === GoalTrackingMode.MILESTONE };
        });
    }

    // ─── Check-ins ─────────────────────────────────────

    async listCheckIns(workspaceId: string, goalId: string, viewer: Viewer, query: CheckInListQuery) {
        return this.checkInPage(await this.findVisible(this.prisma, workspaceId, goalId, viewer), viewer, query);
    }

    async recordCheckIn(workspaceId: string, goalId: string, viewer: Viewer, dto: CreateCheckInDto) {
        const { goal, row } = await this.change(workspaceId, goalId, viewer, async (tx, goal, now) => {
            this.assertMetric(goal);
            this.assertCanRecord(goal, viewer);
            await this.assertCheckInDate(tx, goal, dto.date, now);
            const row = await tx.goalCheckIn.create({
                data: {
                    goalId,
                    date: toDateColumn(dto.date),
                    kind: dto.kind as GoalCheckInKind,
                    value: new Decimal(dto.value),
                    note: dto.note || null,
                    recordedById: viewer.userId,
                },
                include: CHECK_IN_INCLUDE,
            });
            await this.assertNotBelowZero(tx, goalId);
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_CHECK_IN_RECORDED, 'goal_check_in', row.id, {
                    goalId, date: dto.date, kind: dto.kind, value: dto.value,
                }),
            });
            return { result: { goal, row }, recheck: false };
        });
        return this.toCheckInView(row, goal, viewer);
    }

    async updateCheckIn(workspaceId: string, goalId: string, checkInId: string, viewer: Viewer, dto: UpdateCheckInDto) {
        const { goal, row } = await this.change(workspaceId, goalId, viewer, async (tx, goal, now) => {
            const existing = await this.editableCheckIn(tx, goal, checkInId, viewer);
            if (dto.date !== undefined) await this.assertCheckInDate(tx, goal, dto.date, now);
            const row = await tx.goalCheckIn.update({
                where: { id: checkInId },
                data: {
                    ...(dto.date !== undefined && { date: toDateColumn(dto.date) }),
                    ...(dto.kind !== undefined && { kind: dto.kind as GoalCheckInKind }),
                    ...(dto.value !== undefined && { value: new Decimal(dto.value) }),
                    ...(dto.note !== undefined && { note: dto.note || null }),
                },
                include: CHECK_IN_INCLUDE,
            });
            await this.assertNotBelowZero(tx, goalId);
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_CHECK_IN_UPDATED, 'goal_check_in', checkInId, {
                    goalId,
                    before: {
                        date: dateOf(existing.date), kind: existing.kind, value: existing.value.toString(), note: existing.note,
                    },
                    after: dto,
                }),
            });
            const before = signedValue(existing.kind, existing.value);
            return { result: { goal, row }, recheck: setsBack(goal, signedValue(row.kind, row.value).sub(before)) };
        });
        return this.toCheckInView(row, goal, viewer);
    }

    async deleteCheckIn(workspaceId: string, goalId: string, checkInId: string, viewer: Viewer) {
        await this.change(workspaceId, goalId, viewer, async (tx, goal) => {
            const existing = await this.editableCheckIn(tx, goal, checkInId, viewer);
            await tx.goalCheckIn.delete({ where: { id: checkInId } });
            await this.assertNotBelowZero(tx, goalId);
            await tx.auditLog.create({
                data: this.audit(workspaceId, viewer, AuditAction.GOAL_CHECK_IN_DELETED, 'goal_check_in', checkInId, {
                    goalId, date: dateOf(existing.date), kind: existing.kind, value: existing.value.toString(), note: existing.note,
                }),
            });
            return { result: undefined, recheck: setsBack(goal, signedValue(existing.kind, existing.value).negated()) };
        });
    }

    // ─── Scheduled ─────────────────────────────────────

    /**
     * Notice financial goals their targets have moved, and deadlines coming up.
     * Safe on every replica: each piece of news is claimed with a conditional
     * update before it is sent. Behind-pace alerts and reminders to record are
     * the target's own (TargetsService.processScheduled).
     */
    async processScheduled(now = new Date()) {
        const candidates = await this.prisma.goal.findMany({
            where: {
                status: GoalStatus.ACTIVE,
                workspace: { isActive: true },
                // A day either side covers every timezone; exact checks follow.
                startDate: { lte: new Date(now.getTime() + DAY_MS) },
                OR: [
                    {
                        trackingMode: GoalTrackingMode.FINANCIAL,
                        OR: [
                            { achievedAt: null },
                            { milestones: { some: { completedAt: null, autoThresholdPercent: { not: null } } } },
                            // Reached, but an entry behind it may have been corrected since.
                            { targets: { some: { archivedAt: null, ...ONLY_FALLS_BY_CORRECTION } } },
                        ],
                    },
                    {
                        alertsEnabled: true,
                        deadlineSoonNotifiedAt: null,
                        targetDate: {
                            gte: new Date(now.getTime() - 2 * DAY_MS),
                            lte: new Date(now.getTime() + (DEADLINE_SOON_DAYS + 1) * DAY_MS),
                        },
                    },
                ],
            },
            select: { id: true, workspaceId: true },
        });

        const done = { achieved: 0, deadlineSoon: 0 };
        for (const { id, workspaceId } of await keepWhereFeatureEnabled('GOALS', candidates, (g) => g.workspaceId, this.prisma)) {
            try {
                const { achieved, soon } = await this.prisma.$transaction(async (tx) => {
                    await lockGoal(tx, id);
                    const stillActive = await tx.goal.count({ where: { id, status: GoalStatus.ACTIVE } });
                    if (stillActive === 0) return { achieved: null, soon: null };
                    return {
                        achieved: await this.settle(tx, workspaceId, id, now, await this.onlyFallsByCorrection(tx, id)),
                        soon: await this.claimDeadline(tx, workspaceId, id, now),
                    };
                });
                if (await this.announce(achieved)) done.achieved += 1;
                if (soon) {
                    await this.notify(soon.goal, NotificationType.GOAL_DEADLINE_SOON, soon.groupKey, soon.message, false);
                    done.deadlineSoon += 1;
                }
            } catch (error) {
                logger.error('[Goals] Scheduled check failed', { goalId: id, error: (error as Error).message });
            }
        }
        return done;
    }

    /**
     * The books don't say when an entry behind a goal is corrected, so the pass
     * has to notice. It can when a lower figure means nothing else: money in
     * only falls when an entry is changed or reversed. After costs, or with
     * amounts recorded by hand, it also falls when money is really spent.
     */
    private async onlyFallsByCorrection(tx: Tx, goalId: string): Promise<boolean> {
        const live = await tx.target.findMany({
            where: { goalId, archivedAt: null }, select: { source: true, metric: true },
        });
        return live.length > 0 && live.every((t) =>
            t.source === ONLY_FALLS_BY_CORRECTION.source && t.metric === ONLY_FALLS_BY_CORRECTION.metric);
    }

    private async claimDeadline(tx: Tx, workspaceId: string, goalId: string, now: Date) {
        const goal = await tx.goal.findUniqueOrThrow({ where: { id: goalId }, include: GOAL_INCLUDE });
        if (!goal.alertsEnabled || goal.deadlineSoonNotifiedAt || !goal.targetDate) return null;
        const { today, measured: [{ progress }] } = await this.measure(workspaceId, [goal], SYSTEM, { db: tx, now });
        const targetDate = dateOf(goal.targetDate);
        const daysAway = daysInclusive(today, targetDate) - 1;
        if (progress.reached || today < dateOf(goal.startDate) || daysAway < 0 || daysAway > DEADLINE_SOON_DAYS) return null;

        const { count: claimed } = await tx.goal.updateMany({
            where: { id: goalId, deadlineSoonNotifiedAt: null },
            data: { deadlineSoonNotifiedAt: now },
        });
        if (claimed === 0) return null;
        const when = daysAway === 0 ? 'today' : daysAway === 1 ? 'tomorrow' : `in ${daysAway} days`;
        return {
            goal,
            groupKey: `goal:${goalId}:deadline:${targetDate}`,
            message: {
                title: `Due ${when}: ${goal.title}`,
                body: `The deadline is ${targetDate}. You're ${progress.percent}% of the way there.`,
            },
        };
    }

    // ─── Changing and settling ─────────────────────────

    /**
     * One change to one goal: lock it, make sure it may be changed, do the
     * work, then settle what the change reached. News goes out only once it is
     * committed.
     *
     * `recheck` is for changes that can make what was reached untrue:
     * correcting a record downwards, or changing what the goal asks for.
     */
    private async change<T>(
        workspaceId: string,
        goalId: string,
        viewer: Viewer,
        work: (tx: Tx, goal: GoalRow, now: Date) => Promise<{ result: T; recheck: boolean }>,
    ): Promise<T> {
        const { result, news } = await this.prisma.$transaction(async (tx) => {
            const now = new Date();
            const goal = await this.lockVisible(tx, workspaceId, goalId, viewer);
            if (goal.archivedAt) throw new AppError('Restore the goal to change it.', 400, 'GOAL_ARCHIVED');
            const outcome = await work(tx, goal, now);
            return { result: outcome.result, news: await this.settle(tx, workspaceId, goalId, now, outcome.recheck) };
        });
        await this.announce(news);
        return result;
    }

    /**
     * Stamp what the goal has got to: checkpoints it has passed and, the first
     * time it is at 100%, `achievedAt`. Returns the goal if that is news. With
     * `recheck`, first takes back what is no longer true, unless its last live
     * target is gone and there is nothing left to ask (as in
     * TargetsService.recheckGoal).
     */
    private async settle(tx: Tx, workspaceId: string, goalId: string, now: Date, recheck: boolean): Promise<Measured | null> {
        const goal = await tx.goal.findUniqueOrThrow({ where: { id: goalId }, include: GOAL_INCLUDE });
        const { measured: [measured] } = await this.measure(workspaceId, [goal], SYSTEM, { db: tx, now });
        const { percent, reached } = measured.progress;

        const measurable = goal.trackingMode !== GoalTrackingMode.FINANCIAL || measured.targets.some((t) => !t.archivedAt);
        if (recheck && measurable) await takeBack(tx, goalId, { percent, reached });

        await tx.goalMilestone.updateMany({
            where: { goalId, completedAt: null, autoThresholdPercent: { lte: Math.floor(percent) } },
            data: { completedAt: now },
        });
        if (!reached) return null;
        const { count: claimed } = await tx.goal.updateMany({
            where: { id: goalId, achievedAt: null, status: { not: GoalStatus.ARCHIVED } },
            data: { achievedAt: now },
        });
        return claimed > 0 ? measured : null;
    }

    /** Where these goals stand, in the order given. Inside a transaction, with its changes. */
    private async measure(
        workspaceId: string,
        goals: GoalRow[],
        viewer: Viewer,
        { db = this.prisma, now = new Date(), withSeries = false }: { db?: Db; now?: Date; withSeries?: boolean } = {},
    ): Promise<{ today: BusinessDate; measured: Measured[] }> {
        const today = (await clockFor(db, workspaceId)).businessDate(now);
        const targets = await this.targets.linkedTo(workspaceId, goals.map((g) => g.id), viewer, { db, now, withSeries });
        const changes = await this.metricChanges(
            db, goals.filter((g) => g.trackingMode === GoalTrackingMode.METRIC).map((g) => g.id),
        );

        return {
            today,
            measured: goals.map((goal) => {
                const linked = targets.get(goal.id) ?? [];
                return {
                    goal,
                    targets: linked,
                    progress: computeGoalProgress({
                        trackingMode: goal.trackingMode,
                        closed: goal.status === GoalStatus.COMPLETED || goal.archivedFromStatus === GoalStatus.COMPLETED,
                        achievedBefore: goal.achievedAt !== null,
                        startDate: dateOf(goal.startDate),
                        targetDate: goal.targetDate && dateOf(goal.targetDate),
                        today,
                        targets: linked.map((t) => ({ ...t, archived: t.archivedAt !== null })),
                        metric: goal.trackingMode === GoalTrackingMode.METRIC
                            ? {
                                unit: goal.metricUnit!,
                                startValue: new Decimal(goal.metricStartValue!),
                                targetValue: new Decimal(goal.metricTargetValue!),
                                change: changes.get(goal.id) ?? new Decimal(0),
                            }
                            : null,
                        milestones: goal.milestones,
                    }),
                };
            }),
        };
    }

    /** Additions less reductions, for each goal that has check-ins. */
    private async metricChanges(db: Db, goalIds: string[]): Promise<Map<string, Decimal>> {
        const changes = new Map<string, Decimal>();
        if (goalIds.length === 0) return changes;
        const sums = await db.goalCheckIn.groupBy({
            by: ['goalId', 'kind'],
            where: { goalId: { in: goalIds } },
            _sum: { value: true },
        });
        for (const row of sums) {
            const value = signedValue(row.kind, new Decimal(row._sum.value ?? 0));
            changes.set(row.goalId, (changes.get(row.goalId) ?? new Decimal(0)).add(value));
        }
        return changes;
    }

    // ─── Telling people ────────────────────────────────

    /** "Goal achieved", if settling found it so. Says whether anyone was told. */
    private async announce(news: Measured | null): Promise<boolean> {
        if (!news || !news.goal.alertsEnabled) return false;
        const { goal, progress } = news;
        const { financial, metric } = progress;
        const steps = goal.milestones.length;
        const body = financial
            ? `You reached ${formatAmount(financial.achieved, financial.currency)} of ${formatAmount(financial.amount, financial.currency)}.`
            : metric
                ? `You got to ${metric.currentValue} ${metric.unit}, from ${metric.startValue}.`
                : goal.status !== GoalStatus.COMPLETED && steps > 0
                    ? `${steps === 1 ? 'Its one step is' : `All ${steps} steps are`} done.`
                    : 'It was marked as complete.';
        try {
            await this.notify(goal, NotificationType.GOAL_ACHIEVED, `goal:${goal.id}:achieved`, {
                title: `Goal achieved: ${goal.title}`, body,
            }, true);
        } catch (error) {
            // The change itself is saved; failing to tell someone mustn't undo it.
            logger.error('[Goals] Could not announce a goal', { goalId: goal.id, error: (error as Error).message });
        }
        return true;
    }

    private async notify(
        goal: GoalRow,
        type: NotificationType,
        groupKey: string,
        message: { title: string; body: string },
        includeSetter: boolean,
    ): Promise<void> {
        for (const user of await alertRecipients(this.prisma, goal, includeSetter)) {
            NotificationsService.dispatch({
                type,
                userId: user.id,
                workspaceId: goal.workspaceId,
                title: message.title,
                body: message.body,
                entityType: NotificationEntityType.GOAL,
                entityId: goal.id,
                groupKey,
            });
            if (goal.emailAlerts) {
                // Not awaited: this can run inside a request, and a slow mail
                // server shouldn't hold up someone's check-in.
                void sendEmail({
                    to: user.email,
                    subject: message.title,
                    html: goalAlertEmailTemplate({
                        firstName: user.firstName,
                        ...message,
                        url: `${config.APP_URL.replace(/\/+$/, '')}/goals/${goal.id}`,
                    }),
                }).catch((error: Error) => logger.error('[Goals] Alert email failed', { goalId: goal.id, error: error.message }));
            }
        }
    }

    // ─── Who may ───────────────────────────────────────

    private seesAll(viewer: Viewer) {
        return hasWorkspacePermission(viewer.role, WorkspacePermission.ACCESS_ALL_CASHBOOKS);
    }

    private manages(viewer: Viewer) {
        return hasWorkspacePermission(viewer.role, WorkspacePermission.MANAGE_TARGETS);
    }

    /** Tick steps and check in: the person the goal is for, and managers. */
    private canRecord(goal: GoalRow, viewer: Viewer) {
        return !goal.archivedAt && (goal.assigneeId === viewer.userId || this.manages(viewer));
    }

    private assertCanRecord(goal: GoalRow, viewer: Viewer) {
        if (!this.canRecord(goal, viewer)) {
            throw new AuthorizationError('Only the person this goal is for, or a manager, can record progress on it.');
        }
    }

    private canEditCheckIn(goal: GoalRow, recordedById: string, viewer: Viewer) {
        return this.canRecord(goal, viewer) && (recordedById === viewer.userId || this.manages(viewer));
    }

    private async findVisible(db: Db, workspaceId: string, goalId: string, viewer: Viewer): Promise<GoalRow> {
        const goal = await db.goal.findFirst({ where: { id: goalId, workspaceId }, include: GOAL_INCLUDE });
        // Not found and not allowed answer the same, so ids cannot be probed.
        if (!goal || (!this.seesAll(viewer) && goal.assigneeId !== viewer.userId)) throw new NotFoundError('Goal');
        return goal;
    }

    /** Checked before the lock, so nobody can hold up a goal they can't see; read again under it. */
    private async lockVisible(tx: Tx, workspaceId: string, goalId: string, viewer: Viewer): Promise<GoalRow> {
        await this.findVisible(tx, workspaceId, goalId, viewer);
        await lockGoal(tx, goalId);
        return this.findVisible(tx, workspaceId, goalId, viewer);
    }

    /**
     * Every category among the goals the viewer may see, whatever their status
     * or the list's filters. Each once, spelt as its first goal has it.
     */
    private async categories(workspaceId: string, viewer: Viewer) {
        const found = await this.prisma.goal.groupBy({
            by: ['category'],
            where: { workspaceId, ...(!this.seesAll(viewer) && { assigneeId: viewer.userId }) },
            _min: { createdAt: true },
            orderBy: [{ _min: { createdAt: 'asc' } }, { category: 'asc' }],
        });
        const names = new Map<string, string>();
        for (const { category } of found) {
            const key = category.toLowerCase();
            if (!names.has(key)) names.set(key, category);
        }
        return [...names.values()].sort((a, b) => a.localeCompare(b, 'en'));
    }

    /**
     * A category as another of the workspace's goals already spells it, so that
     * "real estate" joins "Real Estate". The goal being changed doesn't count:
     * with no other in its category, its spelling can be corrected.
     */
    private async asSpelt(tx: Tx, workspaceId: string, category: string, goalId?: string) {
        const other = await tx.goal.findFirst({
            where: { workspaceId, category: sameCategory(category), ...(goalId && { id: { not: goalId } }) },
            orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
            select: { category: true },
        });
        return other?.category ?? category;
    }

    /** The projects these goals link to that the viewer may open, with how their tasks stand. */
    private async visibleProjects(workspaceId: string, viewer: Viewer, goals: GoalRow[], db: Db = this.prisma) {
        const ids = [...new Set(goals.flatMap((g) => g.linkedProjectId ?? []))];
        const views = new Map<string, ProjectView>();
        if (ids.length === 0) return views;
        if (!(await checkWorkspaceFeature(workspaceId, 'PROJECTS_TASKS', viewer.userId, { db })).enabled) return views;

        const projects = await db.project.findMany({
            where: { id: { in: ids }, ...this.projectsOf(workspaceId, viewer) },
            select: { id: true, name: true, status: true },
        });
        const tasks = await db.task.groupBy({
            by: ['projectId', 'status'],
            where: { projectId: { in: projects.map((p) => p.id) } },
            _count: { _all: true },
        });
        for (const project of projects) {
            const own = tasks.filter((t) => t.projectId === project.id);
            const total = own.reduce((n, t) => n + t._count._all, 0);
            const done = own.find((t) => t.status === TaskStatus.DONE)?._count._all ?? 0;
            views.set(project.id, { ...project, tasks: { total, done } });
        }
        return views;
    }

    /** The same reach as the projects screen: every project for MANAGE_PROJECTS, otherwise their own. */
    private projectsOf(workspaceId: string, viewer: Viewer): Prisma.ProjectWhereInput {
        return {
            workspaceId,
            ...(!hasWorkspacePermission(viewer.role, WorkspacePermission.MANAGE_PROJECTS) && {
                members: { some: { userId: viewer.userId } },
            }),
        };
    }

    private async assertProject(workspaceId: string, viewer: Viewer, projectId: string | null) {
        if (!projectId) return;
        await assertWorkspaceFeature(workspaceId, 'PROJECTS_TASKS', viewer.userId, { db: this.prisma });
        const project = await this.prisma.project.findFirst({
            where: { id: projectId, ...this.projectsOf(workspaceId, viewer) },
            select: { id: true },
        });
        if (!project) throw new NotFoundError('Project');
    }

    // ─── Rules ─────────────────────────────────────────

    /** Fields that belong to one tracking mode are refused on another, not silently dropped. */
    private assertModeFields(
        mode: GoalTrackingMode,
        dto: {
            metricUnit?: string; metricStartValue?: string; metricTargetValue?: string; metricDirection?: string;
            target?: object; autoGenerateQuartiles?: boolean;
        },
    ) {
        const refuse = (message: string) => { throw new AppError(message, 400, 'INVALID_MODE_FIELD'); };
        const metric = [dto.metricUnit, dto.metricStartValue, dto.metricTargetValue, dto.metricDirection];
        if (mode !== GoalTrackingMode.METRIC && metric.some((value) => value !== undefined)) {
            refuse('A unit with start and target values is for goals tracked by a number.');
        }
        if (mode !== GoalTrackingMode.FINANCIAL && dto.target) refuse('An amount of money is for financial goals.');
        if (dto.autoGenerateQuartiles) this.assertHasCheckpoints(mode);
    }

    private assertHasCheckpoints(mode: GoalTrackingMode) {
        if (mode === GoalTrackingMode.MILESTONE) {
            throw new AppError('Percentage checkpoints are for goals tracked by money or a number.', 400, 'INVALID_MODE_FIELD');
        }
    }

    private assertDates(mode: GoalTrackingMode, startDate: BusinessDate, targetDate: BusinessDate | null) {
        if (targetDate === null) {
            if (mode !== GoalTrackingMode.FINANCIAL) return;
            throw new AppError('A financial goal needs a target date.', 400, 'TARGET_DATE_REQUIRED');
        }
        if (targetDate < startDate) {
            throw new AppError('The target date must be on or after the start date.', 400, 'INVALID_PERIOD');
        }
    }

    private metricColumns(metric: { unit?: string; startValue: string; targetValue?: string; direction?: string }) {
        const refuse = (message: string) => new AppError(message, 400, 'INVALID_METRIC');
        if (!metric.unit) throw refuse('Say what you are counting, like "books" or "kg".');
        if (metric.targetValue === undefined) throw refuse('Say what number you want to get to.');
        const startValue = new Decimal(metric.startValue);
        const targetValue = new Decimal(metric.targetValue);
        if (startValue.eq(targetValue)) throw refuse('The start and target are the same, so there is nothing to do.');
        const direction = directionOf(startValue, targetValue);
        if (metric.direction !== undefined && metric.direction !== direction) {
            throw refuse(direction === 'INCREASE'
                ? 'The target is above the start, so this goal goes up.'
                : 'The target is below the start, so this goal goes down.');
        }
        return {
            metricUnit: metric.unit,
            metricStartValue: startValue,
            metricTargetValue: targetValue,
            metricDirection: direction as GoalMetricDirection,
        };
    }

    private assertMetric(goal: GoalRow) {
        if (goal.trackingMode !== GoalTrackingMode.METRIC) {
            throw new AppError('Check-ins are for goals tracked by a number.', 400, 'NOT_METRIC_GOAL');
        }
    }

    private async assertCheckInDate(tx: Tx, goal: GoalRow, date: BusinessDate, now: Date) {
        const today = (await clockFor(tx, goal.workspaceId)).businessDate(now);
        const start = dateOf(goal.startDate);
        const refuse = (message: string) => { throw new AppError(message, 400, 'INVALID_RECORD_DATE'); };
        if (date > today) refuse("You can't check in for a day that hasn't happened yet.");
        if (today < start) refuse("This goal hasn't started yet.");
        // No end: finishing late still counts.
        if (date < start) refuse(`Pick a day from ${start} to ${today}.`);
    }

    private async assertCheckInsFit(tx: Tx, goalId: string, startDate: BusinessDate) {
        const outside = await tx.goalCheckIn.count({ where: { goalId, date: { lt: toDateColumn(startDate) } } });
        if (outside > 0) {
            throw new AppError(
                `${count(outside, 'check-in')} would fall before the new start date. Move or delete ${outside === 1 ? 'it' : 'them'} first.`,
                400,
                'RECORDS_OUTSIDE_PERIOD',
            );
        }
    }

    /** What is being counted can't go below nothing. The goal's lock keeps two reductions from both passing. */
    private async assertNotBelowZero(tx: Tx, goalId: string) {
        const goal = await tx.goal.findUniqueOrThrow({ where: { id: goalId }, select: { metricStartValue: true, metricUnit: true } });
        const change = (await this.metricChanges(tx, [goalId])).get(goalId) ?? new Decimal(0);
        const current = new Decimal(goal.metricStartValue ?? 0).add(change);
        if (current.lt(0)) {
            throw new AppError(`That would take it below zero (${plain(current)} ${goal.metricUnit ?? ''}).`, 400, 'METRIC_BELOW_ZERO');
        }
    }

    private async editableCheckIn(tx: Tx, goal: GoalRow, checkInId: string, viewer: Viewer) {
        this.assertMetric(goal);
        const row = await tx.goalCheckIn.findFirst({ where: { id: checkInId, goalId: goal.id } });
        if (!row) throw new NotFoundError('Check-in');
        if (!this.canEditCheckIn(goal, row.recordedById, viewer)) {
            throw new AuthorizationError('Only whoever recorded this, or a manager, can change it.');
        }
        return row;
    }

    // ─── Targets, inside a change ──────────────────────

    private targetFor(
        goal: { title: string; category: string; assigneeId: string | null; alertsEnabled: boolean; emailAlerts: boolean },
        money: NonNullable<CreateGoalDto['target']>,
        period: { startDate: BusinessDate; endDate: BusinessDate },
        name = goal.title,
    ): CreateTargetDto {
        return {
            name,
            source: money.source ?? (goal.category.toLowerCase() === 'business' ? 'BOOKS' : 'MANUAL'),
            metric: money.metric,
            amount: money.amount,
            period: { kind: 'custom', ...period },
            workingDays: money.workingDays,
            cashbookIds: money.cashbookIds,
            assigneeId: goal.assigneeId,
            openingAmount: money.openingAmount,
            openingDate: money.openingDate,
            // A goal ends. Something that comes round every month is a target of its own.
            repeats: false,
            alertsEnabled: goal.alertsEnabled,
            emailAlerts: goal.emailAlerts,
            remindToRecord: money.remindToRecord,
        };
    }

    private async newTarget(
        tx: Tx, workspaceId: string, goal: GoalRow, viewer: Viewer, dto: NonNullable<AddGoalTargetDto['target']>, now: Date,
    ) {
        const { name, startDate, endDate, ...money } = dto;
        const today = (await clockFor(tx, workspaceId)).businessDate(now);
        const goalStart = dateOf(goal.startDate);
        const end = endDate ?? (goal.targetDate && dateOf(goal.targetDate));
        if (!end) throw new AppError('Say when this target ends; the goal has no target date.', 400, 'TARGET_DATE_REQUIRED');
        const period = { startDate: startDate ?? (today > goalStart ? today : goalStart), endDate: end };
        return this.targets.createWithin(tx, workspaceId, viewer.userId, this.targetFor(goal, money, period, name), goal.id);
    }

    /** Why its target can't be changed through the goal, and what to do instead. */
    private whyNotOneToOne(linked: Array<{ archivedAt: Date | null }>): string {
        const live = linked.filter((t) => !t.archivedAt).length;
        if (linked.length === 0) return 'This goal has no target to change. Add one first.';
        if (live === 0) return 'Restore the target before changing it here.';
        // One, but not the goal's main one: that was unlinked, or is archived.
        if (live === 1) return 'Make this change on the target itself.';
        return 'This goal has more than one target. Make this change on the target itself.';
    }

    private async takeTarget(tx: Tx, workspaceId: string, goal: GoalRow, targetId: string) {
        await tx.$queryRaw`SELECT id FROM targets WHERE id = ${targetId}::uuid AND workspace_id = ${workspaceId}::uuid FOR UPDATE`;
        const target = await tx.target.findFirst({ where: { id: targetId, workspaceId } });
        if (!target) throw new NotFoundError('Target');
        if (target.goalId) throw new AppError('This target already belongs to another goal.', 409, 'TARGET_ALREADY_LINKED');
        if (target.archivedAt) throw new AppError('Restore the target before linking it.', 400, 'TARGET_ARCHIVED');
        if (target.assigneeId !== goal.assigneeId) {
            throw new AppError('A goal and its targets are for the same person. Change who one of them is for first.', 400, 'ASSIGNEE_MISMATCH');
        }
        return tx.target.update({ where: { id: targetId }, data: { goalId: goal.id } });
    }

    /** What archiving or deleting a goal does to its targets. Returns the ones it changed. */
    private async releaseTargets(
        tx: Tx, goal: GoalRow, viewer: Viewer, action: LinkedTargetsAction, now: Date, keepLinks: boolean,
    ): Promise<string[]> {
        const linked = await tx.target.findMany({
            where: { goalId: goal.id }, select: { id: true, archivedAt: true }, orderBy: { id: 'asc' },
        });
        const live = linked.filter((t) => !t.archivedAt).map((t) => t.id);
        if (action === 'ARCHIVE_TARGETS') {
            await tx.target.updateMany({ where: { id: { in: live } }, data: { archivedAt: now } });
            await tx.auditLog.createMany({
                data: live.map((id) => this.audit(goal.workspaceId, viewer, AuditAction.TARGET_ARCHIVED, 'target', id, { goalId: goal.id })),
            });
        }
        if (keepLinks) return live;
        await tx.target.updateMany({ where: { goalId: goal.id }, data: { goalId: null } });
        await tx.goal.update({ where: { id: goal.id }, data: { primaryTargetId: null } });
        return linked.map((t) => t.id);
    }

    // ─── Milestones, inside a change ───────────────────

    private assertRoomForMilestones(goal: GoalRow, adding: number) {
        if (goal.milestones.length + adding > MAX_MILESTONES) {
            throw new AppError(`A goal can have at most ${MAX_MILESTONES} steps.`, 400, 'LIMIT_REACHED');
        }
    }

    /** A checkpoint follows the progress. All that is left to a person is taking back one it is no longer at. */
    private async assertCanUntick(tx: Tx, workspaceId: string, goal: GoalRow, threshold: number, completed: boolean) {
        const { measured: [{ progress }] } = await this.measure(workspaceId, [goal], SYSTEM, { db: tx });
        if (completed) {
            throw new AppError(`This ticks itself when the goal gets to ${threshold}%.`, 400, 'CHECKPOINT_AUTOMATIC');
        }
        if (progress.percent >= threshold) {
            throw new AppError(`The goal is at ${progress.percent}%, so this checkpoint stays ticked.`, 400, 'CHECKPOINT_AUTOMATIC');
        }
    }

    private async moveMilestone(tx: Tx, goal: GoalRow, milestoneId: string, position: number) {
        const ids = goal.milestones.map((m) => m.id).filter((id) => id !== milestoneId);
        ids.splice(Math.min(position, ids.length), 0, milestoneId);
        for (const [sortOrder, id] of ids.entries()) {
            const current = goal.milestones.find((m) => m.id === id)!;
            if (current.sortOrder !== sortOrder) await tx.goalMilestone.update({ where: { id }, data: { sortOrder } });
        }
    }

    // ─── Views ─────────────────────────────────────────

    private audit(
        workspaceId: string, viewer: Viewer, action: AuditAction, resource: string, resourceId: string, details: object,
    ): Prisma.AuditLogCreateManyInput {
        return { userId: viewer.userId, workspaceId, action, resource, resourceId, details: details as Prisma.InputJsonValue };
    }

    private async milestones(workspaceId: string, goalId: string, viewer: Viewer) {
        const goal = await this.findVisible(this.prisma, workspaceId, goalId, viewer);
        const { measured: [measured] } = await this.measure(workspaceId, [goal], viewer);
        return this.milestoneViews(measured);
    }

    private async milestone(workspaceId: string, goalId: string, viewer: Viewer, milestoneId: string) {
        const found = (await this.milestones(workspaceId, goalId, viewer)).find((m) => m.id === milestoneId);
        if (!found) throw new NotFoundError('Milestone');
        return found;
    }

    private milestoneViews({ goal, progress }: Measured) {
        return goal.milestones.map((m) => ({
            id: m.id,
            title: m.title,
            sortOrder: m.sortOrder,
            autoThresholdPercent: m.autoThresholdPercent,
            completed: isMilestoneDone(m, progress.percent),
            completedAt: m.completedAt,
            completedBy: m.completedBy,
        }));
    }

    private async checkInPage(goal: GoalRow, viewer: Viewer, query: CheckInListQuery) {
        const rows = await this.prisma.goalCheckIn.findMany({
            where: { goalId: goal.id },
            include: CHECK_IN_INCLUDE,
            orderBy: [{ date: 'desc' }, { createdAt: 'desc' }, { id: 'desc' }],
            take: query.limit + 1,
            ...(query.cursor && { cursor: { id: query.cursor }, skip: 1 }),
        });
        const page = rows.slice(0, query.limit);
        return {
            data: page.map((row) => this.toCheckInView(row, goal, viewer)),
            nextCursor: rows.length > query.limit ? page[page.length - 1].id : null,
        };
    }

    private toCheckInView(row: CheckInRow, goal: GoalRow, viewer: Viewer) {
        return {
            id: row.id,
            date: dateOf(row.date),
            kind: row.kind,
            value: plain(new Decimal(row.value)),
            note: row.note,
            recordedBy: row.recordedBy,
            createdAt: row.createdAt,
            updatedAt: row.updatedAt,
            canEdit: goal.trackingMode === GoalTrackingMode.METRIC && this.canEditCheckIn(goal, row.recordedById, viewer),
        };
    }

    private toView(measured: Measured, viewer: Viewer, projects: Map<string, ProjectView>) {
        const { goal, targets, progress } = measured;
        const live = targets.filter((t) => !t.archivedAt);
        const project = goal.linkedProjectId ? projects.get(goal.linkedProjectId) ?? null : null;
        const hasMetric = goal.metricUnit !== null;
        return {
            id: goal.id,
            workspaceId: goal.workspaceId,
            title: goal.title,
            description: goal.description,
            category: goal.category,
            trackingMode: goal.trackingMode,
            status: goal.status,
            startDate: dateOf(goal.startDate),
            targetDate: goal.targetDate && dateOf(goal.targetDate),
            why: goal.why,
            obstacle: goal.obstacle,
            obstaclePlan: goal.obstaclePlan,
            metricUnit: goal.metricUnit,
            metricStartValue: goal.metricStartValue && plain(new Decimal(goal.metricStartValue)),
            metricTargetValue: goal.metricTargetValue && plain(new Decimal(goal.metricTargetValue)),
            metricDirection: hasMetric ? goal.metricDirection : null,
            assignee: goal.assignee,
            createdBy: goal.createdBy,
            isMine: goal.assigneeId === viewer.userId,
            alertsEnabled: goal.alertsEnabled,
            emailAlerts: goal.emailAlerts,
            achievedAt: goal.achievedAt,
            archivedAt: goal.archivedAt,
            createdAt: goal.createdAt,
            updatedAt: goal.updatedAt,
            canManage: this.manages(viewer),
            canRecord: this.canRecord(goal, viewer),
            primaryTargetId: goal.primaryTargetId,
            /** The goal and its target are edited as one; see docs/goals-architecture.md §3.2. */
            isOneToOne: live.length === 1 && live[0].id === goal.primaryTargetId,
            progress,
            milestoneCounts: {
                total: goal.milestones.length,
                completed: goal.milestones.filter((m) => isMilestoneDone(m, progress.percent)).length,
            },
            // Hidden together: an id alone would still say there is a project.
            linkedProjectId: project?.id ?? null,
            linkedProject: project,
        };
    }
}

interface ProjectView {
    id: string;
    name: string;
    status: string;
    tasks: { total: number; done: number };
}

const checkpoint = (percent: number) => ({ title: `${percent}% of the way`, autoThresholdPercent: percent });

const nextPosition = (goal: { milestones: { sortOrder: number }[] }) =>
    goal.milestones.reduce((last, m) => Math.max(last, m.sortOrder), -1) + 1;
