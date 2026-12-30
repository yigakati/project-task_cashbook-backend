/**
 * How far along a goal is, and whether that is enough by now.
 *
 * Pure: everything comes in through the arguments, so the arithmetic is tested
 * without a database. The rules are written down in
 * docs/goals-architecture.md §2; this file is their only implementation.
 */
import { Decimal } from '@prisma/client/runtime/library';
import { DateTime } from 'luxon';
import { BusinessDate, Progress, isBehindPace } from '../targets/target-progress';

export type PaceStatus = 'NOT_STARTED' | 'ON_TRACK' | 'AHEAD' | 'BEHIND' | 'COMPLETED';
export type TrackingMode = 'FINANCIAL' | 'METRIC' | 'MILESTONE';
export type MetricDirection = 'INCREASE' | 'DECREASE';

/** One linked target, as TargetsService reports it. */
export interface TargetMeasure {
    amount: string;
    currency: string;
    startDate: BusinessDate;
    endDate: BusinessDate;
    archived: boolean;
    progress: Progress;
}

export interface MetricMeasure {
    unit: string;
    startValue: Decimal;
    targetValue: Decimal;
    /** Additions less reductions, over every check-in. */
    change: Decimal;
}

export interface MilestoneMeasure {
    completedAt: Date | null;
    autoThresholdPercent: number | null;
}

export interface GoalMeasure {
    trackingMode: TrackingMode;
    /** Closed by hand. */
    closed: boolean;
    /** It has been at 100% before; what a goal with no target left goes by. */
    achievedBefore: boolean;
    startDate: BusinessDate;
    targetDate: BusinessDate | null;
    today: BusinessDate;
    targets: TargetMeasure[];
    metric: MetricMeasure | null;
    milestones: MilestoneMeasure[];
}

export interface FinancialProgress {
    currency: string;
    amount: string;
    achieved: string;
    remaining: string;
    startDate: BusinessDate;
    endDate: BusinessDate;
    /** Per working day. Null when no unfinished target has time left. */
    neededPerDay: string | null;
    neededPerWeek: string | null;
    neededPerMonth: string | null;
    targetCount: number;
}

export interface MetricProgress {
    unit: string;
    direction: MetricDirection;
    startValue: string;
    targetValue: string;
    currentValue: string;
    remaining: string;
    /** Where an even pace was by the end of yesterday. Null without a deadline. */
    expectedValue: string | null;
    neededPerDay: string | null;
    neededPerWeek: string | null;
}

export interface GoalProgress {
    /** 0–100, one decimal place, and 100 only once it is really reached. */
    percent: number;
    pace: PaceStatus;
    reached: boolean;
    /** Today and the deadline both counted; 0 once it has passed. Null without one. */
    daysLeft: number | null;
    overdue: boolean;
    financial: FinancialProgress | null;
    metric: MetricProgress | null;
}

/** Ahead: this far over where an even pace would be by tonight. Behind is `isBehindPace`. */
const AHEAD_THRESHOLD = new Decimal('1.10');
/** For a metric, how much of the whole goal counts as ahead or behind. */
const METRIC_TOLERANCE = new Decimal('0.05');
const DAYS_IN_WEEK = 7;
const DAYS_IN_MONTH = 30;

const ZERO = new Decimal(0);
const ONE = new Decimal(1);
const money = (value: Decimal) => value.toDecimalPlaces(2, Decimal.ROUND_HALF_UP).toFixed(2);
/** Up to four places, without the trailing zeros: "24", "0.4615". */
export const plain = (value: Decimal) => value.toDecimalPlaces(4, Decimal.ROUND_HALF_UP).toFixed();
const sum = (values: Decimal[]) => values.reduce((total, value) => total.add(value), ZERO);
const clamp = (value: Decimal, low: Decimal, high: Decimal) => Decimal.max(low, Decimal.min(high, value));

/** Days from one date to another, both counted; 0 when they are the wrong way round. */
export function daysInclusive(from: BusinessDate, to: BusinessDate): number {
    const parse = (date: BusinessDate) => DateTime.fromISO(date, { zone: 'utc' });
    return Math.max(0, Math.round(parse(to).diff(parse(from), 'days').days) + 1);
}

/** Rounded for display, but never up to 100 before it is reached. */
function percentOf(fraction: Decimal, reached: boolean): number {
    if (reached) return 100;
    const rounded = Math.round(clamp(fraction, ZERO, ONE).mul(1000).toNumber()) / 10;
    return Math.min(99.9, rounded);
}

export function computeGoalProgress(goal: GoalMeasure): GoalProgress {
    const { today, targetDate } = goal;
    const daysLeft = targetDate === null ? null : daysInclusive(today, targetDate);
    const measured = measure(goal);

    const finished = measured.reached || goal.closed;
    const overdue = !finished && targetDate !== null && today > targetDate;
    const pace: PaceStatus = finished
        ? 'COMPLETED'
        : overdue
            ? 'BEHIND'
            : today < goal.startDate
                ? 'NOT_STARTED'
                : measured.pace;

    return {
        percent: percentOf(measured.fraction, measured.reached),
        pace,
        reached: measured.reached,
        daysLeft,
        overdue,
        financial: measured.financial,
        metric: measured.metric,
    };
}

interface Measured {
    /** Of the whole goal; may be outside 0–1. */
    fraction: Decimal;
    reached: boolean;
    /** The mode's own opinion, for a goal that is running and not finished. */
    pace: PaceStatus;
    financial: FinancialProgress | null;
    metric: MetricProgress | null;
}

function measure(goal: GoalMeasure): Measured {
    switch (goal.trackingMode) {
        case 'FINANCIAL':
            return measureFinancial(goal);
        case 'METRIC':
            return measureMetric(goal);
        case 'MILESTONE':
            return measureMilestones(goal);
    }
}

// ─── FINANCIAL ─────────────────────────────────────────

/** How far these targets have got between them, as a goal measured by them would say. */
export function standingOf(targets: TargetMeasure[]): Pick<GoalProgress, 'percent' | 'reached'> {
    const { fraction, reached } = addUp(targets);
    return { percent: percentOf(fraction, reached), reached };
}

function addUp(targets: TargetMeasure[]): Pick<Measured, 'fraction' | 'reached'> {
    // Capped one by one: raising twice what one target needed doesn't hide
    // that another has nothing.
    const counted = sum(targets.map((t) => clamp(new Decimal(t.progress.achieved), ZERO, new Decimal(t.amount))));
    return {
        fraction: counted.div(sum(targets.map((t) => new Decimal(t.amount)))),
        reached: targets.every((t) => t.progress.status === 'ACHIEVED'),
    };
}

function measureFinancial(goal: GoalMeasure): Measured {
    // Archived targets only speak for a goal that has nothing else, so tidying
    // away a target that was reached doesn't take the goal back to 0%.
    const live = goal.targets.filter((t) => !t.archived);
    const targets = live.length > 0 ? live : goal.targets;

    if (targets.length === 0) {
        const reached = goal.achievedBefore;
        return { fraction: reached ? ONE : ZERO, reached, pace: 'NOT_STARTED', financial: null, metric: null };
    }

    const amount = sum(targets.map((t) => new Decimal(t.amount)));
    const achieved = sum(targets.map((t) => new Decimal(t.progress.achieved)));

    let perDay: Decimal | null = null;
    let perWeek: Decimal | null = null;
    let perMonth: Decimal | null = null;
    for (const t of targets) {
        if (t.progress.status !== 'ACTIVE' && t.progress.status !== 'UPCOMING') continue;
        const remaining = new Decimal(t.progress.remaining);
        const calendarDays = daysInclusive(goal.today > t.startDate ? goal.today : t.startDate, t.endDate);
        if (t.progress.workingDaysLeft === 0) continue;
        perDay = (perDay ?? ZERO).add(remaining.div(t.progress.workingDaysLeft));
        perWeek = (perWeek ?? ZERO).add(spread(remaining, calendarDays, DAYS_IN_WEEK));
        perMonth = (perMonth ?? ZERO).add(spread(remaining, calendarDays, DAYS_IN_MONTH));
    }

    return {
        ...addUp(targets),
        pace: combinePaces(targets.map(paceOfTarget)),
        financial: {
            currency: targets[0].currency,
            amount: money(amount),
            achieved: money(achieved),
            remaining: money(sum(targets.map((t) => new Decimal(t.progress.remaining)))),
            startDate: targets.map((t) => t.startDate).reduce((a, b) => (a < b ? a : b)),
            endDate: targets.map((t) => t.endDate).reduce((a, b) => (a > b ? a : b)),
            neededPerDay: perDay && money(perDay),
            neededPerWeek: perWeek && money(perWeek),
            neededPerMonth: perMonth && money(perMonth),
            targetCount: targets.length,
        },
        metric: null,
    };
}

/** What a stretch of `days` needs, sharing `remaining` evenly over `daysLeft`; never more than all of it. */
const spread = (remaining: Decimal, daysLeft: number, days: number) =>
    daysLeft <= days ? remaining : remaining.mul(days).div(daysLeft);

export function paceOfTarget({ progress }: Pick<TargetMeasure, 'progress'>): PaceStatus {
    if (progress.status === 'ACHIEVED') return 'COMPLETED';
    if (progress.status === 'UPCOMING') return 'NOT_STARTED';
    if (progress.status === 'ENDED' || isBehindPace(progress)) return 'BEHIND';

    const achieved = new Decimal(progress.achieved);
    if (achieved.lte(0)) return 'NOT_STARTED';
    const expectedTonight = new Decimal(progress.expectedToDate)
        .add(progress.isWorkingDayToday ? progress.plannedPerDay : 0);
    return achieved.gte(expectedTonight.mul(AHEAD_THRESHOLD)) ? 'AHEAD' : 'ON_TRACK';
}

/** A goal is as late as its latest target. */
export function combinePaces(paces: PaceStatus[]): PaceStatus {
    if (paces.includes('BEHIND')) return 'BEHIND';
    const unfinished = paces.filter((p) => p !== 'COMPLETED');
    if (unfinished.length === 0) return 'COMPLETED';
    if (unfinished.every((p) => p === 'AHEAD')) return 'AHEAD';
    // Nothing done anywhere. With one target finished, the goal has started.
    if (paces.every((p) => p === 'NOT_STARTED')) return 'NOT_STARTED';
    return 'ON_TRACK';
}

// ─── METRIC ────────────────────────────────────────────

export const directionOf = (startValue: Decimal, targetValue: Decimal): MetricDirection =>
    targetValue.gt(startValue) ? 'INCREASE' : 'DECREASE';

function measureMetric(goal: GoalMeasure): Measured {
    if (!goal.metric) return { fraction: ZERO, reached: false, pace: 'NOT_STARTED', financial: null, metric: null };

    const { unit, startValue, targetValue, change } = goal.metric;
    const { today, startDate, targetDate } = goal;
    const distance = targetValue.sub(startValue);
    const current = startValue.add(change);
    // Both halves are negative for a DECREASE goal, so one formula serves both.
    const fraction = change.div(distance);
    const reached = fraction.gte(1);
    const remaining = reached ? ZERO : targetValue.sub(current).abs();

    let pace: PaceStatus = change.isZero() ? 'NOT_STARTED' : 'ON_TRACK';
    let expected: Decimal | null = null;
    let neededPerDay: Decimal | null = null;
    let neededPerWeek: Decimal | null = null;

    if (targetDate !== null) {
        const totalDays = daysInclusive(startDate, targetDate);
        const daysThroughToday = Math.min(totalDays, daysInclusive(startDate, today));
        const daysGone = today > targetDate ? totalDays : Math.max(0, daysThroughToday - 1);
        const byYesterday = new Decimal(daysGone).div(totalDays);
        const byTonight = new Decimal(daysThroughToday).div(totalDays);
        expected = startValue.add(distance.mul(byYesterday));

        if (byYesterday.sub(fraction).gte(METRIC_TOLERANCE)) pace = 'BEHIND';
        else if (fraction.sub(byTonight).gte(METRIC_TOLERANCE)) pace = 'AHEAD';

        const daysLeft = daysInclusive(today > startDate ? today : startDate, targetDate);
        if (daysLeft > 0) {
            neededPerDay = remaining.div(daysLeft);
            neededPerWeek = spread(remaining, daysLeft, DAYS_IN_WEEK);
        }
    }

    return {
        fraction,
        reached,
        pace,
        financial: null,
        metric: {
            unit,
            direction: directionOf(startValue, targetValue),
            startValue: plain(startValue),
            targetValue: plain(targetValue),
            currentValue: plain(current),
            remaining: plain(remaining),
            expectedValue: expected && plain(expected),
            neededPerDay: neededPerDay && plain(neededPerDay),
            neededPerWeek: neededPerWeek && plain(neededPerWeek),
        },
    };
}

// ─── MILESTONE ─────────────────────────────────────────

function measureMilestones(goal: GoalMeasure): Measured {
    const total = goal.milestones.length;
    const completed = goal.milestones.filter((m) => m.completedAt !== null).length;
    // Being marked complete is this mode's own measurement, steps or no steps.
    const reached = goal.closed || (total > 0 && completed === total);
    return {
        fraction: total > 0 ? new Decimal(completed).div(total) : ZERO,
        reached,
        // Steps are uneven, so an even pace would say nothing true about them.
        pace: completed === 0 ? 'NOT_STARTED' : 'ON_TRACK',
        financial: null,
        metric: null,
    };
}

/**
 * Whether a step is done: ticked, or a checkpoint the goal is already at but
 * that hasn't been stamped yet (a target can move without the goal being touched).
 */
export const isMilestoneDone = (milestone: MilestoneMeasure, percent: number): boolean =>
    milestone.completedAt !== null
    || (milestone.autoThresholdPercent !== null && percent >= milestone.autoThresholdPercent);
