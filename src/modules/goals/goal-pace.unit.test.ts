/**
 * The arithmetic behind a goal, with no database: how far along it is in each
 * of the three modes, and whether that is enough by now.
 */
import { describe, expect, it } from 'vitest';
import { Decimal } from '@prisma/client/runtime/library';
import { computeProgress, isBehindPace } from '../targets/target-progress';
import {
    combinePaces,
    computeGoalProgress,
    daysInclusive,
    directionOf,
    isMilestoneDone,
    paceOfTarget,
    plain,
    standingOf,
    type GoalMeasure,
    type MetricMeasure,
    type TargetMeasure,
} from './goal-pace';

const START = '2026-06-01';
const END = '2026-06-10'; // ten days
const EVERY_DAY = [1, 2, 3, 4, 5, 6, 7];

const goal = (over: Partial<GoalMeasure> = {}): GoalMeasure => ({
    trackingMode: 'MILESTONE',
    closed: false,
    achievedBefore: false,
    startDate: START,
    targetDate: END,
    today: '2026-06-06',
    targets: [],
    metric: null,
    milestones: [],
    ...over,
});

/** A target as TargetsService would report it, `achieved` recorded on its first day. */
const target = (achieved: string, over: {
    amount?: string; startDate?: string; endDate?: string; today?: string; archived?: boolean; workingDays?: number[];
    on?: string;
} = {}): TargetMeasure => {
    const amount = over.amount ?? '1000';
    const startDate = over.startDate ?? START;
    const endDate = over.endDate ?? END;
    return {
        amount,
        currency: 'UGX',
        startDate,
        endDate,
        archived: over.archived ?? false,
        progress: computeProgress({
            amount: new Decimal(amount),
            startDate,
            endDate,
            workingDays: over.workingDays ?? EVERY_DAY,
            today: over.today ?? '2026-06-06',
            daily: new Map(achieved === '0' ? [] : [[over.on ?? startDate, new Decimal(achieved)]]),
        }),
    };
};
const financial = (targets: TargetMeasure[], over: Partial<GoalMeasure> = {}) =>
    computeGoalProgress(goal({ trackingMode: 'FINANCIAL', targets, ...over }));

const metric = (start: string, end: string, change: string): MetricMeasure => ({
    unit: 'kg', startValue: new Decimal(start), targetValue: new Decimal(end), change: new Decimal(change),
});
const measured = (m: MetricMeasure, over: Partial<GoalMeasure> = {}) =>
    computeGoalProgress(goal({ trackingMode: 'METRIC', metric: m, ...over }));

const step = (done: boolean, autoThresholdPercent: number | null = null) =>
    ({ completedAt: done ? new Date() : null, autoThresholdPercent });

describe('FINANCIAL', () => {
    it('says exactly what its one target says', () => {
        const t = target('500');
        const p = financial([t]);
        expect(p.percent).toBe(t.progress.percent);
        expect(p).toMatchObject({ percent: 50, pace: 'ON_TRACK', reached: false, daysLeft: 5, overdue: false, metric: null });
        expect(p.financial).toEqual({
            currency: 'UGX',
            amount: '1000.00',
            achieved: '500.00',
            remaining: '500.00',
            startDate: START,
            endDate: END,
            neededPerDay: '100.00', // 500 over the 5 days left, today included
            neededPerWeek: '500.00', // five days are less than a week: all of it
            neededPerMonth: '500.00',
            targetCount: 1,
        });
    });

    it('spreads what is left over working days, weeks and months', () => {
        const p = financial([target('0', {
            amount: '3650', startDate: '2026-01-01', endDate: '2026-12-31', today: '2026-01-01', workingDays: [1, 2, 3, 4, 5],
        })], { startDate: '2026-01-01', targetDate: '2026-12-31', today: '2026-01-01' });
        expect(p.financial).toMatchObject({
            neededPerDay: '13.98', // 261 weekdays
            neededPerWeek: '70.00', // 365 days
            neededPerMonth: '300.00',
        });
    });

    it('adds up several targets, over the longest stretch they cover', () => {
        const p = financial([
            target('300'),
            target('1000', { amount: '3000', startDate: '2026-05-20', endDate: '2026-06-30' }),
        ]);
        expect(p.percent).toBe(32.5);
        expect(p.financial).toMatchObject({
            amount: '4000.00', achieved: '1300.00', remaining: '2700.00',
            startDate: '2026-05-20', endDate: '2026-06-30', targetCount: 2,
        });
    });

    it("doesn't let one target's surplus hide what another is missing", () => {
        const p = financial([target('2000'), target('0')]);
        expect(p).toMatchObject({ percent: 50, reached: false, pace: 'BEHIND' });
        // The plain total is still told truthfully.
        expect(p.financial).toMatchObject({ achieved: '2000.00', remaining: '1000.00' });
    });

    it('is reached, at 100 and no more, only when every target is', () => {
        expect(financial([target('1500'), target('1000')])).toMatchObject({ percent: 100, reached: true, pace: 'COMPLETED' });
        expect(financial([target('1000'), target('999.99')])).toMatchObject({ percent: 99.9, reached: false });
    });

    it('counts only live targets, unless archived ones are all it has', () => {
        const live = target('200');
        const archived = target('1000', { archived: true });
        expect(financial([live, archived]).financial).toMatchObject({ amount: '1000.00', achieved: '200.00', targetCount: 1 });
        expect(financial([archived])).toMatchObject({ percent: 100, reached: true });
    });

    it('with no target left, stands where it was known to have got to', () => {
        expect(financial([])).toMatchObject({ percent: 0, reached: false, pace: 'NOT_STARTED', financial: null });
        expect(financial([], { achievedBefore: true })).toMatchObject({ percent: 100, reached: true, pace: 'COMPLETED' });
    });

    it('is behind on the same rule that sends the "behind pace" alert', () => {
        // Five days gone, so an even pace is at 500.
        for (const [achieved, behind] of [['450', true], ['450.01', false], ['500', false]] as const) {
            const t = target(achieved);
            expect(isBehindPace(t.progress), achieved).toBe(behind);
            expect(paceOfTarget(t), achieved).toBe(behind ? 'BEHIND' : 'ON_TRACK');
        }
        // Two days in, nothing recorded: too early to call.
        const early = target('0', { today: '2026-06-03' });
        expect(isBehindPace(early.progress)).toBe(false);
        expect(paceOfTarget(early)).toBe('NOT_STARTED');
    });

    it('is ahead when it is well over where tonight should end', () => {
        expect(paceOfTarget(target('659.99'))).toBe('ON_TRACK'); // 600 by tonight, plus 10%
        expect(paceOfTarget(target('660'))).toBe('AHEAD');
        // The first day's own share is not being ahead.
        expect(paceOfTarget(target('100', { today: START }))).toBe('ON_TRACK');
    });

    it('is behind once a period ended short, and not started before one begins', () => {
        expect(paceOfTarget(target('900', { today: '2026-06-11' }))).toBe('BEHIND');
        expect(paceOfTarget(target('0', { today: '2026-05-30' }))).toBe('NOT_STARTED');
        const ended = financial([target('900', { today: '2026-06-11' })], { today: '2026-06-11' });
        expect(ended).toMatchObject({ percent: 90, pace: 'BEHIND', overdue: true, daysLeft: 0 });
        expect(ended.financial).toMatchObject({ neededPerDay: null, neededPerWeek: null, neededPerMonth: null });
    });

    it('treats a net loss as nothing done, not less than nothing', () => {
        const p = financial([target('-400'), target('500')]);
        expect(p.percent).toBe(25);
        expect(p.financial?.remaining).toBe('1900.00');
    });

    it('adds up a set of targets the way a goal does', () => {
        for (const targets of [
            [target('500')], [target('2000'), target('0')], [target('1000'), target('999.99')], [target('1500'), target('1000')],
        ]) {
            const { percent, reached } = financial(targets);
            expect(standingOf(targets)).toEqual({ percent, reached });
        }
    });

    it('a goal is as late as its latest target', () => {
        expect(combinePaces(['AHEAD', 'BEHIND', 'COMPLETED'])).toBe('BEHIND');
        expect(combinePaces(['AHEAD', 'AHEAD', 'COMPLETED'])).toBe('AHEAD');
        expect(combinePaces(['AHEAD', 'ON_TRACK'])).toBe('ON_TRACK');
        expect(combinePaces(['AHEAD', 'NOT_STARTED'])).toBe('ON_TRACK');
        expect(combinePaces(['COMPLETED', 'NOT_STARTED'])).toBe('ON_TRACK');
        expect(combinePaces(['NOT_STARTED', 'NOT_STARTED'])).toBe('NOT_STARTED');
        expect(combinePaces(['COMPLETED', 'COMPLETED'])).toBe('COMPLETED');
    });
});

describe('METRIC', () => {
    it('goes up: 24 books, half read', () => {
        const p = computeGoalProgress(goal({
            trackingMode: 'METRIC',
            metric: { unit: 'books', startValue: new Decimal(0), targetValue: new Decimal(24), change: new Decimal(12) },
        }));
        expect(p).toMatchObject({ percent: 50, pace: 'ON_TRACK', reached: false, financial: null });
        expect(p.metric).toEqual({
            unit: 'books',
            direction: 'INCREASE',
            startValue: '0',
            targetValue: '24',
            currentValue: '12',
            remaining: '12',
            expectedValue: '12', // five of ten days gone
            neededPerDay: '2.4',
            neededPerWeek: '12',
        });
    });

    it('comes down: 88 kg to 80 kg', () => {
        const p = measured(metric('88', '80', '-2'));
        expect(p).toMatchObject({ percent: 25, pace: 'BEHIND', reached: false });
        expect(p.metric).toMatchObject({
            direction: 'DECREASE', currentValue: '86', remaining: '6', expectedValue: '84', neededPerDay: '1.2',
        });
        expect(measured(metric('88', '80', '-8'))).toMatchObject({ percent: 100, reached: true, pace: 'COMPLETED' });
        expect(directionOf(new Decimal(88), new Decimal(80))).toBe('DECREASE');
    });

    it('going the wrong way is 0%, with further to go', () => {
        const heavier = measured(metric('88', '80', '2'));
        expect(heavier.percent).toBe(0);
        expect(heavier.metric).toMatchObject({ currentValue: '90', remaining: '10' });
        const fewer = measured(metric('10', '20', '-5'));
        expect(fewer.percent).toBe(0);
        expect(fewer.metric).toMatchObject({ currentValue: '5', remaining: '15' });
    });

    it('stops at 100 when it goes past, and never rounds up to it', () => {
        const past = measured(metric('0', '10', '14'));
        expect(past).toMatchObject({ percent: 100, reached: true });
        expect(past.metric).toMatchObject({ currentValue: '14', remaining: '0', neededPerDay: '0' });
        expect(measured(metric('0', '10000', '9999'))).toMatchObject({ percent: 99.9, reached: false });
    });

    it('is not started with no check-ins, until it is late enough to be behind', () => {
        const none = metric('0', '20', '0');
        expect(measured(none, { today: START }).pace).toBe('NOT_STARTED');
        // Each day is 10% of this goal, so one missed day is already over the 5 points allowed.
        expect(measured(none, { today: '2026-06-02' }).pace).toBe('BEHIND');
        // Over a year the same day is nothing.
        const year = { startDate: '2026-01-01', targetDate: '2026-12-31' };
        expect(measured(none, { ...year, today: '2026-01-10' }).pace).toBe('NOT_STARTED');
        expect(measured(none, { ...year, today: '2026-01-20' }).pace).toBe('BEHIND');
    });

    it('is ahead by at least 5 points over where tonight should end', () => {
        // The sixth day of ten: 50% by yesterday, 60% by tonight.
        const at = (change: string) => measured(metric('0', '100', change)).pace;
        expect(at('45')).toBe('BEHIND');
        expect(at('45.1')).toBe('ON_TRACK');
        expect(at('64.9')).toBe('ON_TRACK');
        expect(at('65')).toBe('AHEAD');
    });

    it('without a deadline has no pace to keep', () => {
        const open = { targetDate: null };
        expect(measured(metric('0', '20', '0'), open)).toMatchObject({ pace: 'NOT_STARTED', daysLeft: null, overdue: false });
        const p = measured(metric('0', '20', '1'), { ...open, today: '2030-01-01' });
        expect(p.pace).toBe('ON_TRACK');
        expect(p.metric).toMatchObject({ expectedValue: null, neededPerDay: null, neededPerWeek: null });
    });

    it('needs all that is left on the last day, and nothing more once it has passed', () => {
        const last = measured(metric('0', '20', '15'), { today: END });
        expect(last).toMatchObject({ daysLeft: 1, overdue: false });
        expect(last.metric).toMatchObject({ neededPerDay: '5', neededPerWeek: '5', expectedValue: '18' });

        const late = measured(metric('0', '20', '15'), { today: '2026-06-11' });
        expect(late).toMatchObject({ percent: 75, daysLeft: 0, overdue: true, pace: 'BEHIND' });
        expect(late.metric).toMatchObject({ neededPerDay: null, neededPerWeek: null, expectedValue: '20' });

        // Finishing late still finishes it.
        expect(measured(metric('0', '20', '20'), { today: '2026-07-01' }))
            .toMatchObject({ percent: 100, reached: true, overdue: false, pace: 'COMPLETED' });
    });

    it('waits for its start date, then shares over the whole period', () => {
        const p = measured(metric('0', '20', '0'), { today: '2026-05-25' });
        expect(p.pace).toBe('NOT_STARTED');
        expect(p.metric).toMatchObject({ expectedValue: '0', neededPerDay: '2' });
    });

    it('can start and end on the same day', () => {
        const p = measured(metric('0', '10', '5'), { targetDate: START, today: START });
        expect(p).toMatchObject({ percent: 50, daysLeft: 1, overdue: false, pace: 'ON_TRACK' });
    });

    it('writes numbers without trailing zeros or exponents', () => {
        expect([plain(new Decimal('2.5000')), plain(new Decimal('0.0001')), plain(new Decimal('1234567890123456'))])
            .toEqual(['2.5', '0.0001', '1234567890123456']);
    });
});

describe('MILESTONE', () => {
    it('is the share of steps ticked', () => {
        const p = computeGoalProgress(goal({ milestones: [step(true), step(false), step(false)] }));
        expect(p).toMatchObject({ percent: 33.3, pace: 'ON_TRACK', reached: false, daysLeft: 5, financial: null, metric: null });
        expect(computeGoalProgress(goal({ milestones: [step(true), step(true)] })))
            .toMatchObject({ percent: 100, reached: true, pace: 'COMPLETED' });
    });

    it('with no steps is 0% until it is marked complete', () => {
        expect(computeGoalProgress(goal())).toMatchObject({ percent: 0, reached: false, pace: 'NOT_STARTED' });
        expect(computeGoalProgress(goal({ closed: true }))).toMatchObject({ percent: 100, reached: true, pace: 'COMPLETED' });
    });

    it('marked complete is complete, whatever is left unticked', () => {
        expect(computeGoalProgress(goal({ closed: true, milestones: [step(true), step(false)] })))
            .toMatchObject({ percent: 100, reached: true });
    });

    it('is only ever behind once the deadline has passed', () => {
        const steps = [step(true), step(false), step(false), step(false)];
        expect(computeGoalProgress(goal({ milestones: steps, today: END })))
            .toMatchObject({ pace: 'ON_TRACK', daysLeft: 1, overdue: false });
        expect(computeGoalProgress(goal({ milestones: steps, today: '2026-06-11' })))
            .toMatchObject({ pace: 'BEHIND', daysLeft: 0, overdue: true });
        expect(computeGoalProgress(goal({ milestones: steps, targetDate: null, today: '2030-01-01' })))
            .toMatchObject({ pace: 'ON_TRACK', daysLeft: null, overdue: false });
    });
});

describe('closing a goal by hand', () => {
    it("settles the pace but doesn't invent a percentage", () => {
        expect(financial([target('600')], { closed: true })).toMatchObject({ percent: 60, pace: 'COMPLETED', reached: false });
        expect(measured(metric('0', '10', '3'), { closed: true, today: '2026-07-01' }))
            .toMatchObject({ percent: 30, pace: 'COMPLETED', reached: false, overdue: false });
    });
});

describe('checkpoints', () => {
    it('are done once ticked, or as soon as the goal is there', () => {
        expect(isMilestoneDone(step(false, 50), 49.9)).toBe(false);
        expect(isMilestoneDone(step(false, 50), 50)).toBe(true);
        expect(isMilestoneDone(step(true, 50), 10)).toBe(true); // reached before, stays reached
        expect(isMilestoneDone(step(false), 100)).toBe(false); // an ordinary step waits for a person
        expect(isMilestoneDone(step(false, 100), 99.9)).toBe(false);
    });
});

describe('days', () => {
    it('count both ends, across months, leap days and clock changes', () => {
        expect(daysInclusive('2026-06-01', '2026-06-01')).toBe(1);
        expect(daysInclusive('2028-02-28', '2028-03-01')).toBe(3);
        expect(daysInclusive('2026-03-28', '2026-03-30')).toBe(3);
        expect(daysInclusive('2026-06-02', '2026-06-01')).toBe(0);
    });
});
