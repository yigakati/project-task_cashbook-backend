/**
 * Goals over HTTP, against Postgres: the three ways to track one, how it stays
 * in step with its targets, who may do what, and the hourly pass. The rules
 * are in docs/goals-architecture.md; section numbers below refer to it.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { DateTime } from 'luxon';
import { WorkspaceRole, WorkspaceType } from '@prisma/client';

const emails: Array<{ to: string; subject: string; html: string }> = [];
vi.mock('../../config/email', () => ({
    sendEmail: vi.fn(async (m: { to: string; subject: string; html: string }) => { emails.push(m); }),
    verifyEmailTransport: vi.fn(),
}));

import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import { addWorkspaceMember, createCashbook, createUser, createWorkspace } from '../factories';
import { forgetPlatformCache, loadApp, ok, person, refused, type Person } from '../features/on-off.harness';
import { GoalsService } from '../../modules/goals/goals.service';
import { SYSTEM, TargetsService } from '../../modules/targets/targets.service';
import { NotificationsService } from '../../modules/notifications/notifications.service';
import { AccountDeletionService, purgeWorkspace } from '../../modules/account-deletion/account-deletion.service';
import type { FeatureKeyId } from '../../core/features/feature-catalog';

const ZONE = 'Africa/Kampala'; // the factory's workspace timezone
const day = (offset = 0) => DateTime.now().setZone(ZONE).plus({ days: offset }).toISODate() as string;
const missing = '00000000-0000-4000-8000-000000000000';

interface Shop {
    owner: Person;
    id: string;
    path: string;
}

/** A business with every module on. */
async function shop(owner?: Person): Promise<Shop> {
    const who = owner ?? await person();
    const ws = await createWorkspace(who.id);
    return { owner: who, id: ws.id, path: `/workspaces/${ws.id}` };
}

async function memberOf(s: Shop, role: WorkspaceRole = WorkspaceRole.MEMBER): Promise<Person> {
    const someone = await person();
    await addWorkspaceMember(s.id, someone.id, role);
    return someone;
}

const post = (s: Shop, body: object, who = s.owner) => who.api('post', `${s.path}/goals`, body);
const goalOf = async (s: Shop, id: string, who = s.owner) => ok(await who.api('get', `${s.path}/goals/${id}`), 200);
const targetOf = async (s: Shop, id: string) => ok(await s.owner.api('get', `${s.path}/targets/${id}`), 200);

const money = (over: object = {}, target: object = {}) => ({
    title: 'Buy a car', trackingMode: 'FINANCIAL', category: 'Purchase',
    startDate: day(-9), targetDate: day(30), target: { amount: '1000000', ...target }, ...over,
});
const books = (over: object = {}) => ({
    title: 'Read 24 books', trackingMode: 'METRIC', category: 'Learning', startDate: day(-9),
    metricUnit: 'books', metricTargetValue: '24', ...over,
});
const licence = (over: object = {}) => ({
    title: 'Get a driving licence', trackingMode: 'MILESTONE', milestones: ['Book lessons', 'Pass theory', 'Pass the test'], ...over,
});

const record = async (s: Shop, targetId: string, amount: string, over: object = {}) =>
    ok(await s.owner.api('post', `${s.path}/targets/${targetId}/contributions`, { date: day(), amount, ...over }), 201);
const checkIn = (s: Shop, goalId: string, value: string, over: object = {}, who = s.owner) =>
    who.api('post', `${s.path}/goals/${goalId}/check-ins`, { date: day(), value, ...over });
const standalone = async (s: Shop, over: object = {}) => ok(await s.owner.api('post', `${s.path}/targets`, {
    name: 'House fund', source: 'MANUAL', amount: '500000',
    period: { kind: 'custom', startDate: day(-20), endDate: day(60) }, ...over,
}), 201);

/** Refused with this status and code. */
const no = (res: { status: number; body: { code?: string; message?: string } }, status: number, code: string) =>
    expect({ status: res.status, code: res.body.code }, res.body.message).toEqual({ status, code });

const rowsOf = async () => ({
    goals: await testPrisma.goal.count(),
    targets: await testPrisma.target.count(),
    milestones: await testPrisma.goalMilestone.count(),
});
const auditOf = async (resourceId: string) => (await testPrisma.auditLog.findMany({
    where: { resourceId }, orderBy: { createdAt: 'asc' }, select: { action: true },
})).map((a) => a.action);

async function withdraw(key: FeatureKeyId) {
    await testPrisma.platformFeature.update({ where: { key }, data: { lifecycle: 'ROLLED_BACK', statusMessage: 'Paused' } });
    forgetPlatformCache();
}
const switchOff = (s: Shop, key: FeatureKeyId) => testPrisma.workspaceFeature.update({
    where: { workspaceId_featureKey: { workspaceId: s.id, featureKey: key } },
    data: { adminOverride: 'FORCE_DISABLE' },
});

const pass = (now?: Date) => resolveService(GoalsService).processScheduled(now);

let told: ReturnType<typeof vi.spyOn>;
const news = (type?: string) => told.mock.calls
    .map(([n]) => n as { type: string; userId: string; title: string; body: string; groupKey: string; entityType: string; entityId: string })
    .filter((n) => n.type.startsWith('GOAL_') && (!type || n.type === type));

beforeAll(loadApp);
beforeEach(async () => {
    await resetDatabase();
    forgetPlatformCache();
    emails.length = 0;
    told = vi.spyOn(NotificationsService, 'dispatch').mockImplementation(() => undefined as never);
});
afterEach(() => vi.restoreAllMocks());

describe('a financial goal (§3.1)', () => {
    it('makes its target in the same step, recorded by hand for a purchase', async () => {
        const s = await shop();
        const goal = ok(await post(s, money({ autoGenerateQuartiles: true }, { openingAmount: '250000' })), 201);

        expect(goal).toMatchObject({
            title: 'Buy a car', trackingMode: 'FINANCIAL', status: 'ACTIVE', isOneToOne: true,
            startDate: day(-9), targetDate: day(30),
            progress: { percent: 25, financial: { currency: 'UGX', amount: '1000000.00', achieved: '250000.00' } },
            milestoneCounts: { total: 4, completed: 1 },
        });
        expect(goal.linkedTargets).toHaveLength(1);
        expect(goal.linkedTargets[0]).toMatchObject({
            id: goal.primaryTargetId, isPrimary: true, name: 'Buy a car', source: 'MANUAL', repeats: false,
            startDate: day(-9), endDate: day(30), goal: { id: goal.id, title: 'Buy a car', category: 'Purchase' },
        });
        expect(goal.linkedTargets[0].series).toHaveLength(40);
        // The checkpoint already passed by what was saved before.
        expect(goal.milestones.map((m: { autoThresholdPercent: number; completed: boolean }) => [m.autoThresholdPercent, m.completed]))
            .toEqual([[25, true], [50, false], [75, false], [100, false]]);
        expect(await auditOf(goal.id)).toEqual(['GOAL_CREATED']);
        expect(await auditOf(goal.primaryTargetId)).toEqual(['TARGET_CREATED']);
    });

    it('counts the books for a business goal, and either kind when asked', async () => {
        const s = await shop();
        const book = await createCashbook(s.id, s.owner.id);
        await testPrisma.entry.create({
            data: {
                cashbookId: book.id, createdById: s.owner.id, type: 'INCOME', amount: '400000', description: 'Sale',
                entryDate: DateTime.now().setZone(ZONE).set({ hour: 0, minute: 1 }).toJSDate(), status: 'POSTED',
            },
        });
        const goal = ok(await post(s, money({ title: 'Best month', category: 'Business' }, { cashbookIds: [book.id] })), 201);
        expect(goal.linkedTargets[0]).toMatchObject({ source: 'BOOKS', cashbooks: [{ id: book.id }] });
        expect(goal.progress).toMatchObject({ percent: 40, financial: { achieved: '400000.00' } });

        const savings = ok(await post(s, money({ category: 'Savings' }, { source: 'BOOKS', metric: 'NET' })), 201);
        expect(savings.linkedTargets[0]).toMatchObject({ source: 'BOOKS', metric: 'NET' });
    });

    it('leaves nothing behind when the target is refused', async () => {
        const s = await shop();
        const before = await rowsOf();
        // Each of these is only found out by the target's own rules.
        no(await post(s, money({}, { openingAmount: '1000000' })), 400, 'INVALID_OPENING');
        no(await post(s, money({ category: 'Business' }, { cashbookIds: [missing] })), 400, 'INVALID_CASHBOOK');
        no(await post(s, money({ category: 'Business' }, { remindToRecord: true })), 400, 'INVALID_SOURCE_FIELD');
        no(await post(s, money({ targetDate: day(6 * 366) })), 400, 'INVALID_PERIOD');
        expect(await rowsOf()).toEqual(before);
        expect(await testPrisma.auditLog.count({ where: { workspaceId: s.id } })).toBe(0);
    });

    it('leaves nothing behind when the target cannot be saved', async () => {
        const s = await shop();
        const before = await rowsOf();
        vi.spyOn(resolveService(TargetsService), 'createWithin').mockImplementationOnce(async (tx) => {
            await tx.target.create({
                data: {
                    workspaceId: s.id, name: 'Half done', amount: '1', currency: 'UGX', workingDays: [1],
                    startDate: new Date(), endDate: new Date(), createdById: s.owner.id,
                },
            });
            throw new Error('database went away');
        });
        expect((await post(s, money({ autoGenerateQuartiles: true }))).status).toBe(500);
        expect(await rowsOf()).toEqual(before);
    });

    it('needs an amount and a date to reach it by', async () => {
        const s = await shop();
        no(await post(s, money({ targetDate: undefined })), 400, 'TARGET_DATE_REQUIRED');
        no(await post(s, money({ targetDate: null })), 400, 'TARGET_DATE_REQUIRED');
        no(await post(s, money({ targetDate: day(-10) })), 400, 'INVALID_PERIOD');
        no(await post(s, money({ targetDate: '2026-02-30' })), 400, 'VALIDATION_ERROR');
        no(await post(s, money({ target: undefined })), 400, 'VALIDATION_ERROR');
        no(await post(s, money({}, { amount: '0' })), 400, 'VALIDATION_ERROR');
        no(await post(s, money({}, { amount: '99999999999999999' })), 400, 'VALIDATION_ERROR');
        no(await post(s, money({ metricUnit: 'kg' })), 400, 'INVALID_MODE_FIELD');
    });
});

describe('one goal and one target move together (§3.2)', () => {
    it('from the goal: title, dates, amount and what was already raised', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        const changed = ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, {
            title: 'Buy a van', startDate: day(-5), targetDate: day(50), target: { amount: '2000000', openingAmount: '500000' },
        }), 200);
        expect(changed).toMatchObject({ title: 'Buy a van', startDate: day(-5), targetDate: day(50), progress: { percent: 25 } });
        expect(await targetOf(s, goal.primaryTargetId)).toMatchObject({
            name: 'Buy a van', startDate: day(-5), endDate: day(50), amount: '2000000.00', openingAmount: '500000.00',
            goal: { title: 'Buy a van' },
        });
        expect(await auditOf(goal.primaryTargetId)).toEqual(['TARGET_CREATED', 'TARGET_UPDATED']);
    });

    it('from the target: name and dates', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await testPrisma.goal.update({ where: { id: goal.id }, data: { deadlineSoonNotifiedAt: new Date() } });
        ok(await s.owner.api('patch', `${s.path}/targets/${goal.primaryTargetId}`, {
            name: 'Buy a lorry', amount: '3000000', period: { kind: 'custom', startDate: day(-3), endDate: day(90) },
        }), 200);
        expect(await goalOf(s, goal.id)).toMatchObject({
            title: 'Buy a lorry', startDate: day(-3), targetDate: day(90), progress: { financial: { amount: '3000000.00' } },
        });
        // A new deadline gets its own reminder.
        expect((await testPrisma.goal.findUniqueOrThrow({ where: { id: goal.id } })).deadlineSoonNotifiedAt).toBeNull();
    });

    it('changes only what changed', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await testPrisma.target.update({ where: { id: goal.primaryTargetId }, data: { achievedAt: new Date() } });
        // The same dates sent again, as a form does, are not a change.
        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, {
            title: 'Buy a van', startDate: goal.startDate, targetDate: goal.targetDate, why: 'Deliveries',
        }), 200);
        const target = await testPrisma.target.findUniqueOrThrow({ where: { id: goal.primaryTargetId } });
        expect(target.name).toBe('Buy a van');
        expect(target.achievedAt).not.toBeNull();
    });

    it('neither changes when one refuses', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await record(s, goal.primaryTargetId, '1000', { date: day(-8) });
        // The target would leave that record outside its period.
        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { title: 'Later', startDate: day(-2) }), 400, 'RECORDS_OUTSIDE_PERIOD');
        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { title: 'Later', target: { openingAmount: '1000000' } }), 400, 'INVALID_OPENING');
        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { targetDate: null }), 400, 'TARGET_DATE_REQUIRED');
        expect(await goalOf(s, goal.id)).toMatchObject({ title: 'Buy a car', startDate: day(-9), targetDate: day(30) });
        expect(await targetOf(s, goal.primaryTargetId)).toMatchObject({ name: 'Buy a car', startDate: day(-9) });
    });

    it('stops with a second target, and starts again without it', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        const other = await standalone(s);
        ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: other.id }), 201);

        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { target: { amount: '5' } }), 400, 'GOAL_NOT_ONE_TO_ONE');
        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { title: 'Car and house' }), 200);
        ok(await s.owner.api('patch', `${s.path}/targets/${goal.primaryTargetId}`, { name: 'The car' }), 200);
        expect((await goalOf(s, goal.id)).title).toBe('Car and house');
        expect((await targetOf(s, other.id)).name).toBe('House fund');

        // Archiving one leaves the primary as the only live target.
        ok(await s.owner.api('post', `${s.path}/targets/${other.id}/archive`), 200);
        ok(await s.owner.api('patch', `${s.path}/targets/${goal.primaryTargetId}`, { name: 'Just the car' }), 200);
        expect(await goalOf(s, goal.id)).toMatchObject({ title: 'Just the car', isOneToOne: true });
    });

    it('says why the target cannot be changed through the goal', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        const path = `${s.path}/goals/${goal.id}`;
        const why = async () => {
            const res = await s.owner.api('patch', path, { target: { amount: '500000' } });
            no(res, 400, 'GOAL_NOT_ONE_TO_ONE');
            return res.body.message;
        };
        const target = (id: string, what: string) => s.owner.api('post', `${s.path}/targets/${id}/${what}`);

        ok(await target(goal.primaryTargetId, 'archive'), 200);
        expect(await why()).toBe('Restore the target before changing it here.');
        ok(await target(goal.primaryTargetId, 'restore'), 200);

        const other = await standalone(s);
        ok(await s.owner.api('post', `${path}/targets`, { existingTargetId: other.id }), 201);
        expect(await why()).toBe('This goal has more than one target. Make this change on the target itself.');
        // The one left was never the goal's main target, so its amount is its own.
        ok(await s.owner.api('delete', `${path}/targets/${goal.primaryTargetId}`), 200);
        expect(await why()).toBe('Make this change on the target itself.');
        ok(await s.owner.api('delete', `${path}/targets/${other.id}`), 200);
        expect(await why()).toBe('This goal has no target to change. Add one first.');
    });

    it('holds when both ends are edited at once', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        const edits = await Promise.all(Array.from({ length: 8 }, (_, i) => (i % 2
            ? s.owner.api('patch', `${s.path}/goals/${goal.id}`, { title: `Goal ${i}`, targetDate: day(40 + i) })
            : s.owner.api('patch', `${s.path}/targets/${goal.primaryTargetId}`, {
                name: `Target ${i}`, period: { kind: 'custom', startDate: day(-9), endDate: day(40 + i) },
            }))));
        expect(edits.map((r) => r.status)).toEqual(Array(8).fill(200));
        const [g, t] = [await goalOf(s, goal.id), await targetOf(s, goal.primaryTargetId)];
        expect([g.title, g.targetDate]).toEqual([t.name, t.endDate]);
    });

    it('a target deleted from its own screen leaves the goal', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        ok(await s.owner.api('delete', `${s.path}/targets/${goal.primaryTargetId}`), 200);
        expect(await goalOf(s, goal.id)).toMatchObject({
            primaryTargetId: null, linkedTargets: [], trackingMode: 'FINANCIAL', progress: { percent: 0, financial: null },
        });
        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { target: { amount: '5' } }), 400, 'GOAL_NOT_ONE_TO_ONE');
    });

    it('a standalone target is untouched by any of this', async () => {
        const s = await shop();
        const target = await standalone(s);
        expect(target.goal).toBeNull();
        expect(ok(await s.owner.api('patch', `${s.path}/targets/${target.id}`, { name: 'Renamed' }), 200))
            .toMatchObject({ name: 'Renamed', goal: null });
        expect(ok(await s.owner.api('get', `${s.path}/targets`), 200)[0].goal).toBeNull();
    });

    it('the next period of a repeating target starts on its own (§3.4)', async () => {
        const s = await shop();
        const target = await standalone(s, { repeats: true, period: { kind: 'custom', startDate: day(-14), endDate: day(-1) } });
        const goal = ok(await post(s, licence()), 201);
        ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: target.id }), 201);
        expect(await resolveService(TargetsService).rollOver()).toBe(1);
        const next = await testPrisma.target.findUniqueOrThrow({ where: { previousId: target.id } });
        expect(next.goalId).toBeNull();
        expect((await goalOf(s, goal.id)).linkedTargets).toHaveLength(1);
    });
});

describe('several targets, and upgrading (§3.4)', () => {
    it('adds them up', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await record(s, goal.primaryTargetId, '500000');
        const both = ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, {
            target: { name: 'Insurance', amount: '1000000', endDate: day(80), openingAmount: '100000' },
        }), 201);
        expect(both).toMatchObject({
            primaryTargetId: goal.primaryTargetId, isOneToOne: false,
            // Its own deadline, not the later target's.
            targetDate: day(30),
            progress: { percent: 30, financial: { amount: '2000000.00', achieved: '600000.00', remaining: '1400000.00', endDate: day(80), targetCount: 2 } },
        });
        const listed = ok(await s.owner.api('get', `${s.path}/goals`), 200)[0];
        expect(listed.progress).toEqual(both.progress);
        expect(listed.linkedTargets.map((t: { name: string; isPrimary: boolean; achieved: string }) => [t.name, t.isPrimary, t.achieved]))
            .toEqual([['Buy a car', true, '500000.00'], ['Insurance', false, '100000.00']]);
        expect(listed.linkedTargets[0].series).toBeUndefined();
    });

    it('turns a list of steps into a financial goal, steps kept, with an existing target', async () => {
        const s = await shop();
        const goal = ok(await post(s, licence({ startDate: day(-5) })), 201);
        const target = await standalone(s);
        await record(s, target.id, '50000');
        const upgraded = ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: target.id }), 201);
        expect(upgraded).toMatchObject({
            trackingMode: 'FINANCIAL', primaryTargetId: target.id, isOneToOne: true,
            // It takes the target's deadline, and stretches back to its start.
            startDate: day(-20), targetDate: day(60),
            title: 'Get a driving licence', progress: { percent: 10 }, milestoneCounts: { total: 3, completed: 0 },
        });
        expect((await targetOf(s, target.id)).name).toBe('House fund');
        // Linking it again changes nothing.
        ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: target.id }), 201);
        expect((await auditOf(goal.id)).filter((a) => a === 'GOAL_TARGET_LINKED')).toHaveLength(1);
    });

    it('turns a counted goal into a financial one with a new target, and back again', async () => {
        const s = await shop();
        const goal = ok(await post(s, books()), 201);
        ok(await checkIn(s, goal.id, '6'), 201);
        const add = (target: object) => s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { target });
        no(await add({ amount: '100' }), 400, 'TARGET_DATE_REQUIRED');

        const upgraded = ok(await add({ amount: '100', endDate: day(20) }), 201);
        expect(upgraded).toMatchObject({
            trackingMode: 'FINANCIAL', startDate: day(-9), targetDate: day(20), progress: { percent: 0, metric: null },
            linkedTargets: [{ name: 'Read 24 books', startDate: day(), source: 'MANUAL' }],
        });
        // Its count isn't lost, just not what it is measured by.
        expect(upgraded.checkIns).toHaveLength(1);
        expect(upgraded.checkIns[0].canEdit).toBe(false);
        no(await checkIn(s, goal.id, '1'), 400, 'NOT_METRIC_GOAL');

        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { trackingMode: 'METRIC' }), 400, 'GOAL_HAS_TARGETS');
        ok(await s.owner.api('delete', `${s.path}/goals/${goal.id}/targets/${upgraded.primaryTargetId}`), 200);
        expect(ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { trackingMode: 'METRIC' }), 200))
            .toMatchObject({ trackingMode: 'METRIC', progress: { percent: 25, metric: { currentValue: '6' } } });
        expect(await targetOf(s, upgraded.primaryTargetId)).toMatchObject({ goal: null, archivedAt: null });
    });

    it('checkpoints become ordinary steps when a goal goes back to a list', async () => {
        const s = await shop();
        const goal = ok(await post(s, money({ autoGenerateQuartiles: true }, { openingAmount: '300000' })), 201);
        ok(await s.owner.api('delete', `${s.path}/goals/${goal.id}/targets/${goal.primaryTargetId}`), 200);
        const list = ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { trackingMode: 'MILESTONE' }), 200);
        expect(list.milestones.every((m: { autoThresholdPercent: number | null }) => m.autoThresholdPercent === null)).toBe(true);
    });

    it('unlinking keeps the target and everything recorded on it', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await record(s, goal.primaryTargetId, '1000');
        const other = await standalone(s);
        ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: other.id }), 201);

        const after = ok(await s.owner.api('delete', `${s.path}/goals/${goal.id}/targets/${goal.primaryTargetId}`), 200);
        expect(after).toMatchObject({ primaryTargetId: null, linkedTargets: [{ id: other.id }] });
        expect(await targetOf(s, goal.primaryTargetId)).toMatchObject({ goal: null, progress: { achieved: '1000.00' } });
        no(await s.owner.api('delete', `${s.path}/goals/${goal.id}/targets/${goal.primaryTargetId}`), 404, 'NOT_FOUND');
    });

    it('refuses a target that is taken, archived, for someone else, or elsewhere', async () => {
        const s = await shop();
        const goal = ok(await post(s, licence()), 201);
        const link = (existingTargetId: string) => s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId });

        const taken = ok(await post(s, money()), 201).primaryTargetId;
        no(await link(taken), 409, 'TARGET_ALREADY_LINKED');
        const archived = await standalone(s);
        ok(await s.owner.api('post', `${s.path}/targets/${archived.id}/archive`), 200);
        no(await link(archived.id), 400, 'TARGET_ARCHIVED');
        const theirs = await standalone(s, { assigneeId: (await memberOf(s)).id });
        no(await link(theirs.id), 400, 'ASSIGNEE_MISMATCH');
        const elsewhere = await standalone(await shop(s.owner));
        no(await link(elsewhere.id), 404, 'NOT_FOUND');
        no(await link(missing), 404, 'NOT_FOUND');
        no(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, {}), 400, 'VALIDATION_ERROR');
        expect(await goalOf(s, goal.id)).toMatchObject({ trackingMode: 'MILESTONE', linkedTargets: [] });
    });

    it('gives a target to one goal only, however many ask at once', async () => {
        const s = await shop();
        const target = await standalone(s);
        const goals = await Promise.all([1, 2, 3, 4].map(async () => ok(await post(s, licence()), 201).id as string));
        const answers = await Promise.all(goals.map((id) =>
            s.owner.api('post', `${s.path}/goals/${id}/targets`, { existingTargetId: target.id })));
        expect(answers.map((r) => r.status).sort()).toEqual([201, 409, 409, 409]);
        expect(await testPrisma.goal.count({ where: { primaryTargetId: target.id } })).toBe(1);
    });
});

describe('archiving, restoring and deleting (§3.5)', () => {
    /** A goal with two targets, money recorded on one, and a third archived earlier on its own. */
    async function withTargets() {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await record(s, goal.primaryTargetId, '400000');
        await record(s, goal.primaryTargetId, '100000', { kind: 'WITHDRAWAL' });
        const second = await standalone(s);
        const old = await standalone(s, { name: 'Old' });
        for (const t of [second, old]) {
            ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: t.id }), 201);
        }
        ok(await s.owner.api('post', `${s.path}/targets/${old.id}/archive`), 200);
        const targets = () => testPrisma.target.findMany({
            where: { id: { in: [goal.primaryTargetId, second.id, old.id] } },
            include: { contributions: true }, orderBy: { createdAt: 'asc' },
        });
        return { s, goal, targets };
    }

    it.each(['archive', 'delete'] as const)('KEEP_UNLINKED, the default, on %s: targets go on alone', async (how) => {
        const { s, goal, targets } = await withTargets();
        const path = `${s.path}/goals/${goal.id}`;
        ok(await (how === 'archive' ? s.owner.api('post', `${path}/archive`) : s.owner.api('delete', path)), 200);

        const after = await targets();
        expect(after.map((t) => [t.goalId, t.archivedAt !== null])).toEqual([[null, false], [null, false], [null, true]]);
        expect(after[0].contributions).toHaveLength(2);
        if (how === 'archive') {
            expect(await goalOf(s, goal.id)).toMatchObject({ status: 'ARCHIVED', primaryTargetId: null, linkedTargets: [] });
        } else {
            no(await s.owner.api('get', path), 404, 'NOT_FOUND');
        }
    });

    it('ARCHIVE_TARGETS on archive keeps them together, figures and all, until restored', async () => {
        const { s, goal, targets } = await withTargets();
        const before = (await goalOf(s, goal.id)).progress.percent;
        const archived = ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/archive`, { linkedTargetsAction: 'ARCHIVE_TARGETS' }), 200);
        expect(archived).toMatchObject({ status: 'ARCHIVED', primaryTargetId: goal.primaryTargetId, canRecord: false });
        expect(archived.linkedTargets).toHaveLength(3);
        // Measured by every target now that none is live, the old one included.
        expect(before).toBe(20);
        expect(archived.progress).toMatchObject({ percent: 15, financial: { achieved: '300000.00' } });
        expect((await targets()).every((t) => t.archivedAt)).toBe(true);

        const restored = ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/restore`, { restoreLinkedTargets: true }), 200);
        expect(restored).toMatchObject({ status: 'ACTIVE', archivedAt: null, progress: { percent: before } });
        // The one archived on its own stays archived.
        expect((await targets()).map((t) => t.archivedAt !== null)).toEqual([false, false, true]);
        expect(await auditOf(goal.primaryTargetId)).toEqual(expect.arrayContaining(['TARGET_ARCHIVED', 'TARGET_RESTORED']));
    });

    it('ARCHIVE_TARGETS on delete archives and unlinks, and never deletes', async () => {
        const { s, goal, targets } = await withTargets();
        ok(await s.owner.api('delete', `${s.path}/goals/${goal.id}`, { linkedTargetsAction: 'ARCHIVE_TARGETS' }), 200);
        const after = await targets();
        expect(after).toHaveLength(3);
        expect(after.every((t) => t.goalId === null && t.archivedAt !== null)).toBe(true);
        expect(after[0].contributions.map((c) => [c.kind, c.amount.toString()])).toEqual([['ADDITION', '400000'], ['WITHDRAWAL', '100000']]);
        expect(await testPrisma.goalMilestone.count({ where: { goalId: goal.id } })).toBe(0);
        expect(await auditOf(goal.id)).toContain('GOAL_DELETED');
    });

    it('brings back the status it had, and does nothing twice', async () => {
        const s = await shop();
        const goal = ok(await post(s, licence()), 201);
        const go = async (what: string) => ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/${what}`), 200);
        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { status: 'PAUSED' }), 200);
        const first = await go('archive');
        expect((await go('archive')).archivedAt).toBe(first.archivedAt);
        expect((await go('restore')).status).toBe('PAUSED');
        expect((await go('restore')).status).toBe('PAUSED');
        expect((await auditOf(goal.id)).filter((a) => a === 'GOAL_ARCHIVED' || a === 'GOAL_RESTORED')).toHaveLength(2);
    });

    it('refuses changes while archived, and a misspelt choice', async () => {
        const s = await shop();
        const goal = ok(await post(s, books()), 201);
        const path = `${s.path}/goals/${goal.id}`;
        no(await s.owner.api('post', `${path}/archive`, { linkedTargetAction: 'ARCHIVE_TARGETS' }), 400, 'VALIDATION_ERROR');
        no(await s.owner.api('post', `${path}/archive`, { linkedTargetsAction: 'DELETE_TARGETS' }), 400, 'VALIDATION_ERROR');
        ok(await s.owner.api('post', `${path}/archive`), 200);
        no(await s.owner.api('patch', path, { title: 'x' }), 400, 'GOAL_ARCHIVED');
        no(await checkIn(s, goal.id, '1'), 400, 'GOAL_ARCHIVED');
        no(await s.owner.api('post', `${path}/milestones`, { title: 'x' }), 400, 'GOAL_ARCHIVED');
        no(await s.owner.api('post', `${path}/targets`, { target: { amount: '5', endDate: day(5) } }), 400, 'GOAL_ARCHIVED');
        no(await s.owner.api('patch', path, { status: 'ARCHIVED' }), 400, 'VALIDATION_ERROR');
    });
});

describe('a goal tracked by a number (§2.3)', () => {
    it('goes up with check-ins, whatever order they are recorded in', async () => {
        const s = await shop();
        const goal = ok(await post(s, books({ targetDate: day(10), metricStartValue: '4' })), 201);
        expect(goal).toMatchObject({ metricDirection: 'INCREASE', progress: { percent: 0, pace: 'BEHIND', metric: { currentValue: '4', remaining: '20' } } });
        ok(await checkIn(s, goal.id, '7'), 201);
        ok(await checkIn(s, goal.id, '5', { date: day(-4) }), 201);
        ok(await checkIn(s, goal.id, '2', { date: day(-6), kind: 'REDUCTION', note: 'Counted twice' }), 201);
        // Half of the twenty, nine of twenty days gone.
        expect(await goalOf(s, goal.id)).toMatchObject({
            progress: { percent: 50, pace: 'ON_TRACK', metric: { currentValue: '14', remaining: '10', expectedValue: '13' } },
            checkIns: [{ date: day(), value: '7' }, { date: day(-4) }, { date: day(-6), kind: 'REDUCTION', note: 'Counted twice' }],
        });
    });

    it('comes down: 88 kg to 80 kg', async () => {
        const s = await shop();
        const goal = ok(await post(s, books({
            title: 'Lose 8 kg', category: 'Health', metricUnit: 'kg', metricStartValue: '88', metricTargetValue: '80',
        })), 201);
        expect(goal.metricDirection).toBe('DECREASE');
        ok(await checkIn(s, goal.id, '3.5', { kind: 'REDUCTION' }), 201);
        ok(await checkIn(s, goal.id, '1.5', { kind: 'ADDITION' }), 201);
        expect((await goalOf(s, goal.id)).progress).toMatchObject({ percent: 25, metric: { currentValue: '86', remaining: '6' } });
        ok(await checkIn(s, goal.id, '6', { kind: 'REDUCTION' }), 201);
        expect((await goalOf(s, goal.id)).progress).toMatchObject({ percent: 100, reached: true, pace: 'COMPLETED' });
        expect(news('GOAL_ACHIEVED')).toHaveLength(1);
    });

    it('refuses a scale that makes no sense', async () => {
        const s = await shop();
        no(await post(s, books({ metricUnit: undefined })), 400, 'INVALID_METRIC');
        no(await post(s, books({ metricTargetValue: undefined })), 400, 'INVALID_METRIC');
        no(await post(s, books({ metricStartValue: '24' })), 400, 'INVALID_METRIC');
        no(await post(s, books({ metricDirection: 'DECREASE' })), 400, 'INVALID_METRIC');
        no(await post(s, books({ target: { amount: '5' } })), 400, 'INVALID_MODE_FIELD');
        const goal = ok(await post(s, books()), 201);
        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { metricTargetValue: '0' }), 400, 'INVALID_METRIC');
        // The database holds the line on its own, too.
        await expect(testPrisma.goal.update({ where: { id: goal.id }, data: { metricTargetValue: 0 } })).rejects.toThrow(/goals_metric/);
        await expect(testPrisma.goal.update({ where: { id: goal.id }, data: { metricDirection: 'DECREASE' } })).rejects.toThrow(/goals_metric_direction/);
        await expect(testPrisma.goal.update({ where: { id: goal.id }, data: { targetDate: new Date('2001-01-01') } })).rejects.toThrow(/goals_period/);
        await expect(testPrisma.goal.update({ where: { id: goal.id }, data: { status: 'ARCHIVED' } })).rejects.toThrow(/goals_archived/);
        await expect(testPrisma.goalCheckIn.create({
            data: { goalId: goal.id, date: new Date(), value: -1, recordedById: s.owner.id },
        })).rejects.toThrow(/goal_check_ins_value/);
        await expect(testPrisma.goalMilestone.create({
            data: { goalId: goal.id, title: 'x', sortOrder: 0, autoThresholdPercent: 101 },
        })).rejects.toThrow(/goal_milestones_threshold/);
    });

    it('keeps check-ins inside the goal, not in the future, and never below zero', async () => {
        const s = await shop();
        const goal = ok(await post(s, books()), 201);
        no(await checkIn(s, goal.id, '1', { date: day(1) }), 400, 'INVALID_RECORD_DATE');
        no(await checkIn(s, goal.id, '1', { date: day(-10) }), 400, 'INVALID_RECORD_DATE');
        no(await checkIn(s, goal.id, '0'), 400, 'VALIDATION_ERROR');
        no(await checkIn(s, goal.id, '-1'), 400, 'VALIDATION_ERROR');
        const first = ok(await checkIn(s, goal.id, '3', { date: day(-7) }), 201);
        no(await checkIn(s, goal.id, '4', { kind: 'REDUCTION' }), 400, 'METRIC_BELOW_ZERO');
        ok(await checkIn(s, goal.id, '3', { kind: 'REDUCTION' }), 201);
        no(await s.owner.api('delete', `${s.path}/goals/${goal.id}/check-ins/${first.id}`), 400, 'METRIC_BELOW_ZERO');
        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { startDate: day(-3) }), 400, 'RECORDS_OUTSIDE_PERIOD');
        const later = ok(await post(s, books({ startDate: day(3) })), 201);
        no(await checkIn(s, later.id, '1'), 400, 'INVALID_RECORD_DATE');
        expect(await testPrisma.goalCheckIn.count()).toBe(2);
    });

    it('lets two reductions at once take it to zero, not past it', async () => {
        const s = await shop();
        const goal = ok(await post(s, books({ metricStartValue: '5' })), 201);
        const answers = await Promise.all([1, 2, 3].map(() => checkIn(s, goal.id, '3', { kind: 'REDUCTION' })));
        expect(answers.map((r) => r.status).sort()).toEqual([201, 400, 400]);
    });

    it('pages through check-ins, newest first', async () => {
        const s = await shop();
        const goal = ok(await post(s, books()), 201);
        for (let i = 0; i < 5; i++) ok(await checkIn(s, goal.id, '1', { date: day(-i) }), 201);
        const list = (query: string) => s.owner.api('get', `${s.path}/goals/${goal.id}/check-ins${query}`);
        const first = (await list('?limit=3')).body;
        expect(first.data.map((c: { date: string }) => c.date)).toEqual([day(), day(-1), day(-2)]);
        const rest = (await list(`?limit=3&cursor=${first.nextCursor}`)).body;
        expect(rest).toMatchObject({ data: [{ date: day(-3) }, { date: day(-4) }], nextCursor: null });
    });

    it('may be recorded by the person it is for and by managers, and changed by its recorder or a manager', async () => {
        const s = await shop();
        const [runner, colleague, manager] = [
            await memberOf(s), await memberOf(s), await memberOf(s, WorkspaceRole.GENERAL_MANAGER),
        ];
        const goal = ok(await post(s, books({ assigneeId: runner.id })), 201);
        const own = ok(await checkIn(s, goal.id, '1', {}, runner), 201);
        const managers = ok(await checkIn(s, goal.id, '1', {}, manager), 201);
        no(await checkIn(s, goal.id, '1', {}, colleague), 404, 'NOT_FOUND');
        no(await checkIn(s, goal.id, '1', {}, await person()), 403, 'AUTHORIZATION_ERROR');

        const path = (id: string) => `${s.path}/goals/${goal.id}/check-ins/${id}`;
        expect(ok(await runner.api('patch', path(own.id), { value: '2' }), 200)).toMatchObject({ value: '2', canEdit: true });
        no(await runner.api('patch', path(managers.id), { value: '2' }), 403, 'AUTHORIZATION_ERROR');
        no(await runner.api('delete', path(managers.id)), 403, 'AUTHORIZATION_ERROR');
        no(await colleague.api('delete', path(own.id)), 404, 'NOT_FOUND');
        const seen = (await runner.api('get', `${s.path}/goals/${goal.id}/check-ins`)).body.data;
        expect(Object.fromEntries(seen.map((c: { id: string; canEdit: boolean }) => [c.id, c.canEdit])))
            .toEqual({ [own.id]: true, [managers.id]: false });

        ok(await manager.api('delete', path(own.id)), 200);
        no(await manager.api('delete', path(own.id)), 404, 'NOT_FOUND');
        // Given to someone else, the first person can no longer change what they recorded.
        const again = ok(await checkIn(s, goal.id, '1', {}, runner), 201);
        ok(await manager.api('patch', `${s.path}/goals/${goal.id}`, { assigneeId: colleague.id }), 200);
        no(await runner.api('patch', path(again.id), { value: '9' }), 404, 'NOT_FOUND');
    });
});

describe('a goal tracked by steps (§2.4, §2.5)', () => {
    type Step = { id: string; title: string; completed: boolean; sortOrder: number };

    it('is as far along as the steps ticked, and achieved with the last', async () => {
        const s = await shop();
        const goal = ok(await post(s, licence()), 201);
        const tick = (step: Step, completed = true) =>
            s.owner.api('patch', `${s.path}/goals/${goal.id}/milestones/${step.id}`, { completed });
        expect(goal.progress).toMatchObject({ percent: 0, pace: 'NOT_STARTED' });

        const done = ok(await tick(goal.milestones[0]), 200);
        expect(done).toMatchObject({ completed: true, completedBy: { id: s.owner.id } });
        expect((await goalOf(s, goal.id)).progress).toMatchObject({ percent: 33.3, pace: 'ON_TRACK' });
        expect(news()).toHaveLength(0);

        ok(await tick(goal.milestones[1]), 200);
        ok(await tick(goal.milestones[2]), 200);
        expect(await goalOf(s, goal.id)).toMatchObject({ status: 'ACTIVE', progress: { percent: 100, reached: true } });
        expect(news('GOAL_ACHIEVED')).toEqual([expect.objectContaining({
            userId: s.owner.id, groupKey: `goal:${goal.id}:achieved`, entityType: 'GOAL', entityId: goal.id,
            title: 'Goal achieved: Get a driving licence', body: 'All 3 steps are done.',
        })]);

        // Ticking it again is not news; unticking it is not being done.
        ok(await tick(goal.milestones[2]), 200);
        expect(news()).toHaveLength(1);
        ok(await tick(goal.milestones[2], false), 200);
        expect((await goalOf(s, goal.id)).achievedAt).toBeNull();
    });

    it('adds, renames, moves and deletes steps', async () => {
        const s = await shop();
        const goal = ok(await post(s, licence()), 201);
        const path = `${s.path}/goals/${goal.id}/milestones`;
        const titles = async () => (await goalOf(s, goal.id)).milestones.map((m: Step) => m.title);

        const added = ok(await s.owner.api('post', path, { title: 'Celebrate' }), 201);
        expect(await titles()).toEqual(['Book lessons', 'Pass theory', 'Pass the test', 'Celebrate']);
        expect(ok(await s.owner.api('patch', `${path}/${added.id}`, { sortOrder: 1, title: 'Practise' }), 200))
            .toMatchObject({ title: 'Practise', sortOrder: 1 });
        expect(await titles()).toEqual(['Book lessons', 'Practise', 'Pass theory', 'Pass the test']);
        ok(await s.owner.api('patch', `${path}/${added.id}`, { sortOrder: 99 }), 200);
        expect(await titles()).toEqual(['Book lessons', 'Pass theory', 'Pass the test', 'Practise']);
        ok(await s.owner.api('delete', `${path}/${added.id}`), 200);
        no(await s.owner.api('delete', `${path}/${added.id}`), 404, 'NOT_FOUND');
        no(await s.owner.api('patch', `${path}/${added.id}`, { completed: true }), 404, 'NOT_FOUND');
        expect(await titles()).toHaveLength(3);
    });

    it('can be marked complete with no steps at all, and reopened', async () => {
        const s = await shop();
        const goal = ok(await post(s, licence({ milestones: [] })), 201);
        const set = async (status: string) => ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { status }), 200);
        expect(await set('COMPLETED')).toMatchObject({ status: 'COMPLETED', progress: { percent: 100, pace: 'COMPLETED' } });
        expect(news('GOAL_ACHIEVED').map((n) => n.body)).toEqual(['It was marked as complete.']);
        expect(await set('ACTIVE')).toMatchObject({ status: 'ACTIVE', achievedAt: null, progress: { percent: 0 } });
    });

    it('lets the person it is for tick steps, and nothing else', async () => {
        const s = await shop();
        const [learner, colleague] = [await memberOf(s), await memberOf(s)];
        const goal = ok(await post(s, licence({ assigneeId: learner.id })), 201);
        const step = `${s.path}/goals/${goal.id}/milestones/${goal.milestones[0].id}`;
        expect(ok(await learner.api('patch', step, { completed: true }), 200)).toMatchObject({ completedBy: { id: learner.id } });
        no(await learner.api('patch', step, { title: 'Easier' }), 403, 'AUTHORIZATION_ERROR');
        no(await learner.api('patch', step, { completed: false, sortOrder: 2 }), 403, 'AUTHORIZATION_ERROR');
        no(await learner.api('delete', step), 403, 'AUTHORIZATION_ERROR');
        no(await learner.api('post', `${s.path}/goals/${goal.id}/milestones`, { title: 'x' }), 403, 'AUTHORIZATION_ERROR');
        no(await colleague.api('patch', step, { completed: false }), 404, 'NOT_FOUND');
        expect((await goalOf(s, goal.id)).milestoneCounts).toEqual({ total: 3, completed: 1 });
    });

    it('makes the missing quartiles, once, even when asked twice at once', async () => {
        const s = await shop();
        const goal = ok(await post(s, books({ milestones: ['Join a library'] })), 201);
        const path = `${s.path}/goals/${goal.id}/milestones`;
        ok(await s.owner.api('post', path, { title: 'Halfway!', autoThresholdPercent: 50 }), 201);
        no(await s.owner.api('post', path, { title: 'Again', autoThresholdPercent: 50 }), 409, 'CHECKPOINT_EXISTS');

        const answers = await Promise.all([1, 2, 3].map(() => s.owner.api('post', `${path}/generate-quartiles`)));
        for (const res of answers) ok(res, 200);
        const after = ok(await s.owner.api('post', `${path}/generate-quartiles`), 200);
        expect(after.map((m: Step & { autoThresholdPercent: number }) => [m.title, m.autoThresholdPercent])).toEqual([
            ['Join a library', null], ['Halfway!', 50], ['25% of the way', 25], ['75% of the way', 75], ['100% of the way', 100],
        ]);

        const steps = ok(await post(s, licence()), 201);
        no(await s.owner.api('post', `${s.path}/goals/${steps.id}/milestones/generate-quartiles`), 400, 'INVALID_MODE_FIELD');
        no(await post(s, licence({ autoGenerateQuartiles: true })), 400, 'INVALID_MODE_FIELD');
    });

    it('ticks checkpoints itself, keeps them through a dip, and takes them back for a mistake', async () => {
        const s = await shop();
        const goal = ok(await post(s, books({ metricTargetValue: '20', autoGenerateQuartiles: true })), 201);
        const ticked = async () => (await goalOf(s, goal.id)).milestones
            .filter((m: Step) => m.completed).map((m: { autoThresholdPercent: number }) => m.autoThresholdPercent);
        const path = `${s.path}/goals/${goal.id}`;

        const read = ok(await checkIn(s, goal.id, '10'), 201);
        expect(await ticked()).toEqual([25, 50]);
        const stamped = await testPrisma.goalMilestone.findMany({ where: { goalId: goal.id, completedAt: { not: null } } });
        expect(stamped.every((m) => m.completedById === null)).toBe(true);
        // One check-in, one line in the audit; the checkpoints it passed add none.
        expect(await testPrisma.auditLog.count({ where: { action: 'GOAL_MILESTONE_UPDATED' } })).toBe(0);

        const half = goal.milestones[1].id;
        no(await s.owner.api('patch', `${path}/milestones/${goal.milestones[3].id}`, { completed: true }), 400, 'CHECKPOINT_AUTOMATIC');
        no(await s.owner.api('patch', `${path}/milestones/${half}`, { completed: false }), 400, 'CHECKPOINT_AUTOMATIC');

        // A new record takes it down to 40%: it had still been halfway.
        ok(await checkIn(s, goal.id, '2', { kind: 'REDUCTION' }), 201);
        expect(await ticked()).toEqual([25, 50]);
        ok(await s.owner.api('patch', `${path}/milestones/${half}`, { completed: false }), 200);
        expect(await ticked()).toEqual([25]);

        // The first record was wrong: it never got anywhere near.
        ok(await s.owner.api('patch', `${path}/check-ins/${read.id}`, { value: '3' }), 200);
        expect(await ticked()).toEqual([]);
    });
});

describe('news that a goal is achieved (§2.6, §7)', () => {
    it('goes to the person and whoever set it, once, by email too when asked', async () => {
        const s = await shop();
        const reader = await memberOf(s);
        const goal = ok(await post(s, books({ assigneeId: reader.id, metricTargetValue: '2', emailAlerts: true })), 201);
        const last = ok(await checkIn(s, goal.id, '2', {}, reader), 201);
        ok(await checkIn(s, goal.id, '1', {}, reader), 201);
        expect(news('GOAL_ACHIEVED').map((n) => n.userId).sort()).toEqual([reader.id, s.owner.id].sort());
        expect(news()[0].body).toBe('You got to 2 books, from 0.');
        expect(emails.map((e) => e.to).sort()).toEqual([reader.email, s.owner.email].sort());
        expect(emails[0].html).toContain(`/goals/${goal.id}`);
        expect((await goalOf(s, goal.id)).achievedAt).not.toBeNull();

        // Still over after a dip in new records; not once the record is corrected.
        ok(await checkIn(s, goal.id, '2', { kind: 'REDUCTION' }, reader), 201);
        expect((await goalOf(s, goal.id)).achievedAt).not.toBeNull();
        ok(await reader.api('delete', `${s.path}/goals/${goal.id}/check-ins/${last.id}`).then(async (res) => {
            no(res, 400, 'METRIC_BELOW_ZERO');
            return reader.api('patch', `${s.path}/goals/${goal.id}/check-ins/${last.id}`, { value: '1' });
        }), 200);
        expect((await goalOf(s, goal.id)).achievedAt).toBeNull();
        ok(await checkIn(s, goal.id, '2', {}, reader), 201);
        expect(news('GOAL_ACHIEVED')).toHaveLength(4); // reached for real: news again
    });

    it('is told once when several people finish it at the same moment', async () => {
        const s = await shop();
        const goal = ok(await post(s, books({ metricTargetValue: '1' })), 201);
        const answers = await Promise.all([1, 2, 3, 4].map(() => checkIn(s, goal.id, '1')));
        expect(answers.map((r) => r.status)).toEqual([201, 201, 201, 201]);
        expect(news('GOAL_ACHIEVED')).toHaveLength(1);
    });

    it('says nothing with alerts off, then or later', async () => {
        const s = await shop();
        const goal = ok(await post(s, books({ metricTargetValue: '1', alertsEnabled: false })), 201);
        ok(await checkIn(s, goal.id, '1'), 201);
        expect((await goalOf(s, goal.id)).achievedAt).not.toBeNull();
        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { alertsEnabled: true }), 200);
        await pass();
        expect(news()).toHaveLength(0);
    });
});

describe('taking back what was never reached (§2.5, §2.6)', () => {
    /** Where a goal stands, and what it says it has got to. */
    const standing = async (s: Shop, id: string) => {
        const goal = await goalOf(s, id);
        return {
            percent: goal.progress.percent,
            achieved: goal.achievedAt !== null,
            checkpoints: goal.milestones
                .filter((m: { completed: boolean }) => m.completed)
                .map((m: { autoThresholdPercent: number }) => m.autoThresholdPercent),
        };
    };
    const ALL = [25, 50, 75, 100];

    /** A goal for 1,000,000 recorded by hand, reached with one record, and announced. */
    async function reached(over: object = {}) {
        const s = await shop();
        const goal = ok(await post(s, money({ autoGenerateQuartiles: true, ...over })), 201);
        const target = `${s.path}/targets/${goal.primaryTargetId}`;
        const first = await record(s, goal.primaryTargetId, '1000000');
        expect((await pass()).achieved).toBe(1);
        expect(await standing(s, goal.id)).toEqual({ percent: 100, achieved: true, checkpoints: ALL });
        return { s, goal, target, first, path: `${s.path}/goals/${goal.id}` };
    }

    /** A second target on the goal, archived before it ever counted. */
    async function withSecondArchived() {
        const s = await shop();
        const goal = ok(await post(s, money({ autoGenerateQuartiles: true })), 201);
        const second = await standalone(s, { amount: '1000000' });
        ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: second.id }), 201);
        ok(await s.owner.api('post', `${s.path}/targets/${second.id}/archive`), 200);
        await record(s, goal.primaryTargetId, '1000000');
        expect((await pass()).achieved).toBe(1);
        return { s, goal, second: second.id as string, first: goal.primaryTargetId as string };
    }

    it('when the amount recorded was wrong; getting there for real is news again', async () => {
        const { s, goal, target, first } = await reached();
        ok(await s.owner.api('patch', `${target}/contributions/${first.id}`, { amount: '300000' }), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 30, achieved: false, checkpoints: [25] });

        await record(s, goal.primaryTargetId, '700000');
        expect((await pass()).achieved).toBe(1);
        expect(await standing(s, goal.id)).toEqual({ percent: 100, achieved: true, checkpoints: ALL });
        expect(news('GOAL_ACHIEVED')).toHaveLength(2);
    });

    it('when an addition was really a withdrawal, or the record is deleted', async () => {
        const { s, goal, target, first } = await reached();
        const extra = await record(s, goal.primaryTargetId, '100000');
        ok(await s.owner.api('patch', `${target}/contributions/${extra.id}`, { kind: 'WITHDRAWAL' }), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 90, achieved: false, checkpoints: [25, 50, 75] });

        ok(await s.owner.api('delete', `${target}/contributions/${extra.id}`), 200);
        expect((await pass()).achieved).toBe(1);
        ok(await s.owner.api('delete', `${target}/contributions/${first.id}`), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 0, achieved: false, checkpoints: [] });
        await record(s, goal.primaryTargetId, '1000000');
        expect((await pass()).achieved).toBe(1);
        expect(news('GOAL_ACHIEVED')).toHaveLength(3);
    });

    it('but not by a correction that leaves it there', async () => {
        const { s, goal, target, first } = await reached();
        ok(await s.owner.api('patch', `${target}/contributions/${first.id}`, { amount: '1200000' }), 200);
        ok(await s.owner.api('patch', `${target}/contributions/${first.id}`, { amount: '1000000' }), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 100, achieved: true, checkpoints: ALL });
        await pass();
        expect(news('GOAL_ACHIEVED')).toHaveLength(1);
    });

    it('nor, after money was taken out, by an edit that takes nothing away', async () => {
        const { s, goal, target, first } = await reached();
        const out = await record(s, goal.primaryTargetId, '900000', { kind: 'WITHDRAWAL' });
        const still = { percent: 10, achieved: true, checkpoints: ALL };
        expect(await standing(s, goal.id)).toEqual(still);
        // A form sends every field back, changed or not.
        for (const [id, body] of [
            [first.id, { note: 'From the sale' }],
            [first.id, { date: day(-1), kind: 'ADDITION', amount: '1000000', note: 'From the sale' }],
            [out.id, { amount: '900000.00', note: 'Tyres' }],
        ] as const) {
            ok(await s.owner.api('patch', `${target}/contributions/${id}`, body), 200);
            expect(await standing(s, goal.id), JSON.stringify(body)).toEqual(still);
        }
        ok(await s.owner.api('delete', `${target}/contributions/${out.id}`), 200);
        expect(await standing(s, goal.id)).toEqual({ ...still, percent: 100 });
        await pass();
        expect(news('GOAL_ACHIEVED')).toHaveLength(1);
    });

    it('also on a goal already marked complete, silently', async () => {
        const { s, goal, target, first, path } = await reached();
        ok(await s.owner.api('patch', path, { status: 'COMPLETED' }), 200);
        ok(await s.owner.api('patch', `${target}/contributions/${first.id}`, { amount: '300000' }), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 30, achieved: false, checkpoints: [25] });
        await record(s, goal.primaryTargetId, '700000');
        expect((await pass()).achieved).toBe(0);
        ok(await s.owner.api('patch', path, { status: 'ACTIVE' }), 200);
        expect(news('GOAL_ACHIEVED')).toHaveLength(2);
    });

    it('when a target comes back that has not been reached', async () => {
        const { s, goal, second } = await withSecondArchived();
        ok(await s.owner.api('post', `${s.path}/targets/${second}/restore`), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 50, achieved: false, checkpoints: [25, 50] });
        await record(s, second, '1000000');
        expect((await pass()).achieved).toBe(1);
        expect(news('GOAL_ACHIEVED')).toHaveLength(2);
    });

    it('when the target that was carrying it is archived or deleted', async () => {
        const { s, goal, first, second } = await withSecondArchived();
        ok(await s.owner.api('post', `${s.path}/targets/${second}/restore`), 200);
        await record(s, second, '300000');
        ok(await s.owner.api('post', `${s.path}/targets/${first}/archive`), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 30, achieved: false, checkpoints: [25] });

        ok(await s.owner.api('post', `${s.path}/targets/${first}/restore`), 200);
        await pass();
        expect((await standing(s, goal.id)).checkpoints).toEqual([25, 50]);
        ok(await s.owner.api('delete', `${s.path}/targets/${first}`), 200);
        expect(await standing(s, goal.id)).toEqual({ percent: 30, achieved: false, checkpoints: [25] });
    });

    it('but not by putting away its last target: that is tidying up, not a correction', async () => {
        const { s, goal, first } = await withSecondArchived();
        ok(await s.owner.api('post', `${s.path}/targets/${first}/archive`), 200);
        expect(await standing(s, goal.id)).toMatchObject({ achieved: true, checkpoints: ALL });
        ok(await s.owner.api('post', `${s.path}/targets/${first}/restore`), 200);
        await pass();
        expect(news('GOAL_ACHIEVED')).toHaveLength(1);

        ok(await s.owner.api('delete', `${s.path}/goals/${goal.id}/targets/${first}`), 200);
        expect(await standing(s, goal.id)).toMatchObject({ achieved: true, checkpoints: ALL });
    });

    it.each(['goal', 'target'] as const)('changing the amount on the %s asks again, and says nothing if it still holds', async (side) => {
        const { s, goal, target, path } = await reached();
        const set = async (amount: string) =>
            ok(await (side === 'goal' ? s.owner.api('patch', path, { target: { amount } }) : s.owner.api('patch', target, { amount })), 200);
        await set('900000');
        await pass();
        expect(await standing(s, goal.id)).toEqual({ percent: 100, achieved: true, checkpoints: ALL });
        expect(news('GOAL_ACHIEVED')).toHaveLength(1);

        await set('4000000');
        expect(await standing(s, goal.id)).toEqual({ percent: 25, achieved: false, checkpoints: [25] });
        await set('1000000');
        await pass();
        expect(news('GOAL_ACHIEVED')).toHaveLength(2);

        // The same amount again, as a form sends it, asks nothing.
        await record(s, goal.primaryTargetId, '500000', { kind: 'WITHDRAWAL' });
        await set('1000000');
        expect(await standing(s, goal.id)).toEqual({ percent: 50, achieved: true, checkpoints: ALL });
    });

    it('for a number too: only a correction that takes something away', async () => {
        const s = await shop();
        for (const [scale, forth, back] of [
            [{ metricStartValue: '0', metricTargetValue: '20' }, 'ADDITION', 'REDUCTION'],
            [{ metricUnit: 'kg', metricStartValue: '80', metricTargetValue: '60' }, 'REDUCTION', 'ADDITION'],
        ] as const) {
            told.mockClear();
            const goal = ok(await post(s, books({ ...scale, autoGenerateQuartiles: true })), 201);
            const path = `${s.path}/goals/${goal.id}`;
            const first = ok(await checkIn(s, goal.id, '20', { kind: forth }), 201);
            const slip = ok(await checkIn(s, goal.id, '15', { kind: back }), 201);
            const still = { percent: 25, achieved: true, checkpoints: ALL };
            expect(await standing(s, goal.id)).toEqual(still);

            for (const [id, body] of [
                [first.id, { note: 'Counted again' }],
                [first.id, { date: day(-1), kind: forth, value: '20', note: '' }],
                [first.id, { value: '21' }],
                [slip.id, { value: '14' }],
            ] as const) ok(await s.owner.api('patch', `${path}/check-ins/${id}`, body), 200);
            ok(await s.owner.api('patch', path, { title: 'Again', metricUnit: 'units', ...scale }), 200);
            expect(await standing(s, goal.id)).toEqual({ ...still, percent: 35 });
            expect(news('GOAL_ACHIEVED')).toHaveLength(1);

            ok(await s.owner.api('patch', `${path}/check-ins/${first.id}`, { value: '20.5' }), 200);
            expect(await standing(s, goal.id)).toEqual({ percent: 32.5, achieved: false, checkpoints: [25] });
        }
    });

    describe('counted from the books', () => {
        async function sold(metric: 'MONEY_IN' | 'NET') {
            const s = await shop();
            const book = await createCashbook(s.id, s.owner.id);
            const enter = (type: 'INCOME' | 'EXPENSE', amount: string) => testPrisma.entry.create({
                data: {
                    cashbookId: book.id, createdById: s.owner.id, type, amount, description: type, status: 'POSTED',
                    entryDate: DateTime.now().setZone(ZONE).minus({ days: 1 }).set({ hour: 12 }).toJSDate(),
                },
            });
            const goal = ok(await post(s, money({ category: 'Business', autoGenerateQuartiles: true }, { metric })), 201);
            const sale = await enter('INCOME', '1000000');
            expect((await pass()).achieved).toBe(1);
            return { s, goal, sale, enter };
        }

        it('money in only falls when an entry is corrected, so the next pass takes it back', async () => {
            const { s, goal, sale, enter } = await sold('MONEY_IN');
            await enter('EXPENSE', '900000');
            await pass();
            expect((await standing(s, goal.id)).achieved).toBe(true);

            await testPrisma.entry.update({ where: { id: sale.id }, data: { amount: '300000' } });
            expect(await pass()).toEqual({ achieved: 0, deadlineSoon: 0 });
            expect(await standing(s, goal.id)).toEqual({ percent: 30, achieved: false, checkpoints: [25] });
            await enter('INCOME', '700000');
            expect((await pass()).achieved).toBe(1);
            expect(news('GOAL_ACHIEVED')).toHaveLength(2);
        });

        it('what is left after costs falls with ordinary spending, so it stands', async () => {
            const { s, goal, enter } = await sold('NET');
            await enter('EXPENSE', '900000');
            await pass();
            expect(await standing(s, goal.id)).toEqual({ percent: 10, achieved: true, checkpoints: ALL });
        });
    });

    it('holds with everything happening at once', async () => {
        const { s, goal, second, first } = await withSecondArchived();
        const target = (id: string) => `${s.path}/targets/${id}`;
        const [record1] = (await s.owner.api('get', `${target(first)}/contributions`)).body.data;
        for (let i = 0; i < 6; i++) {
            const answers = await Promise.all([
                s.owner.api('patch', `${target(first)}/contributions/${record1.id}`, { amount: `${(i + 1) * 100_000}` }),
                s.owner.api('post', `${target(second)}/${i % 2 ? 'archive' : 'restore'}`),
                s.owner.api('patch', `${s.path}/goals/${goal.id}`, { title: `Goal ${i}` }),
                s.owner.api('patch', target(first), { name: `Target ${i}` }),
                pass().then(() => ({ status: 200 })),
            ]);
            expect(answers.map((r) => r.status)).toEqual([200, 200, 200, 200, 200]);
        }

        // Whatever order they ran in, it says no more than is true.
        const { percent, achieved, checkpoints } = await standing(s, goal.id);
        expect(achieved).toBe(false);
        expect(checkpoints).toEqual(ALL.filter((c) => c <= percent));
        // One audit row for each time it really was archived or restored, one after the other.
        const moves = (await auditOf(second)).filter((a) => a === 'TARGET_ARCHIVED' || a === 'TARGET_RESTORED');
        expect(moves).toEqual(moves.map((_, i) => (i % 2 ? 'TARGET_RESTORED' : 'TARGET_ARCHIVED')));
    });
});

describe('the hourly pass (§7)', () => {
    it("notices a goal its target carried to 100%, once, and ticks what it passed", async () => {
        const s = await shop();
        const goal = ok(await post(s, money({ autoGenerateQuartiles: true })), 201);
        await record(s, goal.primaryTargetId, '600000');
        // The page is right at once; the stamp comes with the pass.
        expect((await goalOf(s, goal.id)).milestones.map((m: { completed: boolean; completedAt: string | null }) => [m.completed, m.completedAt !== null]))
            .toEqual([[true, false], [true, false], [false, false], [false, false]]);
        expect(await pass()).toEqual({ achieved: 0, deadlineSoon: 0 });
        expect((await goalOf(s, goal.id)).milestones[1].completedAt).not.toBeNull();

        await record(s, goal.primaryTargetId, '400000');
        expect(news()).toHaveLength(0);
        const passes = await Promise.all([pass(), pass(), pass()]);
        expect(passes.reduce((n, p) => n + p.achieved, 0)).toBe(1);
        expect(await pass()).toEqual({ achieved: 0, deadlineSoon: 0 });
        expect(news('GOAL_ACHIEVED').map((n) => n.body)).toEqual(['You reached UGX 1,000,000 of UGX 1,000,000.']);
        // Money taken out afterwards doesn't take the news back.
        await record(s, goal.primaryTargetId, '900000', { kind: 'WITHDRAWAL' });
        await pass();
        expect((await goalOf(s, goal.id))).toMatchObject({ achievedAt: expect.any(String), progress: { percent: 10 } });
        expect(news()).toHaveLength(1);
    });

    it('asks again when the target is set to something else', async () => {
        const s = await shop();
        const goal = ok(await post(s, money({ autoGenerateQuartiles: true })), 201);
        await record(s, goal.primaryTargetId, '1000000');
        await pass();
        ok(await s.owner.api('patch', `${s.path}/targets/${goal.primaryTargetId}`, { amount: '4000000' }), 200);
        expect(await goalOf(s, goal.id)).toMatchObject({ achievedAt: null, progress: { percent: 25 }, milestoneCounts: { completed: 1 } });
        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { target: { amount: '1000000' } }), 200);
        expect(news('GOAL_ACHIEVED')).toHaveLength(2);
    });

    it('warns of a deadline within a week, once per deadline', async () => {
        const s = await shop();
        const runner = await memberOf(s);
        const near = ok(await post(s, books({ assigneeId: runner.id, targetDate: day(7) })), 201);
        ok(await post(s, books({ targetDate: day(8) })), 201);
        ok(await post(s, books({ targetDate: null })), 201);
        ok(await post(s, books({ targetDate: day(3), alertsEnabled: false })), 201);
        ok(await post(s, books({ targetDate: day(3), startDate: day(1) })), 201);
        ok(await post(s, licence({ startDate: day(-20), targetDate: day(-1) })), 201);
        const paused = ok(await post(s, books({ targetDate: day(3) })), 201);
        ok(await s.owner.api('patch', `${s.path}/goals/${paused.id}`, { status: 'PAUSED' }), 200);
        const finished = ok(await post(s, books({ targetDate: day(3), metricTargetValue: '1' })), 201);
        ok(await checkIn(s, finished.id, '1'), 201);

        const passes = await Promise.all([pass(), pass(), pass()]);
        expect(passes.reduce((n, p) => n + p.deadlineSoon, 0)).toBe(1);
        expect(await pass()).toEqual({ achieved: 0, deadlineSoon: 0 });
        // Only the person it is for: whoever set it hears about the outcome.
        expect(news('GOAL_DEADLINE_SOON')).toEqual([expect.objectContaining({
            userId: runner.id, entityId: near.id, groupKey: `goal:${near.id}:deadline:${day(7)}`,
            title: 'Due in 7 days: Read 24 books', body: `The deadline is ${day(7)}. You're 0% of the way there.`,
        })]);

        ok(await s.owner.api('patch', `${s.path}/goals/${near.id}`, { targetDate: day(1) }), 200);
        expect((await pass()).deadlineSoon).toBe(1);
        expect(news('GOAL_DEADLINE_SOON')[1]).toMatchObject({ title: 'Due tomorrow: Read 24 books', groupKey: `goal:${near.id}:deadline:${day(1)}` });
    });

    it("goes by the workspace's own date", async () => {
        const s = await shop();
        await testPrisma.workspace.update({ where: { id: s.id }, data: { timezone: 'Pacific/Kiritimati' } }); // UTC+14
        const goal = ok(await post(s, books({ startDate: '2026-03-01', targetDate: '2026-03-10' })), 201);
        // Still 2 March in UTC, but already the 3rd there: seven days away.
        expect((await pass(new Date('2026-03-02T09:59:00Z'))).deadlineSoon).toBe(0);
        expect((await pass(new Date('2026-03-02T10:01:00Z'))).deadlineSoon).toBe(1);
        // The last day is still in time; the day after is not.
        const reset = () => testPrisma.goal.update({ where: { id: goal.id }, data: { deadlineSoonNotifiedAt: null } });
        await reset();
        expect((await pass(new Date('2026-03-10T09:59:00Z'))).deadlineSoon).toBe(1);
        expect(news().at(-1)?.title).toBe('Due today: Read 24 books');
        await reset();
        expect((await pass(new Date('2026-03-10T10:01:00Z'))).deadlineSoon).toBe(0);
    });

    it('leaves behind-pace alerts to the target', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        expect((await goalOf(s, goal.id)).progress.pace).toBe('BEHIND');
        await pass();
        expect(news()).toHaveLength(0);
        expect(await resolveService(TargetsService).sendAlerts()).toBe(1);
        expect(told.mock.calls.map(([n]) => (n as { type: string }).type)).toEqual(['TARGET_BEHIND']);
    });

    it('goes on when one goal fails', async () => {
        const s = await shop();
        for (let i = 0; i < 2; i++) ok(await post(s, books({ targetDate: day(3) })), 201);
        vi.spyOn(resolveService(TargetsService), 'linkedTo').mockRejectedValueOnce(new Error('broken'));
        expect((await pass()).deadlineSoon).toBe(1);
    });

    it('leaves a deactivated workspace alone', async () => {
        const s = await shop();
        ok(await post(s, books({ targetDate: day(3) })), 201);
        const goal = ok(await post(s, money()), 201);
        await record(s, goal.primaryTargetId, '1000000');
        const active = (isActive: boolean) => testPrisma.workspace.update({ where: { id: s.id }, data: { isActive } });
        await active(false);
        expect(await pass()).toEqual({ achieved: 0, deadlineSoon: 0 });
        expect(news()).toHaveLength(0);
        await active(true);
        expect(await pass()).toEqual({ achieved: 1, deadlineSoon: 1 });
    });

    it('is silent while Goals is withdrawn, and catches up after', async () => {
        const s = await shop();
        ok(await post(s, books({ targetDate: day(3) })), 201);
        await withdraw('GOALS');
        expect(await pass()).toEqual({ achieved: 0, deadlineSoon: 0 });
        await testPrisma.platformFeature.update({ where: { key: 'GOALS' }, data: { lifecycle: 'PUBLISHED' } });
        forgetPlatformCache();
        expect((await pass()).deadlineSoon).toBe(1);
    });
});

describe('feature control (§5)', () => {
    it('is on for every workspace that never chose, personal and business', async () => {
        const owner = await person();
        const home = await testPrisma.workspace.create({
            data: { name: 'Mine', type: WorkspaceType.PERSONAL, ownerId: owner.id, defaultCurrency: 'UGX' },
        });
        const work = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        for (const id of [home.id, work.id]) {
            ok(await post({ owner, id, path: `/workspaces/${id}` }, money()), 201);
        }
    });

    it('refuses everything while withdrawn, and hides the goal on its target', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await withdraw('GOALS');
        const path = `${s.path}/goals/${goal.id}`;
        for (const [method, url] of [
            ['get', `${s.path}/goals`], ['post', `${s.path}/goals`], ['get', path], ['patch', path], ['delete', path],
            ['post', `${path}/archive`], ['post', `${path}/targets`], ['post', `${path}/milestones`], ['get', `${path}/check-ins`],
        ] as const) {
            refused(await s.owner.api(method, url), 'GOALS', 'PLATFORM_ROLLED_BACK');
        }
        expect((await targetOf(s, goal.primaryTargetId)).goal).toBeNull();
        // Still in step underneath, for when it comes back.
        ok(await s.owner.api('patch', `${s.path}/targets/${goal.primaryTargetId}`, { name: 'Renamed' }), 200);
        expect((await testPrisma.goal.findUniqueOrThrow({ where: { id: goal.id } })).title).toBe('Renamed');

        await testPrisma.platformFeature.update({ where: { key: 'GOALS' }, data: { lifecycle: 'HIDDEN' } });
        forgetPlatformCache();
        expect((await s.owner.api('get', `${s.path}/goals`)).status).toBe(404);
    });

    it('without Targets: no money, everything else', async () => {
        const s = await shop();
        const goal = ok(await post(s, money()), 201);
        await switchOff(s, 'TARGETS');
        const before = await rowsOf();
        refused(await post(s, money()), 'TARGETS');
        const steps = ok(await post(s, licence()), 201);
        ok(await post(s, books()), 201);
        refused(await s.owner.api('post', `${s.path}/goals/${steps.id}/targets`, { target: { amount: '5', endDate: day(5) } }), 'TARGETS');
        refused(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { target: { amount: '5' } }), 'TARGETS');
        // The goal itself can still be read, renamed and archived.
        expect(ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { title: 'Still here' }), 200).progress.financial).not.toBeNull();
        ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/archive`, { linkedTargetsAction: 'ARCHIVE_TARGETS' }), 200);
        expect(await rowsOf()).toEqual({ ...before, goals: before.goals + 2, milestones: before.milestones + 3 });
    });

    it('shows a linked project and its tasks only while Projects is on', async () => {
        const s = await shop();
        const project = await testPrisma.project.create({ data: { workspaceId: s.id, name: 'Fit out', createdById: s.owner.id } });
        await testPrisma.task.createMany({
            data: (['TODO', 'DONE', 'DONE'] as const).map((status, i) => ({
                workspaceId: s.id, projectId: project.id, title: `T${i}`, status, createdById: s.owner.id,
            })),
        });
        const goal = ok(await post(s, licence({ linkedProjectId: project.id })), 201);
        const shown = { linkedProjectId: project.id, linkedProject: { id: project.id, name: 'Fit out', status: 'ACTIVE', tasks: { total: 3, done: 2 } } };
        expect(goal).toMatchObject(shown);
        expect(ok(await s.owner.api('get', `${s.path}/goals`), 200)[0]).toMatchObject(shown);

        const patch = (linkedProjectId: string | null) => s.owner.api('patch', `${s.path}/goals/${goal.id}`, { linkedProjectId });
        const elsewhere = await shop(s.owner);
        const other = await testPrisma.project.create({ data: { workspaceId: elsewhere.id, name: 'Other', createdById: s.owner.id } });
        no(await patch(other.id), 404, 'NOT_FOUND');
        no(await post(s, licence({ linkedProjectId: other.id })), 404, 'NOT_FOUND');

        await switchOff(s, 'PROJECTS_TASKS');
        expect(await goalOf(s, goal.id)).toMatchObject({ linkedProjectId: null, linkedProject: null });
        expect(ok(await s.owner.api('get', `${s.path}/goals`), 200)[0]).toMatchObject({ linkedProjectId: null, linkedProject: null });
        refused(await patch(project.id), 'PROJECTS_TASKS');
        refused(await post(s, licence({ linkedProjectId: project.id })), 'PROJECTS_TASKS');
        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { title: 'Renamed' }), 200);
        expect((await testPrisma.goal.findUniqueOrThrow({ where: { id: goal.id } })).linkedProjectId).toBe(project.id);
        ok(await patch(null), 200);
        expect((await testPrisma.goal.findUniqueOrThrow({ where: { id: goal.id } })).linkedProjectId).toBeNull();
    });
});

describe('who sees and does what (§4)', () => {
    it('shows a member their own goals only, and lets them change none', async () => {
        const s = await shop();
        const [cashier, colleague] = [await memberOf(s), await memberOf(s)];
        const own = ok(await post(s, money({ assigneeId: cashier.id })), 201);
        const theirs = ok(await post(s, licence({ assigneeId: colleague.id })), 201);
        const everyones = ok(await post(s, licence()), 201);

        const seen = async (query = '') => (await cashier.api('get', `${s.path}/goals${query}`)).body;
        for (const query of ['', '?assignee=business', `?assignee=${colleague.id}`, '?status=all']) {
            expect((await seen(query)).data.map((g: { id: string }) => g.id), query).toEqual([own.id]);
        }
        expect(await seen()).toMatchObject({ canManage: false, data: [{ isMine: true, canManage: false, canRecord: true }] });
        // What they see through the goal is theirs too.
        expect((await goalOf(s, own.id, cashier)).linkedTargets[0]).toMatchObject({ assignee: { id: cashier.id }, canRecord: true });
        for (const id of [theirs.id, everyones.id, missing]) no(await cashier.api('get', `${s.path}/goals/${id}`), 404, 'NOT_FOUND');

        no(await post(s, licence(), cashier), 403, 'AUTHORIZATION_ERROR');
        const path = `${s.path}/goals/${own.id}`;
        for (const [method, url] of [
            ['patch', path], ['delete', path], ['post', `${path}/archive`], ['post', `${path}/restore`],
            ['post', `${path}/targets`], ['delete', `${path}/targets/${own.primaryTargetId}`],
            ['post', `${path}/milestones/generate-quartiles`],
        ] as const) no(await cashier.api(method, url), 403, 'AUTHORIZATION_ERROR');
        expect((await goalOf(s, own.id)).status).toBe('ACTIVE');
    });

    it('lets a manager see and run them all', async () => {
        const s = await shop();
        const manager = await memberOf(s, WorkspaceRole.GENERAL_MANAGER);
        const goal = ok(await post(s, licence(), manager), 201);
        ok(await manager.api('patch', `${s.path}/goals/${goal.id}`, { status: 'PAUSED' }), 200);
        expect((await manager.api('get', `${s.path}/goals?status=paused`)).body).toMatchObject({ canManage: true, data: [{ id: goal.id }] });
        ok(await manager.api('delete', `${s.path}/goals/${goal.id}`), 200);
    });

    it('answers a malformed id with 400, wherever it is in the path', async () => {
        const s = await shop();
        const goal = ok(await post(s, licence()), 201);
        for (const path of [
            '/workspaces/not-a-uuid/goals', `/workspaces/not-a-uuid/goals/${goal.id}`, `${s.path}/goals/not-a-uuid`,
            `${s.path}/goals/${goal.id}/check-ins/not-a-uuid`, `${s.path}/goals/${goal.id}/milestones/not-a-uuid`,
        ]) {
            const method = path.includes('check-ins') || path.includes('milestones') ? 'delete' : 'get';
            no(await s.owner.api(method, path), 400, 'VALIDATION_ERROR');
        }
        no(await s.owner.api('post', '/workspaces/not-a-uuid/goals', licence()), 400, 'VALIDATION_ERROR');
    });

    it('keeps workspaces apart', async () => {
        const [a, b] = [await shop(), await shop()];
        const goal = ok(await post(a, books({ milestones: ['One'] })), 201);
        no(await b.owner.api('get', `${a.path}/goals`), 403, 'AUTHORIZATION_ERROR');
        const crossed = `${b.path}/goals/${goal.id}`;
        for (const [method, url, body] of [
            ['get', crossed, undefined], ['patch', crossed, { title: 'x' }], ['delete', crossed, undefined],
            ['post', `${crossed}/archive`, undefined], ['post', `${crossed}/check-ins`, { date: day(), value: '1' }],
            ['patch', `${crossed}/milestones/${goal.milestones[0].id}`, { completed: true }],
            ['post', `${crossed}/targets`, { target: { amount: '5', endDate: day(5) } }],
        ] as const) no(await b.owner.api(method, url, body), 404, 'NOT_FOUND');
        expect(await goalOf(a, goal.id)).toMatchObject({ title: 'Read 24 books', checkIns: [], milestoneCounts: { completed: 0 } });
    });

    it('gives a goal and its targets to the same person (§3.3)', async () => {
        const s = await shop();
        const [first, second] = [await memberOf(s), await memberOf(s)];
        const goal = ok(await post(s, money({ assigneeId: first.id })), 201);
        const target = () => testPrisma.target.findUniqueOrThrow({ where: { id: goal.primaryTargetId } });
        expect((await target()).assigneeId).toBe(first.id);

        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { assigneeId: second.id }), 200);
        expect((await target()).assigneeId).toBe(second.id);
        ok(await s.owner.api('patch', `${s.path}/targets/${goal.primaryTargetId}`, { assigneeId: null }), 200);
        expect((await goalOf(s, goal.id)).assignee).toBeNull();
        no(await second.api('get', `${s.path}/goals/${goal.id}`), 404, 'NOT_FOUND');

        // With two targets it is one decision, made on the goal.
        const other = await standalone(s);
        ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/targets`, { existingTargetId: other.id }), 201);
        no(await s.owner.api('patch', `${s.path}/targets/${other.id}`, { assigneeId: first.id }), 400, 'TARGET_LINKED_TO_GOAL');
        ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { assigneeId: first.id }), 200);
        expect(await testPrisma.target.count({ where: { goalId: goal.id, assigneeId: first.id } })).toBe(2);
    });

    it('refuses a person who is not in the workspace, and anyone in a personal one', async () => {
        const s = await shop();
        const stranger = await createUser();
        no(await post(s, licence({ assigneeId: stranger.id })), 400, 'INVALID_ASSIGNEE');
        const goal = ok(await post(s, licence()), 201);
        no(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { assigneeId: stranger.id }), 400, 'INVALID_ASSIGNEE');
        const home = await testPrisma.workspace.create({
            data: { name: 'Mine', type: WorkspaceType.PERSONAL, ownerId: s.owner.id, defaultCurrency: 'UGX' },
        });
        no(await s.owner.api('post', `/workspaces/${home.id}/goals`, licence({ assigneeId: s.owner.id })), 400, 'INVALID_ASSIGNEE');
    });
});

describe('the list (§6.1)', () => {
    it('filters, and puts your own first, then the soonest deadline', async () => {
        const s = await shop();
        const make = async (body: object) => ok(await post(s, body), 201).id as string;
        const open = await make(licence({ title: 'Open' }));
        const late = await make(licence({ title: 'Late', targetDate: day(50) }));
        const soon = await make(books({ title: 'Soon', targetDate: day(5) }));
        const mine = await make(licence({ title: 'Mine', assigneeId: s.owner.id }));
        const paused = await make(licence({ title: 'Paused' }));
        const done = await make(licence({ title: 'Done' }));
        const archived = await make(licence({ title: 'Archived' }));
        ok(await s.owner.api('patch', `${s.path}/goals/${paused}`, { status: 'PAUSED' }), 200);
        ok(await s.owner.api('patch', `${s.path}/goals/${done}`, { status: 'COMPLETED' }), 200);
        ok(await s.owner.api('post', `${s.path}/goals/${archived}/archive`), 200);

        const ids = async (query = '') =>
            ok(await s.owner.api('get', `${s.path}/goals${query}`), 200).map((g: { id: string }) => g.id);
        expect(await ids()).toEqual([mine, soon, late, open]);
        expect(await ids('?limit=2')).toEqual([mine, soon]);
        expect(await ids('?status=paused')).toEqual([paused]);
        expect(await ids('?status=completed')).toEqual([done]);
        expect(await ids('?status=archived')).toEqual([archived]);
        expect(await ids('?status=all')).toHaveLength(7);
        expect(await ids('?trackingMode=METRIC')).toEqual([soon]);
        expect(await ids('?category=Learning')).toEqual([soon]);
        expect(await ids('?assignee=me')).toEqual([mine]);
        expect(await ids('?assignee=business')).toEqual([soon, late, open]);
        no(await s.owner.api('get', `${s.path}/goals?status=current`), 400, 'VALIDATION_ERROR');
    });
});

describe('categories (§1)', () => {
    const inCategory = (category: unknown, over: object = {}) => licence({ category, ...over });
    const saved = async (s: Shop, category: unknown, over: object = {}) => ok(await post(s, inCategory(category, over)), 201);
    const rename = async (s: Shop, id: string, category: string) =>
        ok(await s.owner.api('patch', `${s.path}/goals/${id}`, { category }), 200).category as string;
    const list = async (s: Shop, query = '', who = s.owner) => {
        const res = await who.api('get', `${s.path}/goals${query}`);
        expect(res.status, res.body.message).toBe(200);
        return {
            titles: res.body.data.map((g: { title: string }) => g.title).sort() as string[],
            categories: res.body.categories as string[],
        };
    };

    it('are whatever people call them, tidied up', async () => {
        const s = await shop();
        expect((await saved(s, 'Real Estate')).category).toBe('Real Estate');
        expect((await saved(s, 'MBA')).category).toBe('MBA');
        const fees = await saved(s, '  School \t\n  Fees ');
        expect(fees.category).toBe('School Fees');
        expect((await goalOf(s, fees.id)).category).toBe('School Fees');
        expect((await saved(s, undefined)).category).toBe('Other');
        expect(await rename(s, fees.id, ' Farm   Expansion ')).toBe('Farm Expansion');

        const longest = 'x'.repeat(60);
        expect((await saved(s, ` ${longest} `)).category).toBe(longest);
        for (const refusedOne of [`${longest}x`, '', '   ', null, 5]) {
            no(await post(s, inCategory(refusedOne)), 400, 'VALIDATION_ERROR');
            no(await s.owner.api('patch', `${s.path}/goals/${fees.id}`, { category: refusedOne }), 400, 'VALIDATION_ERROR');
        }
        no(await s.owner.api('get', `${s.path}/goals?category=${longest}x`), 400, 'VALIDATION_ERROR');
        expect((await goalOf(s, fees.id)).category).toBe('Farm Expansion');
    });

    it.each([
        ['SAVINGS', 'Savings'], ['PURCHASE', 'Purchase'], ['BUSINESS', 'Business'], ['HEALTH', 'Health'],
        ['LEARNING', 'Learning'], ['PERSONAL', 'Personal'], ['CUSTOM', 'Other'],
    ])('take %s, as an app that is not updated yet sends it, for %s', async (former, name) => {
        const s = await shop();
        const goal = await saved(s, former, { title: 'By its old name' });
        expect(goal.category).toBe(name);
        await saved(s, 'Something else');
        expect((await list(s, `?category=${former}`)).titles).toEqual(['By its old name']);
        expect(await rename(s, goal.id, 'MBA')).toBe('MBA');
        expect(await rename(s, goal.id, former)).toBe(name);
    });

    it('are spelt one way across a workspace, and a goal alone in one can correct it', async () => {
        const [s, elsewhere] = [await shop(), await shop()];
        await saved(elsewhere, 'REAL ESTATE');
        const first = await saved(s, 'real estate');
        expect(first.category).toBe('real estate');
        expect(await rename(s, first.id, 'Real Estate')).toBe('Real Estate');

        const second = await saved(s, 'REAL estate');
        expect(second.category).toBe('Real Estate');
        const third = await saved(s, 'Travel');
        expect(await rename(s, third.id, 'real  ESTATE')).toBe('Real Estate');
        // Shared now, so one goal cannot respell it for the others.
        expect(await rename(s, first.id, 'real estate')).toBe('Real Estate');
        expect((await list(s)).categories).toEqual(['Real Estate']);

        const written = await testPrisma.auditLog.findMany({
            where: { resourceId: { in: [second.id, third.id] } }, orderBy: { createdAt: 'asc' }, select: { details: true },
        });
        expect(written.map(({ details }) => (details as { category: string }).category)).toEqual(['Real Estate', 'Travel', 'Real Estate']);
    });

    it('are only ever compared with themselves, whatever characters are in them', async () => {
        const s = await shop();
        for (const category of ['100 days', '100%', 'A_B', 'AxB', 'c\\d', 'cd']) {
            expect((await saved(s, category, { title: category })).category).toBe(category);
        }
        for (const [asked, found] of [['100%', '100%'], ['a_b', 'A_B'], ['axb', 'AxB'], ['C\\D', 'c\\d'], ['%', null]] as const) {
            expect((await list(s, `?category=${encodeURIComponent(asked)}`)).titles, asked).toEqual(found ? [found] : []);
        }
        expect((await saved(s, 'a_b')).category).toBe('A_B');
        expect((await saved(s, 'C\\D')).category).toBe('c\\d');
    });

    it('filter the list whatever their case, and are listed with it whatever the filters', async () => {
        const s = await shop();
        await saved(s, 'Real Estate', { title: 'Plot' });
        const paused = await saved(s, 'Real Estate', { title: 'Flat' });
        const archived = await saved(s, 'Health', { title: 'Run' });
        const done = await saved(s, 'business', { title: 'Shop' });
        ok(await s.owner.api('patch', `${s.path}/goals/${paused.id}`, { status: 'PAUSED' }), 200);
        ok(await s.owner.api('patch', `${s.path}/goals/${done.id}`, { status: 'COMPLETED' }), 200);
        ok(await s.owner.api('post', `${s.path}/goals/${archived.id}/archive`), 200);

        expect((await list(s, '?category=real estate')).titles).toEqual(['Plot']);
        expect((await list(s, '?category=%20REAL%20%20ESTATE&status=all')).titles).toEqual(['Flat', 'Plot']);
        for (const query of ['', '?status=paused', '?status=archived&limit=1', '?category=Travel', '?trackingMode=METRIC', '?assignee=me']) {
            expect((await list(s, query)).categories, query).toEqual(['business', 'Health', 'Real Estate']);
        }

        // Two saved at the same moment can still differ. They are listed as one, and found together.
        await testPrisma.goal.update({ where: { id: paused.id }, data: { category: 'REAL ESTATE' } });
        expect((await list(s)).categories).toEqual(['business', 'Health', 'Real Estate']);
        expect((await list(s, '?category=Real Estate&status=all')).titles).toEqual(['Flat', 'Plot']);
        expect((await list(await shop())).categories).toEqual([]);
    });

    it('are shown to a member only for the goals that are theirs', async () => {
        const s = await shop();
        const [cashier, newcomer] = [await memberOf(s), await memberOf(s)];
        const manager = await memberOf(s, WorkspaceRole.GENERAL_MANAGER);
        await saved(s, 'Selling the company');
        await saved(s, 'Mortgage', { assigneeId: s.owner.id });
        await saved(s, 'School Fees', { assigneeId: cashier.id });
        const old = await saved(s, 'Wedding', { assigneeId: cashier.id });
        ok(await s.owner.api('post', `${s.path}/goals/${old.id}/archive`), 200);

        const everything = ['Mortgage', 'School Fees', 'Selling the company', 'Wedding'];
        expect((await list(s)).categories).toEqual(everything);
        expect((await list(s, '', manager)).categories).toEqual(everything);
        for (const query of ['', '?status=all', '?assignee=business', `?assignee=${s.owner.id}`, '?category=Mortgage']) {
            expect((await list(s, query, cashier)).categories, query).toEqual(['School Fees', 'Wedding']);
            expect((await list(s, query, newcomer)).categories, query).toEqual([]);
        }
        expect((await list(s, '?category=Mortgage&status=all', cashier)).titles).toEqual([]);
    });

    it('count the books for a business goal however that is written, and only for that', async () => {
        const s = await shop();
        const sourceFor = async (category: string) => ok(await post(s, money({ category })), 201).linkedTargets[0].source;
        for (const category of ['business', 'Business', 'BUSINESS', ' bUsInEsS ']) expect(await sourceFor(category), category).toBe('BOOKS');
        for (const category of ['Business trip', 'Real Estate']) expect(await sourceFor(category), category).toBe('MANUAL');

        const steps = await saved(s, 'business');
        const upgraded = ok(await s.owner.api('post', `${s.path}/goals/${steps.id}/targets`, {
            target: { amount: '1000', endDate: day(30) },
        }), 201);
        expect(upgraded.linkedTargets[0]).toMatchObject({ source: 'BOOKS', goal: { category: 'business' } });
    });

    it('go with the goal on its target', async () => {
        const s = await shop();
        const goal = ok(await post(s, money({ category: 'Real Estate' })), 201);
        expect((await targetOf(s, goal.primaryTargetId)).goal).toEqual({ id: goal.id, title: 'Buy a car', category: 'Real Estate' });
        await rename(s, goal.id, 'Property Investment');
        const targets = ok(await s.owner.api('get', `${s.path}/targets`), 200);
        expect(targets.map((t: { goal: object }) => t.goal)).toEqual([{ id: goal.id, title: 'Buy a car', category: 'Property Investment' }]);
    });
});

describe('leaving', () => {
    it("archives a departed person's goals with their targets, able to come back together (§8)", async () => {
        const s = await shop();
        const leaver = await memberOf(s);
        const goal = ok(await post(s, money({ assigneeId: leaver.id })), 201);
        const others = ok(await post(s, licence()), 201);
        const request = await testPrisma.accountDeletionRequest.create({
            data: { userId: leaver.id, source: 'IN_APP', status: 'SCHEDULED', scheduledFor: new Date(Date.now() - 1000) },
        });
        expect(await resolveService(AccountDeletionService).execute(request.id)).toBe(true);
        expect((await testPrisma.user.findUniqueOrThrow({ where: { id: leaver.id } })).deletedAt).not.toBeNull();

        expect(await testPrisma.goal.findUniqueOrThrow({ where: { id: goal.id } }))
            .toMatchObject({ status: 'ARCHIVED', archivedFromStatus: 'ACTIVE' });
        expect((await goalOf(s, others.id)).status).toBe('ACTIVE');
        const back = ok(await s.owner.api('post', `${s.path}/goals/${goal.id}/restore`, { restoreLinkedTargets: true }), 200);
        expect(back).toMatchObject({ status: 'ACTIVE', linkedTargets: [{ archivedAt: null }] });
    });

    it('goes with its workspace, though goals and targets point at each other', async () => {
        const s = await shop();
        const goal = ok(await post(s, money({ autoGenerateQuartiles: true })), 201);
        await record(s, goal.primaryTargetId, '5');
        const metric = ok(await post(s, books()), 201);
        ok(await checkIn(s, metric.id, '1'), 201);
        await testPrisma.$transaction((tx) => purgeWorkspace(tx, s.id));
        expect(await rowsOf()).toEqual({ goals: 0, targets: 0, milestones: 0 });
        expect(await testPrisma.goalCheckIn.count()).toBe(0);
    });
});

/*
 * Entry times are stored as UTC clock times without a zone. Postgres compares
 * one with an instant by reading it in the session's own time zone, so on a
 * server that isn't set to UTC the edges of the period would shift by hours.
 */
describe("the books, whatever time zone the database's session is in", () => {
    const at = (offset: number, hour: number, minute: number) =>
        DateTime.now().setZone(ZONE).plus({ days: offset }).set({ hour, minute, second: 0, millisecond: 0 }).toJSDate();

    it.each(['UTC', 'Africa/Kampala', 'America/New_York'])('counts the first and last local hours, and nothing outside them, in %s', async (zone) => {
        const s = await shop();
        const book = await createCashbook(s.id, s.owner.id);
        const entry = (when: Date, amount: string) => testPrisma.entry.create({
            data: { cashbookId: book.id, createdById: s.owner.id, type: 'INCOME', amount, description: 'Sale', entryDate: when, status: 'POSTED' },
        });
        await entry(at(-3, 0, 30), '100'); // the first local hour of the first day
        await entry(at(-1, 12, 0), '1');
        await entry(at(0, 23, 30), '10'); // the last local hour of the last day
        await entry(at(-4, 23, 30), '4000'); // an hour before it starts
        await entry(at(1, 0, 30), '5000'); // an hour after it ends

        const target = await standalone(s, {
            name: 'Sales', source: 'BOOKS', metric: 'MONEY_IN', amount: '1000',
            period: { kind: 'custom', startDate: day(-3), endDate: day() },
        });
        const goal = ok(await post(s, money(
            { title: 'Sell more', category: 'Business', startDate: day(-3), targetDate: day() },
            { source: 'BOOKS', metric: 'MONEY_IN', amount: '1000' },
        )), 201);

        const seen = await testPrisma.$transaction(async (tx) => {
            await tx.$executeRawUnsafe(`SET LOCAL TIME ZONE '${zone}'`);
            const [{ TimeZone }] = await tx.$queryRaw<[{ TimeZone: string }]>`SHOW TIME ZONE`;
            const targets = new TargetsService(tx as never);
            return {
                TimeZone,
                target: await targets.get(s.id, target.id, SYSTEM),
                goal: await new GoalsService(tx as never, targets).get(s.id, goal.id, SYSTEM),
            };
        });

        expect(seen.TimeZone).toBe(zone);
        const counted = [[day(-3), '100.00'], [day(-2), '0.00'], [day(-1), '1.00'], [day(), '10.00']];
        for (const { progress, series } of [seen.target, seen.goal.linkedTargets[0]]) {
            expect(progress.achieved).toBe('111.00');
            expect(series.map((p) => [p.date, p.actual])).toEqual(counted);
        }
        expect(seen.goal.progress.financial?.achieved).toBe('111.00');
    });
});

describe('which books a goal and its targets count (§3.2, §6.1)', () => {
    const named = (...books: Array<{ id: string; name: string }>) => books.map(({ id, name }) => ({ id, name }));
    const names = (rows: Array<{ title?: string; name?: string }>) => rows.map((r) => r.title ?? r.name).sort();
    const list = async (s: Shop, what: 'goals' | 'targets', query: string) =>
        names(ok(await s.owner.api('get', `${s.path}/${what}?${query}`), 200));

    /** Three books, with 250 in the shop, 500 less 100 spent online, and nothing in rentals. */
    async function threeBooks() {
        const s = await shop();
        const [main, online, rentals] = [
            await createCashbook(s.id, s.owner.id, { name: 'Main Shop' }),
            await createCashbook(s.id, s.owner.id, { name: 'Online Store' }),
            await createCashbook(s.id, s.owner.id, { name: 'Rentals' }),
        ];
        const entry = (cashbookId: string, amount: string, type: 'INCOME' | 'EXPENSE' = 'INCOME') => testPrisma.entry.create({
            data: {
                cashbookId, createdById: s.owner.id, type, amount, description: 'x', status: 'POSTED',
                entryDate: DateTime.now().setZone(ZONE).set({ hour: 0, minute: 1 }).toJSDate(),
            },
        });
        await entry(main.id, '250');
        await entry(online.id, '500');
        await entry(online.id, '100', 'EXPENSE');
        return { s, main, online, rentals, entry };
    }
    const sales = (target: object = {}, over: object = {}) =>
        money({ title: 'Sales', category: 'Business', ...over }, { source: 'BOOKS', amount: '1000', ...target });
    const reached = async (s: Shop, id: string) => {
        const goal = await goalOf(s, id);
        return {
            percent: goal.progress.percent,
            checkpoints: goal.milestones
                .filter((m: { completed: boolean }) => m.completed)
                .map((m: { autoThresholdPercent: number }) => m.autoThresholdPercent),
        };
    };

    it('changes them through the goal, and measures it again at once', async () => {
        const { s, main, online } = await threeBooks();
        const goal = ok(await post(s, sales({ cashbookIds: [online.id] }, { autoGenerateQuartiles: true })), 201);
        expect(await reached(s, goal.id)).toEqual({ percent: 50, checkpoints: [25, 50] });
        const change = async (target: object) => ok(await s.owner.api('patch', `${s.path}/goals/${goal.id}`, { target }), 200);
        const stamped = async () => (await testPrisma.goalMilestone.findMany({
            where: { goalId: goal.id, completedAt: { not: null } }, orderBy: { sortOrder: 'asc' },
        })).map((m) => m.autoThresholdPercent);

        const both = await change({ cashbookIds: [main.id, online.id] });
        expect(both.linkedTargets[0].cashbooks).toHaveLength(2);
        expect(both.linkedTargets[0].cashbooks).toEqual(expect.arrayContaining(named(main, online)));
        expect(await reached(s, goal.id)).toEqual({ percent: 75, checkpoints: [25, 50, 75] });
        expect(await stamped()).toEqual([25, 50, 75]);

        // What was spent now counts: 75 is no longer true, and was never earned.
        expect((await change({ metric: 'NET' })).linkedTargets[0].metric).toBe('NET');
        expect(await reached(s, goal.id)).toEqual({ percent: 65, checkpoints: [25, 50] });
        expect(await stamped()).toEqual([25, 50]);

        await change({ cashbookIds: [main.id] });
        expect(await reached(s, goal.id)).toEqual({ percent: 25, checkpoints: [25] });
        expect(await stamped()).toEqual([25]);

        // None named is every book again.
        expect((await change({ cashbookIds: [], metric: 'MONEY_IN' })).linkedTargets[0]).toMatchObject({ cashbooks: [], metric: 'MONEY_IN' });
        expect(await reached(s, goal.id)).toEqual({ percent: 75, checkpoints: [25, 50, 75] });
        expect(await targetOf(s, goal.primaryTargetId)).toMatchObject({ cashbooks: [], metric: 'MONEY_IN' });
    });

    it('refuses books on a target recorded by hand, from elsewhere, or with Targets off, and changes nothing', async () => {
        const { s, main, online } = await threeBooks();
        const other = await shop(s.owner);
        const theirs = await createCashbook(other.id, s.owner.id);
        const byHand = ok(await post(s, money()), 201);
        const goal = ok(await post(s, sales({ cashbookIds: [online.id] })), 201);
        const change = (id: string, body: object) => s.owner.api('patch', `${s.path}/goals/${id}`, body);

        no(await change(byHand.id, { title: 'Later', target: { cashbookIds: [main.id] } }), 400, 'INVALID_SOURCE_FIELD');
        no(await change(byHand.id, { title: 'Later', target: { metric: 'NET' } }), 400, 'INVALID_SOURCE_FIELD');
        for (const cashbookIds of [[theirs.id], [main.id, theirs.id], [missing]]) {
            no(await change(goal.id, { title: 'Later', target: { cashbookIds } }), 400, 'INVALID_CASHBOOK');
        }
        no(await change(goal.id, { target: { cashbookIds: ['x'] } }), 400, 'VALIDATION_ERROR');
        no(await change(goal.id, { target: { metric: 'PROFIT' } }), 400, 'VALIDATION_ERROR');
        no(await change(goal.id, { target: {} }), 400, 'VALIDATION_ERROR');
        await switchOff(s, 'TARGETS');
        refused(await change(goal.id, { title: 'Later', target: { cashbookIds: [main.id] } }), 'TARGETS');
        refused(await change(goal.id, { title: 'Later', target: { metric: 'NET' } }), 'TARGETS');

        expect((await goalOf(s, byHand.id)).title).toBe('Buy a car');
        expect(await goalOf(s, goal.id)).toMatchObject({
            title: 'Sales', linkedTargets: [{ name: 'Sales', metric: 'MONEY_IN', cashbooks: named(online) }],
        });
    });

    it('says in the list what each target counts', async () => {
        const { s, online } = await threeBooks();
        ok(await post(s, sales({ cashbookIds: [online.id], metric: 'NET' })), 201);
        ok(await post(s, money()), 201);
        const goals = ok(await s.owner.api('get', `${s.path}/goals`), 200) as Array<{ title: string; linkedTargets: object[] }>;
        const linked = (title: string) => goals.find((g) => g.title === title)!.linkedTargets;
        expect(linked('Sales')).toEqual([expect.objectContaining({ source: 'BOOKS', metric: 'NET', cashbooks: named(online) })]);
        expect(linked('Buy a car')).toEqual([expect.objectContaining({ source: 'MANUAL', metric: 'MONEY_IN', cashbooks: [] })]);
    });

    it('filters targets by the book they name, or by counting every book', async () => {
        const { s, main, online, rentals } = await threeBooks();
        const target = (name: string, over: object = {}) => standalone(s, { name, source: 'BOOKS', ...over });
        await target('Everything');
        await target('Main', { cashbookIds: [main.id] });
        await target('Main and online', { cashbookIds: [main.id, online.id] });
        await standalone(s, { name: 'By hand' });
        const old = await target('Old', { cashbookIds: [main.id] });
        ok(await s.owner.api('post', `${s.path}/targets/${old.id}/archive`), 200);

        expect(await list(s, 'targets', '')).toEqual(['By hand', 'Everything', 'Main', 'Main and online']);
        expect(await list(s, 'targets', 'cashbookId=all_books')).toEqual(['Everything']);
        expect(await list(s, 'targets', `cashbookId=${main.id}`)).toEqual(['Main', 'Main and online']);
        expect(await list(s, 'targets', `cashbookId=${online.id}`)).toEqual(['Main and online']);
        expect(await list(s, 'targets', `cashbookId=${rentals.id}`)).toEqual([]);
        expect(await list(s, 'targets', `cashbookId=${main.id}&status=archived`)).toEqual(['Old']);
        expect(await list(s, 'targets', `cashbookId=${main.id}&status=all`)).toEqual(['Main', 'Main and online', 'Old']);
        expect(await list(s, 'targets', `cashbookId=${missing}`)).toEqual([]);
        no(await s.owner.api('get', `${s.path}/targets?cashbookId=main`), 400, 'VALIDATION_ERROR');
    });

    it('filters goals by the books their live targets count', async () => {
        const { s, main, online, rentals } = await threeBooks();
        const goal = async (title: string, target: object, over: object = {}) => ok(await post(s, sales(target, { title, ...over })), 201);
        await goal('Everything', {});
        await goal('Main', { cashbookIds: [main.id] });
        await goal('By hand', { source: 'MANUAL' });
        ok(await post(s, books()), 201);
        const two = await goal('Online, then rentals', { cashbookIds: [online.id] });
        const added = ok(await s.owner.api('post', `${s.path}/goals/${two.id}/targets`, {
            target: { amount: '10', source: 'BOOKS', cashbookIds: [rentals.id] },
        }), 201);
        const away = await goal('Put away', { cashbookIds: [main.id] });
        ok(await s.owner.api('post', `${s.path}/goals/${away.id}/archive`, { linkedTargetsAction: 'ARCHIVE_TARGETS' }), 200);

        expect(await list(s, 'goals', 'cashbookId=all_books')).toEqual(['Everything']);
        expect(await list(s, 'goals', `cashbookId=${main.id}`)).toEqual(['Main']);
        expect(await list(s, 'goals', `cashbookId=${online.id}`)).toEqual(['Online, then rentals']);
        expect(await list(s, 'goals', `cashbookId=${rentals.id}`)).toEqual(['Online, then rentals']);
        expect(await list(s, 'goals', `cashbookId=${main.id}&status=archived`)).toEqual(['Put away']);
        expect(await list(s, 'goals', `cashbookId=${main.id}&status=all`)).toEqual(['Main', 'Put away']);
        expect(await list(s, 'goals', `cashbookId=${main.id}&trackingMode=METRIC`)).toEqual([]);
        no(await s.owner.api('get', `${s.path}/goals?cashbookId=main`), 400, 'VALIDATION_ERROR');

        // A target put away no longer measures a goal that goes on without it.
        const second = added.linkedTargets.find((t: { id: string }) => t.id !== two.primaryTargetId);
        ok(await s.owner.api('post', `${s.path}/targets/${second.id}/archive`), 200);
        expect(await list(s, 'goals', `cashbookId=${rentals.id}`)).toEqual([]);
    });

    it('does not widen what somebody sees', async () => {
        const { s, main } = await threeBooks();
        const member = await memberOf(s);
        ok(await post(s, sales({ cashbookIds: [main.id] })), 201);
        ok(await post(s, sales({ cashbookIds: [main.id] }, { title: 'Mine', assigneeId: member.id })), 201);
        for (const what of ['goals', 'targets']) {
            const seen = ok(await member.api('get', `${s.path}/${what}?cashbookId=${main.id}`), 200);
            expect(names(seen)).toEqual(['Mine']);
        }
    });

    it.each(['archived', 'deleted'] as const)('keeps counting only the books it names when one is %s', async (how) => {
        const { s, main, online, rentals, entry } = await threeBooks();
        const goal = ok(await post(s, sales({ cashbookIds: [rentals.id] })), 201);
        await entry(rentals.id, '100');
        if (how === 'archived') {
            ok(await s.owner.api('post', `/cashbooks/${rentals.id}/archive`, { archive: true }), 200);
        } else {
            await testPrisma.cashbook.update({ where: { id: rentals.id }, data: { isActive: false } });
        }

        // Not one of the other books' 750 is let in.
        const still = { cashbooks: named(rentals), progress: { achieved: '100.00', percent: 10 } };
        expect(await testPrisma.targetCashbook.count({ where: { targetId: goal.primaryTargetId } })).toBe(1);
        expect(await targetOf(s, goal.primaryTargetId)).toMatchObject(still);
        expect((await goalOf(s, goal.id)).linkedTargets[0]).toMatchObject(still);
        expect(await list(s, 'goals', `cashbookId=${rentals.id}`)).toEqual(['Sales']);

        // Editing the rest of the scope can keep it, from either side.
        const change = (path: string, body: object) => s.owner.api('patch', `${s.path}${path}`, body);
        const viaGoal = (cashbookIds: string[]) => change(`/goals/${goal.id}`, { target: { cashbookIds } });
        ok(await viaGoal([rentals.id, main.id]), 200);
        const kept = ok(await change(`/targets/${goal.primaryTargetId}`, { cashbookIds: [rentals.id, online.id] }), 200);
        expect(kept.cashbooks).toEqual(expect.arrayContaining(named(rentals, online)));
        expect(kept.progress.achieved).toBe('600.00');

        // Once left out, a deleted book is gone for good. An archived one still belongs to the workspace.
        ok(await viaGoal([online.id]), 200);
        const again = await viaGoal([rentals.id]);
        if (how === 'archived') ok(again, 200);
        else no(again, 400, 'INVALID_CASHBOOK');
    });
});
