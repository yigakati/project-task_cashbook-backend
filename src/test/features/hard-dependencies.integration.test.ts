/**
 * The invariant every switch, override and automatic unlock must keep: a
 * feature is never usable while something it needs is not.
 *
 * Each requirement in the catalog (INVOICING needs OBLIGATIONS, and so on) is
 * taken away in every way it can be taken away, with and without InChange
 * having forced the dependent feature on.
 */
import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { resetDatabase, testPrisma } from '../setup';
import {
    type Business,
    business,
    forgetPlatformCache,
    loadApp,
    ok,
    person,
    personal,
    platform,
    refused,
    resolved,
    saved,
    superAdmin,
    toggle,
} from './on-off.harness';
import {
    FEATURE_CATALOG,
    getFeatureDefinition,
    getTransitiveDependencies,
    type FeatureKeyId,
} from '../../core/features/feature-catalog';
import { ensureOrAutoUnlockFeature } from '../../core/features/auto-unlock';
import { backfillWorkspaceFeatures } from '../../core/features/feature-backfill';

let config: { PLAN_LIMITS_ENFORCED: boolean };
let plansWereEnforced: boolean;

beforeAll(async () => {
    await loadApp();
    config = (await import('../../config')).config as typeof config;
    plansWereEnforced = config.PLAN_LIMITS_ENFORCED;
});
afterAll(() => { config.PLAN_LIMITS_ENFORCED = plansWereEnforced; });
beforeEach(async () => {
    await resetDatabase();
    forgetPlatformCache();
});
afterEach(() => {
    config.PLAN_LIMITS_ENFORCED = plansWereEnforced;
    forgetPlatformCache();
});

const label = (key: FeatureKeyId) => getFeatureDefinition(key).label;

/** Every hard requirement in the catalog; Cashbooks can never be off. */
const PAIRS = FEATURE_CATALOG.flatMap((d) =>
    d.requires.filter((r) => r !== 'CASHBOOKS').map((needs) => [d.key, needs] as const),
);
/** Included by default, so only InChange can take it away. */
const LOCKED: FeatureKeyId[] = ['OBLIGATIONS', 'TARGETS', 'GOALS'];

/** Something that writes, for every feature that needs another. */
const WRITES: Partial<Record<FeatureKeyId, (b: Business) => Promise<import('supertest').Response>>> = {
    'OBLIGATIONS.PEER_LINKS': (b) => b.api('post', `/cashbooks/${b.book}/peer-links`),
    INVOICING: (b) => b.api('post', `${b.path}/invoices`),
    'INVOICING.CATALOG': (b) => b.api('post', `${b.path}/catalog/products`),
    'INVENTORY.STOCK_TRANSFERS': (b) => b.api('post', `${b.path}/agreements/stock-requests`),
    'INVENTORY.ITEM_RENTALS': (b) => b.api('post', `${b.path}/inventory/rentals/direct`),
    'PROJECTS_TASKS.EXPENSE_CLAIMS': (b) => b.api('post', `${b.path}/expense-claims`),
    'TIME_ATTENDANCE.LEAVE_OVERTIME': (b) => b.api('post', `${b.path}/attendance/leave`),
    'TICKETING.MEMBERSHIPS': (b) => b.api('post', `${b.path}/ticketing/membership-tiers`),
};

/** The top-level modules to select so `key` is on. */
const modulesFor = (key: FeatureKeyId) =>
    [...getTransitiveDependencies(key), key].filter((k) => !getFeatureDefinition(k).parentKey && k !== 'CASHBOOKS');

describe('the list of requirements', () => {
    it('is the documented one, and every feature with one has a write to try', () => {
        expect(PAIRS.map((p) => p.join(' needs ')).sort()).toEqual([
            'INVENTORY.ITEM_RENTALS needs INVENTORY',
            'INVENTORY.STOCK_TRANSFERS needs INVENTORY',
            'INVOICING needs OBLIGATIONS',
            'INVOICING.CATALOG needs INVOICING',
            'OBLIGATIONS.PEER_LINKS needs OBLIGATIONS',
            'PROJECTS_TASKS.EXPENSE_CLAIMS needs OBLIGATIONS',
            'PROJECTS_TASKS.EXPENSE_CLAIMS needs PROJECTS_TASKS',
            'TICKETING.MEMBERSHIPS needs TICKETING',
            'TIME_ATTENDANCE.LEAVE_OVERTIME needs TIME_ATTENDANCE',
        ]);
        expect(Object.keys(WRITES).sort()).toEqual([...new Set(PAIRS.map(([key]) => key))].sort());
    });
});

describe.each(PAIRS)('%s, which needs %s', (key, needs) => {
    const isSub = getFeatureDefinition(key).parentKey !== null;
    const why = getFeatureDefinition(key).parentKey === needs ? 'PARENT_DISABLED' : 'DEPENDENCY_DISABLED';

    /** Nobody can use `key`: not shown as on, and its write refused. */
    async function expectUnusable(b: Business, how: string) {
        const features = await resolved(b);
        expect({ how, enabled: features[key].enabled, reason: features[key].reason })
            .toEqual({ how, enabled: false, reason: why });
        const res = await WRITES[key]!(b);
        // A hidden module answers as if it did not exist.
        expect({ how, refused: [403, 404].includes(res.status), code: res.body.code })
            .toEqual({ how, refused: true, code: res.status === 404 ? 'NOT_FOUND' : 'FEATURE_DISABLED' });
    }
    async function expectUsable(b: Business, how: string) {
        expect({ how, on: (await resolved(b))[key].enabled }).toEqual({ how, on: true });
        // An empty body gets past the feature check, to be found wanting by the next.
        expect({ how, status: (await WRITES[key]!(b)).status }).toEqual({ how, status: 400 });
    }

    it('stops working however its requirement goes away, forced on or not', async () => {
        const admin = platform(await superAdmin());
        const b = await business(modulesFor(key));
        await expectUsable(b, 'to begin with');
        const before = await saved(b);

        for (const forced of ['NONE', 'FORCE_ENABLE'] as const) {
            await admin.override(b, key, forced);

            await admin.override(b, needs, 'FORCE_DISABLE');
            await expectUnusable(b, `${needs} force-disabled, ${forced}`);
            await admin.override(b, needs, 'NONE');
            await expectUsable(b, `${needs} given back, ${forced}`);

            for (const lifecycle of ['ROLLED_BACK', 'HIDDEN', 'COMING_SOON'] as const) {
                await admin.lifecycle(needs, lifecycle);
                await expectUnusable(b, `${needs} ${lifecycle}, ${forced}`);
                await admin.lifecycle(needs, 'PUBLISHED');
            }
            if (!LOCKED.includes(needs)) {
                await testPrisma.workspaceFeature.update({
                    where: { workspaceId_featureKey: { workspaceId: b.id, featureKey: needs } },
                    data: { enabled: false },
                });
                await expectUnusable(b, `${needs} switched off, ${forced}`);
                await testPrisma.workspaceFeature.update({
                    where: { workspaceId_featureKey: { workspaceId: b.id, featureKey: needs } },
                    data: { enabled: true },
                });
            }
            await expectUsable(b, `everything back, ${forced}`);
        }
        // InChange's levers never rewrite what the workspace had chosen.
        expect(await saved(b)).toEqual(before);
    }, 60_000);

    it('cannot be left on by Settings', async () => {
        const admin = platform(await superAdmin());
        const b = await business(modulesFor(key));

        if (LOCKED.includes(needs)) {
            // The workspace cannot switch it off; InChange can, and then the
            // module cannot be switched on again until it is given back.
            expect((await toggle(b, { [needs]: false })).body.code).toBe('FEATURE_DEFAULT_LOCKED');
            await admin.override(b, needs, 'FORCE_DISABLE');
            const res = await toggle(b, { [key]: true });
            if (isSub) return expect(res.body.code).toBe('SUB_FEATURE_ADMIN_ONLY');
            expect(res.status).toBe(403);
            expect(res.body).toMatchObject({
                code: 'FEATURE_DEPENDENCY_UNAVAILABLE',
                details: { feature: key, dependency: needs, reason: 'ADMIN_FORCE_DISABLED' },
            });
            return expect(res.body.message).toContain(label(needs));
        }

        const off = await toggle(b, { [needs]: false });
        if (isSub) {
            // Nothing to confirm: it rests with its own setting untouched.
            ok(off);
            expect(await saved(b)).toMatchObject({ [needs]: false, [key]: true });
            await expectUnusable(b, 'parent switched off');
            ok(await toggle(b, { [needs]: true }));
            return expectUsable(b, 'parent switched on again');
        }

        expect(off.status).toBe(400);
        expect(off.body).toMatchObject({ code: 'FEATURE_HAS_ACTIVE_DEPENDENTS', details: { dependents: [key] } });
        expect(await saved(b)).toMatchObject({ [needs]: true, [key]: true });

        ok(await toggle(b, { [needs]: false }, { cascadeDependents: true }));
        expect(await saved(b)).toMatchObject({ [needs]: false, [key]: false });

        const alone = await toggle(b, { [key]: true });
        expect(alone.status).toBe(400);
        expect(alone.body).toMatchObject({ code: 'FEATURE_DEPENDENCY_VIOLATION', details: { missing: [needs] } });
        expect(await saved(b)).toMatchObject({ [needs]: false, [key]: false });

        ok(await toggle(b, { [needs]: true, [key]: true }));
        await expectUsable(b, 'both switched on together');
    }, 60_000);
});

describe('setting up a business', () => {
    const create = async (body: object) => {
        const owner = await person();
        const res = await owner.api('post', '/workspaces', {
            name: `Setup ${randomUUID().slice(0, 8)}`, type: 'BUSINESS', defaultCurrency: 'UGX', ...body,
        });
        return { res, made: await testPrisma.workspace.count({ where: { ownerId: owner.id } }) };
    };

    it.each([
        ['INVENTORY.ITEM_RENTALS', ['INVENTORY']],
        ['PROJECTS_TASKS.EXPENSE_CLAIMS', ['PROJECTS_TASKS']],
    ] as const)('refuses %s without what it needs, and makes nothing', async (key, missing) => {
        const { res, made } = await create({ selectedFeatures: [key] });
        expect(res.status).toBe(400);
        expect(res.body).toMatchObject({ code: 'FEATURE_DEPENDENCY_VIOLATION', details: { feature: key, missing } });
        expect(made).toBe(0);
    });

    it('refuses quick setup for a module that was not selected, and makes nothing', async () => {
        for (const quickSetup of [
            { invoicing: { defaultTerms: 'Net 14' } },
            { ticketing: { provisionDefaultDesk: true } },
            { attendance: { dayBoundaryMinutes: 60 } },
        ]) {
            const { res, made } = await create({ selectedFeatures: ['INVENTORY'], quickSetup });
            expect(res.status, JSON.stringify(quickSetup)).toBe(400);
            expect(res.body.code).toBe('QUICK_SETUP_FEATURE_NOT_SELECTED');
            expect(made).toBe(0);
        }
    });

    it('refuses Invoicing while Receivables & payables is withdrawn', async () => {
        const admin = platform(await superAdmin());
        await admin.lifecycle('OBLIGATIONS', 'ROLLED_BACK');
        const { res, made } = await create({ selectedFeatures: ['INVOICING'] });
        expect(res.status).toBe(403);
        expect(res.body).toMatchObject({
            code: 'FEATURE_DEPENDENCY_UNAVAILABLE',
            details: { feature: 'INVOICING', dependency: 'OBLIGATIONS', reason: 'PLATFORM_ROLLED_BACK' },
        });
        expect(made).toBe(0);
    });
});

describe('unlocking automatically', () => {
    /** Each feature an accepted invitation can switch on, and why. */
    const UNLOCKS = [
        ['OBLIGATIONS.PEER_LINKS', 'PEER_LINK_ACCEPTED'],
        ['CASHBOOKS.SHARED_ENTRIES', 'SHARED_ENTRY_ACCEPTED'],
        ['INVENTORY.STOCK_TRANSFERS', 'STOCK_TRANSFER_ACCEPTED'],
    ] as const;

    const chain = (key: FeatureKeyId) =>
        [...getTransitiveDependencies(key), key].filter((k) => k !== 'CASHBOOKS');

    const unlock = (b: Business, featureKey: FeatureKeyId, reason: (typeof UNLOCKS)[number][1]) =>
        testPrisma.$transaction((tx) =>
            ensureOrAutoUnlockFeature(tx, { workspaceId: b.id, featureKey, actor: b.owner.id, reason }));

    /** The person's own books, with the whole chain saved off. */
    async function lockedHome(key: FeatureKeyId) {
        const b = await personal();
        for (const featureKey of chain(key)) {
            await testPrisma.workspaceFeature.upsert({
                where: { workspaceId_featureKey: { workspaceId: b.id, featureKey } },
                create: { workspaceId: b.id, featureKey, enabled: false, source: 'USER_TOGGLE' },
                update: { enabled: false },
            });
        }
        return b;
    }
    const off = (key: FeatureKeyId) => Object.fromEntries(chain(key).map((k) => [k, false]));

    it.each(UNLOCKS)('%s comes on with everything it needs, in one go', async (key, reason) => {
        const b = await lockedHome(key);
        expect((await unlock(b, key, reason)).unlockedKeys).toEqual(chain(key));
        expect(await saved(b)).toMatchObject(Object.fromEntries(chain(key).map((k) => [k, true])));
        expect((await resolved(b))[key].enabled).toBe(true);
    });

    it.each(UNLOCKS)('%s stays off, untouched, while any part of it is not to be had', async (key, reason) => {
        const admin = platform(await superAdmin());
        const b = await lockedHome(key);
        const tryIt = async (blocked: FeatureKeyId, how: string) => {
            await expect(unlock(b, key, reason), `${blocked} ${how}`).rejects.toMatchObject({
                statusCode: how === 'HIDDEN' ? 404 : 403,
            });
            expect(await saved(b), `${blocked} ${how}`).toMatchObject(off(key));
        };

        for (const blocked of chain(key)) {
            await admin.override(b, blocked, 'FORCE_DISABLE');
            await tryIt(blocked, 'FORCE_DISABLE');
            await admin.override(b, blocked, 'NONE');

            for (const lifecycle of ['ROLLED_BACK', 'HIDDEN'] as const) {
                await admin.lifecycle(blocked, lifecycle);
                await tryIt(blocked, lifecycle);
                await admin.lifecycle(blocked, 'PUBLISHED');
            }

            config.PLAN_LIMITS_ENFORCED = true;
            await admin.minPlan(blocked, 'GROWTH');
            await tryIt(blocked, 'PLAN_REQUIRED');
            await admin.minPlan(blocked, 'FREE');
            config.PLAN_LIMITS_ENFORCED = plansWereEnforced;

            await testPrisma.platformFeature.update({ where: { key: blocked }, data: { allowPersonal: false } });
            forgetPlatformCache();
            await tryIt(blocked, 'WORKSPACE_TYPE_UNSUPPORTED');
            await testPrisma.platformFeature.update({ where: { key: blocked }, data: { allowPersonal: true } });
            forgetPlatformCache();
        }
        // With nothing in the way it goes through.
        expect((await unlock(b, key, reason)).unlockedKeys).toEqual(chain(key));
    }, 60_000);
});

describe('the backfill at start-up', () => {
    it('switches on what records need all the way down, and never what InChange took away', async () => {
        const admin = platform(await superAdmin());
        const b = await business(['INVENTORY', 'INVENTORY.ITEM_RENTALS']);
        const item = ok(await b.api('post', `${b.path}/inventory/items`, { name: 'Tent', unit: 'pcs', commercialMode: 'RENT_ONLY' }));
        ok(await b.api('post', `${b.path}/inventory/transactions`, {
            itemId: item.id, transactionType: 'PURCHASE', quantity: 5, unitCost: '1000',
        }));
        ok(await b.api('post', `${b.path}/inventory/rentals/direct`, {
            customerId: b.customer, cashbookId: b.book, itemId: item.id, quantity: 1,
            unitRate: '500', periodUnit: 'DAY', periodCount: 1, startDate: new Date().toISOString(),
        }));

        // As a workspace from before feature control: records, but no rows.
        await testPrisma.workspaceFeature.deleteMany({ where: { workspaceId: b.id } });
        await backfillWorkspaceFeatures(testPrisma);
        expect(await saved(b)).toMatchObject({
            INVENTORY: true, 'INVENTORY.ITEM_RENTALS': true, HOUSING: false, INVOICING: false,
        });
        expect((await resolved(b))['INVENTORY.ITEM_RENTALS'].enabled).toBe(true);

        // Inventory taken away since: a later run fills the gap beside it and
        // leaves the decision alone, so rentals rest until it is given back.
        await admin.override(b, 'INVENTORY', 'FORCE_DISABLE');
        await testPrisma.workspaceFeature.delete({
            where: { workspaceId_featureKey: { workspaceId: b.id, featureKey: 'INVENTORY.ITEM_RENTALS' } },
        });
        await backfillWorkspaceFeatures(testPrisma);
        const row = await testPrisma.workspaceFeature.findUniqueOrThrow({
            where: { workspaceId_featureKey: { workspaceId: b.id, featureKey: 'INVENTORY' } },
        });
        expect(row.adminOverride).toBe('FORCE_DISABLE');
        refused(await b.api('get', `${b.path}/inventory/rentals`), 'INVENTORY', 'ADMIN_FORCE_DISABLED');
        expect((await resolved(b))['INVENTORY.ITEM_RENTALS']).toMatchObject({ enabled: false, reason: 'DEPENDENCY_DISABLED' });
    });
});
