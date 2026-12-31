/**
 * Dynamic feature control, Phase 7 — the ON/OFF matrix, against real Postgres.
 *
 * For every feature with routes of its own, one representative route is
 * probed with the feature on, then off in each way it can be off:
 *
 *   - the workspace's own row off (a module it may switch, or a sub-feature
 *     InChange left off) — while a module included by default stays on;
 *   - its parent or a hard dependency off — the refusal names the blocker;
 *   - a platform FORCE_DISABLE override — which beats everything.
 *
 * Off must mean 403 FEATURE_DISABLED before any handler runs, with the
 * documented details (docs §5.5): `feature` is the one asked for, `reason`
 * says why (PARENT_DISABLED / DEPENDENCY_DISABLED when something beneath it is
 * off) and the message names the root blocker. On must mean the route answers
 * (any status but a feature refusal). The background-job gate,
 * `keepWhereFeatureEnabled` → `enabledWorkspaceIds`, must agree with the
 * route in every cell.
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import { createCashbook, createUser, createWorkspace } from '../factories';
import {
    FEATURE_CATALOG,
    getFeatureDefinition,
    type FeatureKeyId,
} from '../../core/features/feature-catalog';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { keepWhereFeatureEnabled } from '../../core/features/feature-access';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

const resolver = () => resolveService(FeatureResolverService);

interface Fixture {
    ws: string;
    book: string;
    cookie: string;
}

interface Probe {
    method: 'get' | 'post';
    path: (f: Fixture) => string;
}

const ws = (f: Fixture, rest: string) => `/api/v1/workspaces/${f.ws}${rest}`;
const anyId = randomUUID();

/** One route per gated feature. WORKFORCE_HR has no routes yet (docs §2.2). */
const PROBES: Partial<Record<FeatureKeyId, Probe>> = {
    'CASHBOOKS.SHARED_ENTRIES': { method: 'get', path: (f) => `/api/v1/entries/${anyId}/sharing/cashbook/${f.book}` },
    'CASHBOOKS.RECEIPTS': { method: 'get', path: (f) => `/api/v1/entries/${anyId}/receipt/cashbook/${f.book}` },
    OBLIGATIONS: { method: 'get', path: (f) => `/api/v1/cashbooks/${f.book}/obligations` },
    'OBLIGATIONS.PEER_LINKS': { method: 'post', path: (f) => `/api/v1/cashbooks/${f.book}/peer-links` },
    TARGETS: { method: 'get', path: (f) => ws(f, '/targets') },
    GOALS: { method: 'get', path: (f) => ws(f, '/goals') },
    INVOICING: { method: 'get', path: (f) => ws(f, '/invoices/reports/summary') },
    'INVOICING.CATALOG': { method: 'get', path: (f) => ws(f, '/catalog/taxes') },
    ACCOUNTING: { method: 'get', path: (f) => ws(f, '/chart-of-accounts') },
    INVENTORY: { method: 'get', path: (f) => ws(f, '/inventory/items') },
    'INVENTORY.STOCK_TRANSFERS': { method: 'post', path: (f) => ws(f, '/agreements/stock-requests') },
    'INVENTORY.ITEM_RENTALS': { method: 'get', path: (f) => ws(f, '/inventory/rentals') },
    PROJECTS_TASKS: { method: 'get', path: (f) => ws(f, '/projects') },
    'PROJECTS_TASKS.EXPENSE_CLAIMS': { method: 'get', path: (f) => ws(f, '/expense-claims') },
    TIME_ATTENDANCE: { method: 'get', path: (f) => ws(f, '/attendance/settings') },
    'TIME_ATTENDANCE.LEAVE_OVERTIME': { method: 'get', path: (f) => ws(f, '/attendance/leave-types') },
    TICKETING: { method: 'get', path: (f) => ws(f, '/ticketing/today') },
    'TICKETING.MEMBERSHIPS': { method: 'get', path: (f) => ws(f, '/ticketing/membership-tiers') },
    HOUSING: { method: 'get', path: (f) => ws(f, '/housing/summary') },
    DEVELOPER_API: { method: 'get', path: (f) => ws(f, '/api-keys') },
};

const PROBED = Object.keys(PROBES) as FeatureKeyId[];
/**
 * Routes that sit under their parent's own guard answer for the parent first:
 * /inventory/rentals is inside the INVENTORY router, leave types inside the
 * TIME_ATTENDANCE one, and membership tiers behind `requireTicketing`.
 */
const GUARDED_BY_PARENT_ROUTER: Partial<Record<FeatureKeyId, FeatureKeyId>> = {
    'INVENTORY.ITEM_RENTALS': 'INVENTORY',
    'TIME_ATTENDANCE.LEAVE_OVERTIME': 'TIME_ATTENDANCE',
    'TICKETING.MEMBERSHIPS': 'TICKETING',
};
/** Top-level modules every business is given (platform default ON, published). */
const LOCKED: ReadonlySet<FeatureKeyId> = new Set(['OBLIGATIONS', 'TARGETS', 'GOALS']);

async function cookieFor(user: { id: string; email: string }) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

/**
 * A business with every feature on, on a platform where every feature is
 * published and free, so each cell tests the feature and nothing else.
 */
async function fixture(): Promise<Fixture> {
    await testPrisma.platformFeature.updateMany({
        where: { activationMode: { not: 'CORE_LOCKED' } },
        data: { lifecycle: 'PUBLISHED', minPlan: 'FREE' },
    });
    resolver().invalidatePlatformFeatureCache();
    const owner = await createUser();
    const workspace = await createWorkspace(owner.id);
    const cashbook = await createCashbook(workspace.id, owner.id);
    return { ws: workspace.id, book: cashbook.id, cookie: await cookieFor(owner) };
}

async function setRow(
    workspaceId: string,
    key: FeatureKeyId,
    data: { enabled?: boolean; adminOverride?: 'NONE' | 'FORCE_ENABLE' | 'FORCE_DISABLE' },
) {
    await testPrisma.workspaceFeature.upsert({
        where: { workspaceId_featureKey: { workspaceId, featureKey: key } },
        create: { workspaceId, featureKey: key, enabled: data.enabled ?? true, source: 'USER_TOGGLE', ...data },
        update: data,
    });
    resolver().invalidatePlatformFeatureCache();
}

async function call(f: Fixture, key: FeatureKeyId) {
    const probe = PROBES[key]!;
    const req = request(app)[probe.method](probe.path(f)).set('Cookie', f.cookie);
    return probe.method === 'post' ? req.set('Idempotency-Key', randomUUID()).send({}) : req;
}

async function jobsSee(f: Fixture, key: FeatureKeyId): Promise<boolean> {
    const kept = await keepWhereFeatureEnabled(key, [{ workspaceId: f.ws }], (x) => x.workspaceId, testPrisma);
    return kept.length === 1;
}

/** On: the route answers — whatever it says, it is not a feature refusal. */
async function expectOn(f: Fixture, key: FeatureKeyId) {
    const res = await call(f, key);
    const refused = res.status === 403 && String(res.body.code ?? '').startsWith('FEATURE_');
    expect({ key, status: res.status, code: res.body.code, refused }).toMatchObject({ refused: false });
    expect(res.status, `${key} → ${res.status} ${res.body.code ?? ''}`).toBeLessThan(500);
    expect(await jobsSee(f, key), `${key} job gate`).toBe(true);
}

/**
 * Off: 403 FEATURE_DISABLED for `key` because of `blocker` (itself, when it
 * is the one off), and the job gate skips the workspace.
 */
async function expectOff(f: Fixture, key: FeatureKeyId, blocker: FeatureKeyId, reason?: string) {
    const res = await call(f, key);
    expect({ key, status: res.status, code: res.body.code }).toEqual({
        key,
        status: 403,
        code: 'FEATURE_DISABLED',
    });
    const routerGuard = GUARDED_BY_PARENT_ROUTER[key];
    if (blocker === key) {
        expect(res.body.details.feature).toBe(key);
        if (reason) expect(res.body.details.reason).toBe(reason);
        expect(res.body.message).toMatch(new RegExp(`^${escape(label(key))} `));
    } else if (routerGuard === blocker) {
        expect(res.body.details).toMatchObject({ feature: blocker, reason: 'WORKSPACE_DISABLED' });
    } else {
        const def = getFeatureDefinition(key);
        expect(res.body.details).toMatchObject({
            feature: key,
            reason: blocker === def.parentKey ? 'PARENT_DISABLED' : 'DEPENDENCY_DISABLED',
        });
        expect(res.body.message).toContain(`${label(key)} cannot be used because ${label(blocker)} `);
    }
    expect(await jobsSee(f, key), `${key} job gate`).toBe(false);
}

const label = (key: FeatureKeyId) => getFeatureDefinition(key).label;
const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

beforeEach(async () => {
    await resetDatabase();
    resolver().invalidatePlatformFeatureCache();
});

afterEach(() => resolver().invalidatePlatformFeatureCache());

describe('the matrix covers the catalog', () => {
    it('probes every feature that has routes, and CASHBOOKS needs none', () => {
        const unprobed = FEATURE_CATALOG.map((d) => d.key).filter((k) => !PROBES[k]);
        expect(unprobed.sort()).toEqual(['CASHBOOKS', 'WORKFORCE_HR']);
    });
});

describe.each(PROBED)('%s', (key) => {
    const def = getFeatureDefinition(key);

    it('answers when on', async () => {
        const f = await fixture();
        await expectOn(f, key);
    });

    it('is refused when the platform force-disables it, whatever the workspace has', async () => {
        const f = await fixture();
        await setRow(f.ws, key, { enabled: true, adminOverride: 'FORCE_DISABLE' });
        await expectOff(f, key, key);
        await setRow(f.ws, key, { adminOverride: 'NONE' });
        await expectOn(f, key);
    });

    it(
        LOCKED.has(key)
            ? 'stays on with its row off: it is included by default'
            : 'is refused with its own row off, and answers again once on',
        async () => {
            const f = await fixture();
            await setRow(f.ws, key, { enabled: false });
            if (LOCKED.has(key)) {
                await expectOn(f, key);
            } else {
                await expectOff(f, key, key, 'WORKSPACE_DISABLED');
            }
            await setRow(f.ws, key, { enabled: true });
            await expectOn(f, key);
        },
    );

    const blockers = def.requires.filter((r) => r !== 'CASHBOOKS');
    if (blockers.length > 0) {
        it.each(blockers)('follows %s: refused while it is off, back once it is on', async (blocker) => {
            const f = await fixture();
            if (LOCKED.has(blocker)) {
                // A default module goes away only by platform force-disable.
                await setRow(f.ws, blocker, { adminOverride: 'FORCE_DISABLE' });
                await expectOff(f, key, blocker);
                await setRow(f.ws, blocker, { adminOverride: 'NONE' });
            } else {
                await setRow(f.ws, blocker, { enabled: false });
                await expectOff(f, key, blocker);
                await setRow(f.ws, blocker, { enabled: true });
            }
            await expectOn(f, key);
        });
    }
});

describe('a parent switched off keeps its sub-features for when it returns', () => {
    it('restores every sub-feature, and a FORCE_ENABLE beneath it does not escape it', async () => {
        const f = await fixture();
        await setRow(f.ws, 'INVENTORY.STOCK_TRANSFERS', { adminOverride: 'FORCE_ENABLE' });
        await setRow(f.ws, 'INVENTORY', { enabled: false });
        await expectOff(f, 'INVENTORY.STOCK_TRANSFERS', 'INVENTORY');
        await expectOff(f, 'INVENTORY.ITEM_RENTALS', 'INVENTORY');
        await setRow(f.ws, 'INVENTORY', { enabled: true });
        await expectOn(f, 'INVENTORY.STOCK_TRANSFERS');
        await expectOn(f, 'INVENTORY.ITEM_RENTALS');
    });
});
