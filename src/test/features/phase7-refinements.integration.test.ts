/**
 * Dynamic feature control, Phase 7 — against real Postgres.
 *
 * InChange-managed sub-features (403 SUB_FEATURE_ADMIN_ONLY, overrides still
 * work), a parent switched off and on again restoring every sub-feature's own
 * state, default-locked modules (403 FEATURE_DEFAULT_LOCKED, live platform
 * default flips), the wizard's top-level selection, an unavailable
 * requirement explained (403 FEATURE_DEPENDENCY_UNAVAILABLE), status notices
 * cleared on any lifecycle change, unique business names per owner
 * (409 DUPLICATE_WORKSPACE_NAME) and migration 0044 on a database that
 * already holds duplicate names.
 */
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import { createUser, createWorkspace } from '../factories';
import { FEATURE_CATALOG, type FeatureKeyId } from '../../core/features/feature-catalog';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

const resolver = () => resolveService(FeatureResolverService);

beforeEach(async () => {
    await resetDatabase();
    resolver().invalidatePlatformFeatureCache();
});

afterEach(() => resolver().invalidatePlatformFeatureCache());

async function cookieFor(user: { id: string; email: string }, isSuperAdmin = false) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

async function superAdmin() {
    const user = await createUser();
    await testPrisma.user.update({ where: { id: user.id }, data: { isSuperAdmin: true } });
    return { user, cookie: await cookieFor(user, true) };
}

async function owner() {
    const user = await createUser();
    return { user, cookie: await cookieFor(user) };
}

/** A superadmin who is also an admin of `workspaceId`, so the feature rules are what answers. */
async function superAdminMemberOf(workspaceId: string) {
    const admin = await superAdmin();
    await testPrisma.workspaceMember.create({ data: { workspaceId, userId: admin.user.id, role: 'ADMIN' } });
    return admin;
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

const patchFeatures = (cookie: string, workspaceId: string, body: object) =>
    request(app).patch(`/api/v1/workspaces/${workspaceId}/features`).set('Cookie', cookie).send(body);

const resolved = async (cookie: string, workspaceId: string) => {
    const res = await request(app).get(`/api/v1/workspaces/${workspaceId}/features`).set('Cookie', cookie);
    expect(res.status).toBe(200);
    return new Map<string, Record<string, unknown>>(
        res.body.data.features.map((f: { key: string }) => [f.key, f]),
    );
};

const createBusiness = (cookie: string, body: object) =>
    request(app)
        .post('/api/v1/workspaces')
        .set('Cookie', cookie)
        .send({ type: 'BUSINESS', defaultCurrency: 'UGX', ...body });

// ─── Sub-features are InChange-managed ──────────────────

describe('sub-features are managed by InChange only', () => {
    const SUBS: FeatureKeyId[] = FEATURE_CATALOG.filter((d) => d.parentKey !== null).map((d) => d.key);

    it('lists exactly the 7 internal sub-features, each without a workspace switch', async () => {
        const { user, cookie } = await owner();
        const ws = await createWorkspace(user.id);
        expect(SUBS).toHaveLength(7);
        const map = await resolved(cookie, ws.id);
        for (const key of SUBS) expect(map.get(key), key).toMatchObject({ canToggle: false });
        expect(map.get('INVENTORY.ITEM_RENTALS')).toMatchObject({ parentKey: null, canToggle: true });
        expect(map.get('PROJECTS_TASKS.EXPENSE_CLAIMS')).toMatchObject({ parentKey: null, canToggle: true });
    });

    it('refuses every sub-feature switch from the workspace, superadmins included, and writes nothing', async () => {
        const { user, cookie } = await owner();
        const ws = await createWorkspace(user.id);
        const admin = await superAdminMemberOf(ws.id);
        const before = await testPrisma.workspaceFeature.findMany({ where: { workspaceId: ws.id }, orderBy: { featureKey: 'asc' } });

        for (const key of SUBS) {
            for (const actorCookie of [cookie, admin.cookie]) {
                for (const enabled of [false, true]) {
                    const res = await patchFeatures(actorCookie, ws.id, { changes: [{ featureKey: key, enabled }] });
                    expect(res.status, `${key} ${enabled}`).toBe(403);
                    expect(res.body.code).toBe('SUB_FEATURE_ADMIN_ONLY');
                    expect(res.body.message).toBe('Sub-features are managed by InChange platform administration.');
                }
            }
        }
        expect(
            await testPrisma.workspaceFeature.findMany({ where: { workspaceId: ws.id }, orderBy: { featureKey: 'asc' } }),
        ).toEqual(before);
    });

    it('still lets a superadmin force a sub-feature off and back for one workspace', async () => {
        const { user, cookie } = await owner();
        const admin = await superAdmin();
        const ws = await createWorkspace(user.id);
        const override = (adminOverride: string) =>
            request(app)
                .patch(`/api/v1/platform/workspaces/${ws.id}/features`)
                .set('Cookie', admin.cookie)
                .send({ featureKey: 'INVOICING.CATALOG', adminOverride, reason: 'Phase 7 test' });

        expect((await override('FORCE_DISABLE')).status).toBe(200);
        const taxes = await request(app).get(`/api/v1/workspaces/${ws.id}/catalog/taxes`).set('Cookie', cookie);
        expect(taxes.status).toBe(403);
        expect(taxes.body.details).toMatchObject({ feature: 'INVOICING.CATALOG', reason: 'ADMIN_FORCE_DISABLED' });

        expect((await override('NONE')).status).toBe(200);
        expect((await request(app).get(`/api/v1/workspaces/${ws.id}/catalog/taxes`).set('Cookie', cookie)).status).toBe(200);
    });
});

// ─── Parent OFF → ON keeps sub-feature state ────────────

describe('turning a parent off and on again restores its sub-features', () => {
    it('INVOICING off → on: Catalog ON comes back ON, Catalog force-disabled stays OFF (403s throughout)', async () => {
        const { user, cookie } = await owner();
        const a1 = await createWorkspace(user.id); // INVOICING.CATALOG ON
        const a2 = await createWorkspace(user.id); // INVOICING.CATALOG OFF (by InChange)
        await setRow(a2.id, 'INVOICING.CATALOG', { adminOverride: 'FORCE_DISABLE' });
        const taxes = (id: string) => request(app).get(`/api/v1/workspaces/${id}/catalog/taxes`).set('Cookie', cookie);

        expect((await taxes(a1.id)).status).toBe(200);
        expect((await taxes(a2.id)).status).toBe(403);

        for (const ws of [a1, a2]) {
            // No confirmation needed: only the parent's own row changes.
            const off = await patchFeatures(cookie, ws.id, { changes: [{ featureKey: 'INVOICING', enabled: false }] });
            expect(off.status).toBe(200);
            expect(off.body.data.changed.map((c: { featureKey: string }) => c.featureKey)).toEqual(['INVOICING']);
        }

        for (const ws of [a1, a2]) {
            const map = await resolved(cookie, ws.id);
            expect(map.get('INVOICING.CATALOG')).toMatchObject({ enabled: false, reason: 'PARENT_DISABLED' });
            const res = await taxes(ws.id);
            expect(res.status).toBe(403);
            expect(res.body.code).toBe('FEATURE_DISABLED');
        }
        const rows = await testPrisma.workspaceFeature.findMany({
            where: { workspaceId: { in: [a1.id, a2.id] }, featureKey: 'INVOICING.CATALOG' },
        });
        expect(rows.every((r) => r.enabled)).toBe(true);

        for (const ws of [a1, a2]) {
            const on = await patchFeatures(cookie, ws.id, { changes: [{ featureKey: 'INVOICING', enabled: true }] });
            expect(on.status).toBe(200);
        }
        expect((await taxes(a1.id)).status).toBe(200);
        const still = await taxes(a2.id);
        expect(still.status).toBe(403);
        expect(still.body.details).toMatchObject({ reason: 'ADMIN_FORCE_DISABLED' });
    });

    it('INVENTORY off → on keeps Stock transfers as saved, even one a new workspace started without', async () => {
        const { user, cookie } = await owner();
        const admin = await superAdmin();
        // InChange starts new businesses without Stock transfers…
        const flip = await request(app)
            .patch('/api/v1/platform/features/INVENTORY.STOCK_TRANSFERS')
            .set('Cookie', admin.cookie)
            .send({ defaultBusiness: false });
        expect(flip.status).toBe(200);
        const created = await createBusiness(cookie, { name: 'Depot', selectedFeatures: ['INVENTORY'] });
        expect(created.status).toBe(201);
        const id = created.body.data.id as string;
        expect(created.body.data.resolvedFeatures['INVENTORY.STOCK_TRANSFERS']).toMatchObject({ enabled: false });

        // …and putting the default back does not reach into a saved row.
        await request(app)
            .patch('/api/v1/platform/features/INVENTORY.STOCK_TRANSFERS')
            .set('Cookie', admin.cookie)
            .send({ defaultBusiness: true });

        await patchFeatures(cookie, id, { changes: [{ featureKey: 'INVENTORY', enabled: false }] });
        expect((await resolved(cookie, id)).get('INVENTORY.STOCK_TRANSFERS')).toMatchObject({
            enabled: false,
            reason: 'PARENT_DISABLED',
            workspaceEnabled: false,
        });
        await patchFeatures(cookie, id, { changes: [{ featureKey: 'INVENTORY', enabled: true }] });
        expect((await resolved(cookie, id)).get('INVENTORY.STOCK_TRANSFERS')).toMatchObject({
            enabled: false,
            workspaceEnabled: false,
        });
    });

    it('still needs cascadeDependents for top-level dependents, and leaves their sub-features alone', async () => {
        const { user, cookie } = await owner();
        const admin = await superAdmin();
        // Make Receivables & payables selectable so it can be switched off.
        await request(app)
            .patch('/api/v1/platform/features/OBLIGATIONS')
            .set('Cookie', admin.cookie)
            .send({ defaultBusiness: false });
        const ws = await createWorkspace(user.id);

        const refused = await patchFeatures(cookie, ws.id, { changes: [{ featureKey: 'OBLIGATIONS', enabled: false }] });
        expect(refused.status).toBe(400);
        expect(refused.body.code).toBe('FEATURE_HAS_ACTIVE_DEPENDENTS');
        expect(refused.body.details.dependents.sort()).toEqual(['INVOICING', 'PROJECTS_TASKS.EXPENSE_CLAIMS']);

        const ok = await patchFeatures(cookie, ws.id, {
            changes: [{ featureKey: 'OBLIGATIONS', enabled: false }],
            cascadeDependents: true,
        });
        expect(ok.status).toBe(200);
        expect(ok.body.data.changed.map((c: { featureKey: string }) => c.featureKey).sort()).toEqual([
            'INVOICING',
            'OBLIGATIONS',
            'PROJECTS_TASKS.EXPENSE_CLAIMS',
        ]);
        const rows = await testPrisma.workspaceFeature.findMany({
            where: { workspaceId: ws.id, featureKey: { in: ['INVOICING.CATALOG', 'OBLIGATIONS.PEER_LINKS'] } },
        });
        expect(rows.map((r) => r.enabled)).toEqual([true, true]);
    });
});

// ─── Default = locked ON ────────────────────────────────

describe('modules included by default are locked ON', () => {
    it('refuses switching Receivables & payables or Targets off, superadmins included', async () => {
        const { user, cookie } = await owner();
        const ws = await createWorkspace(user.id, { features: 'PLATFORM_DEFAULTS' });
        const admin = await superAdminMemberOf(ws.id);
        for (const key of ['OBLIGATIONS', 'TARGETS', 'GOALS'] as const) {
            for (const c of [cookie, admin.cookie]) {
                const res = await patchFeatures(c, ws.id, { changes: [{ featureKey: key, enabled: false }] });
                expect(res.status).toBe(403);
                expect(res.body.code).toBe('FEATURE_DEFAULT_LOCKED');
                expect(res.body.message).toMatch(/is included by default for business workspaces and cannot be turned off\.$/);
            }
        }
        const map = await resolved(cookie, ws.id);
        expect(map.get('OBLIGATIONS')).toMatchObject({ enabled: true, canToggle: false, defaultLocked: true });
        expect(map.get('INVOICING')).toMatchObject({ enabled: false, canToggle: true, defaultLocked: false });
        expect(map.get('ACCOUNTING')).toMatchObject({ enabled: false, canToggle: true, defaultLocked: false });
    });

    it('a platform default flip locks or unlocks a module everywhere at once', async () => {
        const { user, cookie } = await owner();
        const admin = await superAdmin();
        const ws = await createWorkspace(user.id, { features: 'PLATFORM_DEFAULTS' });
        await setRow(ws.id, 'TARGETS', { enabled: false });
        const flip = (key: FeatureKeyId, defaultBusiness: boolean) =>
            request(app).patch(`/api/v1/platform/features/${key}`).set('Cookie', admin.cookie).send({ defaultBusiness });

        expect((await resolved(cookie, ws.id)).get('TARGETS')).toMatchObject({ enabled: true, defaultLocked: true });
        expect((await flip('TARGETS', false)).status).toBe(200);
        // Unlocked: the workspace's own saved OFF applies again.
        expect((await resolved(cookie, ws.id)).get('TARGETS')).toMatchObject({ enabled: false, canToggle: true });

        expect((await flip('HOUSING', true)).status).toBe(200);
        expect((await resolved(cookie, ws.id)).get('HOUSING')).toMatchObject({ enabled: true, defaultLocked: true });
        const off = await patchFeatures(cookie, ws.id, { changes: [{ featureKey: 'HOUSING', enabled: false }] });
        expect(off.body.code).toBe('FEATURE_DEFAULT_LOCKED');
    });

    it('a per-workspace FORCE_DISABLE still takes a default module away', async () => {
        const { user, cookie } = await owner();
        const ws = await createWorkspace(user.id);
        await setRow(ws.id, 'TARGETS', { adminOverride: 'FORCE_DISABLE' });
        expect((await resolved(cookie, ws.id)).get('TARGETS')).toMatchObject({
            enabled: false,
            reason: 'ADMIN_FORCE_DISABLED',
            defaultLocked: false,
        });
    });

    it('explains a requirement only InChange can restore', async () => {
        const { user, cookie } = await owner();
        const ws = await createWorkspace(user.id, { features: 'PLATFORM_DEFAULTS' });
        await setRow(ws.id, 'OBLIGATIONS', { adminOverride: 'FORCE_DISABLE' });
        const res = await patchFeatures(cookie, ws.id, { changes: [{ featureKey: 'INVOICING', enabled: true }] });
        expect(res.status).toBe(403);
        expect(res.body.code).toBe('FEATURE_DEPENDENCY_UNAVAILABLE');
        expect(res.body.message).toBe(
            'Invoicing cannot be turned on because Receivables & payables has been turned off for this workspace by InChange.',
        );
        expect(res.body.details).toMatchObject({ dependency: 'OBLIGATIONS', reason: 'ADMIN_FORCE_DISABLED' });
    });
});

// ─── The wizard ─────────────────────────────────────────

describe('POST /workspaces (wizard) selects top-level modules', () => {
    it('includes the default modules, brings sub-features with their module and keeps the rest dormant', async () => {
        const { cookie } = await owner();
        const res = await createBusiness(cookie, { name: 'Shop', selectedFeatures: ['INVENTORY'] });
        expect(res.status).toBe(201);
        const f = res.body.data.resolvedFeatures;
        expect(f.OBLIGATIONS).toMatchObject({ enabled: true, defaultLocked: true });
        expect(f.TARGETS).toMatchObject({ enabled: true, defaultLocked: true });
        expect(f.INVENTORY.enabled).toBe(true);
        expect(f['INVENTORY.STOCK_TRANSFERS'].enabled).toBe(true);
        expect(f['OBLIGATIONS.PEER_LINKS'].enabled).toBe(true);
        expect(f.INVOICING.enabled).toBe(false);
        expect(f['INVOICING.CATALOG']).toMatchObject({ enabled: false, reason: 'PARENT_DISABLED', workspaceEnabled: true });

        // Choosing Invoicing later brings its catalog with it.
        const on = await patchFeatures(cookie, res.body.data.id, { changes: [{ featureKey: 'INVOICING', enabled: true }] });
        expect(on.status).toBe(200);
        expect(on.body.data.resolvedFeatures['INVOICING.CATALOG'].enabled).toBe(true);
    });

    it('accepts an older client naming sub-features, with or without their parent', async () => {
        const { cookie } = await owner();
        const res = await createBusiness(cookie, {
            name: 'Legacy',
            selectedFeatures: ['OBLIGATIONS', 'OBLIGATIONS.PEER_LINKS', 'INVOICING', 'INVOICING.CATALOG', 'TICKETING.MEMBERSHIPS'],
        });
        expect(res.status).toBe(201);
        expect(res.body.data.resolvedFeatures['INVOICING.CATALOG'].enabled).toBe(true);
        expect(res.body.data.resolvedFeatures.TICKETING.enabled).toBe(false);
    });

    it('serves defaultLocked, subFeature and includedWithParent in the setup catalog', async () => {
        const { cookie } = await owner();
        const res = await request(app).get('/api/v1/features/setup-catalog?workspaceType=BUSINESS').set('Cookie', cookie);
        expect(res.status).toBe(200);
        const by = new Map<string, Record<string, unknown>>(res.body.data.features.map((f: { key: string }) => [f.key, f]));
        expect(by.get('OBLIGATIONS')).toMatchObject({ defaultLocked: true, selectable: false, defaultSelected: true });
        expect(by.get('INVOICING')).toMatchObject({ defaultLocked: false, selectable: true, defaultSelected: false });
        expect(by.get('INVENTORY.STOCK_TRANSFERS')).toMatchObject({ subFeature: true, selectable: false, includedWithParent: true });
        expect(by.get('INVENTORY.ITEM_RENTALS')).toMatchObject({ subFeature: false, parentKey: null, selectable: true });
    });
});

// ─── Status notices ─────────────────────────────────────

describe('platform status notices', () => {
    it('clears a rollback notice on any move out of ROLLED_BACK unless a new one is sent', async () => {
        const admin = await superAdmin();
        const patch = (body: object) =>
            request(app).patch('/api/v1/platform/features/HOUSING').set('Cookie', admin.cookie).send(body);
        await patch({ lifecycle: 'ROLLED_BACK', rollbackReason: 'incident', statusMessage: 'Back soon' });
        const beta = await patch({ lifecycle: 'BETA' });
        expect(beta.body.data.feature).toMatchObject({ lifecycle: 'BETA', statusMessage: null, rollbackReason: null });

        await patch({ lifecycle: 'ROLLED_BACK', rollbackReason: 'again', statusMessage: 'Paused' });
        const hidden = await patch({ lifecycle: 'HIDDEN', statusMessage: 'Rebuilding' });
        expect(hidden.body.data.feature).toMatchObject({ lifecycle: 'HIDDEN', statusMessage: 'Rebuilding' });

        // No lifecycle change: the notice stays.
        const same = await patch({ defaultBusiness: false });
        expect(same.body.data.feature.statusMessage).toBe('Rebuilding');
    });
});

// ─── Unique business names ──────────────────────────────

describe('business names are unique per owner', () => {
    it('refuses a duplicate on create, whatever its case or spacing', async () => {
        const { user, cookie } = await owner();
        expect((await createBusiness(cookie, { name: '  Acme   Ltd ' })).status).toBe(201);
        const stored = await testPrisma.workspace.findFirstOrThrow({ where: { ownerId: user.id, type: 'BUSINESS' } });
        expect(stored.name).toBe('Acme Ltd');

        for (const name of ['Acme Ltd', 'acme ltd', 'ACME\tLTD', ' acme  ltd']) {
            const res = await createBusiness(cookie, { name });
            expect(res.status, name).toBe(409);
            expect(res.body.code).toBe('DUPLICATE_WORKSPACE_NAME');
            expect(res.body.message).toBe(`You already have a business workspace named "${name.replace(/\s+/g, ' ').trim()}".`);
        }
        expect(await testPrisma.workspace.count({ where: { ownerId: user.id, type: 'BUSINESS' } })).toBe(1);
        // A refused create leaves nothing behind.
        expect(await testPrisma.auditLog.count({ where: { userId: user.id, action: 'WORKSPACE_CREATED' } })).toBe(1);
    });

    it('lets another account use the same name, and a deleted workspace free its name', async () => {
        const a = await owner();
        const b = await owner();
        const first = await createBusiness(a.cookie, { name: 'Acme Ltd' });
        expect((await createBusiness(b.cookie, { name: 'Acme Ltd' })).status).toBe(201);

        expect((await request(app).delete(`/api/v1/workspaces/${first.body.data.id}`).set('Cookie', a.cookie)).status).toBe(200);
        expect((await createBusiness(a.cookie, { name: 'acme ltd' })).status).toBe(201);
    });

    it('refuses a rename onto another business name, allows a case change of its own', async () => {
        const { cookie } = await owner();
        const acme = await createBusiness(cookie, { name: 'Acme Ltd' });
        const beta = await createBusiness(cookie, { name: 'Beta Co' });
        const rename = (id: string, name: string) =>
            request(app).patch(`/api/v1/workspaces/${id}`).set('Cookie', cookie).send({ name });

        const clash = await rename(beta.body.data.id, ' ACME  ltd');
        expect(clash.status).toBe(409);
        expect(clash.body).toMatchObject({ code: 'DUPLICATE_WORKSPACE_NAME', message: 'You already have a business workspace named "ACME ltd".' });
        expect((await testPrisma.workspace.findUniqueOrThrow({ where: { id: beta.body.data.id } })).name).toBe('Beta Co');

        const own = await rename(acme.body.data.id, 'ACME LTD');
        expect(own.status).toBe(200);
        expect(own.body.data.name).toBe('ACME LTD');
    });

    it('checks a rename against the owner, even when an admin renames', async () => {
        const o = await owner();
        const adminUser = await createUser();
        const acme = await createBusiness(o.cookie, { name: 'Acme Ltd' });
        const beta = await createBusiness(o.cookie, { name: 'Beta Co' });
        await testPrisma.workspaceMember.create({
            data: { workspaceId: beta.body.data.id, userId: adminUser.id, role: 'ADMIN' },
        });
        // The admin owns a business called "Gamma" — irrelevant to the owner's names.
        const adminCookie = await cookieFor(adminUser);
        expect((await createBusiness(adminCookie, { name: 'Gamma' })).status).toBe(201);

        const ok = await request(app).patch(`/api/v1/workspaces/${beta.body.data.id}`).set('Cookie', adminCookie).send({ name: 'Gamma' });
        expect(ok.status).toBe(200);
        const clash = await request(app).patch(`/api/v1/workspaces/${beta.body.data.id}`).set('Cookie', adminCookie).send({ name: 'acme ltd' });
        expect(clash.status).toBe(409);
        expect(acme.status).toBe(201);
    });

    it('lets the unique index decide two creates racing past the check', async () => {
        const { user, cookie } = await owner();
        const results = await Promise.all(
            Array.from({ length: 4 }, () => createBusiness(cookie, { name: 'Race Ltd' })),
        );
        const statuses = results.map((r) => r.status).sort();
        expect(statuses).toEqual([201, 409, 409, 409]);
        for (const r of results.filter((x) => x.status === 409)) {
            expect(r.body.code).toBe('DUPLICATE_WORKSPACE_NAME');
        }
        expect(await testPrisma.workspace.count({ where: { ownerId: user.id, type: 'BUSINESS' } })).toBe(1);
    });

    it('is enforced by the database itself', async () => {
        const user = await createUser();
        await testPrisma.workspace.create({ data: { name: 'Delta', type: 'BUSINESS', ownerId: user.id, defaultCurrency: 'UGX' } });
        await expect(
            testPrisma.workspace.create({ data: { name: ' DELTA ', type: 'BUSINESS', ownerId: user.id, defaultCurrency: 'UGX' } }),
        ).rejects.toMatchObject({ code: 'P2002' });
        // Personal workspaces and inactive ones are not covered.
        await testPrisma.workspace.create({ data: { name: 'Delta', type: 'PERSONAL', ownerId: user.id, defaultCurrency: 'UGX' } });
        await testPrisma.workspace.create({
            data: { name: 'delta', type: 'BUSINESS', ownerId: user.id, defaultCurrency: 'UGX', isActive: false },
        });
    });
});

// ─── Migration 0044 ─────────────────────────────────────

/** Split a migration into statements, keeping `DO $$ … $$` blocks whole. */
function statements(sql: string): string[] {
    const out: string[] = [];
    let current = '';
    let inDollar = false;
    for (const line of sql.split('\n')) {
        const code = line.replace(/--.*$/, '');
        current += `${line}\n`;
        const dollars = (code.match(/\$\$/g) ?? []).length;
        if (dollars % 2 === 1) inDollar = !inDollar;
        if (!inDollar && code.trimEnd().endsWith(';')) {
            if (current.replace(/--[^\n]*/g, '').trim()) out.push(current.trim().replace(/;$/, ''));
            current = '';
        }
    }
    if (current.replace(/--[^\n]*/g, '').trim()) out.push(current.trim());
    return out;
}

describe('migration 0044_feature_refinements_and_unique_business_name', () => {
    it('is applied to the freshly migrated test database, leaving the catalog as defined in code', async () => {
        const rows = await testPrisma.$queryRaw<Array<{ finished: boolean }>>`
            SELECT finished_at IS NOT NULL AS finished FROM _prisma_migrations
            WHERE migration_name = '0044_feature_refinements_and_unique_business_name' AND rolled_back_at IS NULL`;
        expect(rows).toEqual([{ finished: true }]);
        const platform = await testPrisma.platformFeature.findMany();
        for (const d of FEATURE_CATALOG) {
            const row = platform.find((p) => p.key === d.key);
            expect(row, d.key).toMatchObject({
                parentKey: d.parentKey,
                defaultPersonal: d.defaultPersonal,
                defaultBusiness: d.defaultBusiness,
            });
        }
        const index = await testPrisma.$queryRaw<Array<{ indexdef: string }>>`
            SELECT indexdef FROM pg_indexes WHERE indexname = 'workspaces_owner_business_name_active_key'`;
        expect(index).toHaveLength(1);
        expect(index[0].indexdef).toMatch(/UNIQUE INDEX/);
        expect(index[0].indexdef).toMatch(/WHERE \(\(type = 'BUSINESS'::"WorkspaceType"\) AND \(is_active = true\)\)/);
    });

    it('upgrades data that already has duplicate names and switched-off sub-features', async () => {
        const schema = `m0044_${randomUUID().replace(/-/g, '')}`;
        const sql = readFileSync(
            'prisma/migrations/0044_feature_refinements_and_unique_business_name/migration.sql',
            'utf8',
        );
        const ownerA = randomUUID();
        const ownerB = randomUUID();
        const ws = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

        await testPrisma.$transaction(
            async (tx) => {
                await tx.$executeRawUnsafe(`CREATE SCHEMA "${schema}"`);
                await tx.$executeRawUnsafe(`SET LOCAL search_path TO "${schema}", public`);
                // The columns 0044 touches, with the real enum types from public.
                await tx.$executeRawUnsafe(`
                    CREATE TABLE "platform_features" (
                        "key" TEXT PRIMARY KEY, "parent_key" TEXT,
                        "allow_personal" BOOLEAN NOT NULL, "allow_business" BOOLEAN NOT NULL,
                        "default_personal" BOOLEAN NOT NULL, "default_business" BOOLEAN NOT NULL,
                        "updated_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
                await tx.$executeRawUnsafe(`
                    CREATE TABLE "workspace_features" (
                        "id" SERIAL PRIMARY KEY, "workspace_id" UUID NOT NULL, "feature_key" TEXT NOT NULL,
                        "enabled" BOOLEAN NOT NULL, "source" "WorkspaceFeatureSource" NOT NULL,
                        "admin_override" "FeatureAdminOverride" NOT NULL DEFAULT 'NONE',
                        "disabled_at" TIMESTAMP(3), "updated_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
                await tx.$executeRawUnsafe(`
                    CREATE TABLE "workspaces" (
                        "id" UUID PRIMARY KEY, "owner_id" UUID NOT NULL, "name" TEXT NOT NULL,
                        "type" "WorkspaceType" NOT NULL, "is_active" BOOLEAN NOT NULL DEFAULT true,
                        "created_at" TIMESTAMP(3) NOT NULL, "updated_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
                await tx.$executeRawUnsafe(`
                    CREATE TABLE "audit_logs" (
                        "id" UUID PRIMARY KEY, "user_id" UUID, "workspace_id" UUID, "action" TEXT NOT NULL,
                        "resource" TEXT NOT NULL, "resource_id" TEXT, "details" JSONB,
                        "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP)`);

                // The catalog as 0043 seeded it.
                await tx.$executeRawUnsafe(`
                    INSERT INTO "platform_features" ("key", "parent_key", "allow_personal", "allow_business", "default_personal", "default_business") VALUES
                    ('CASHBOOKS', NULL, true, true, true, true),
                    ('INVOICING', NULL, true, true, false, true),
                    ('INVOICING.CATALOG', 'INVOICING', true, true, true, true),
                    ('ACCOUNTING', NULL, true, true, false, true),
                    ('INVENTORY', NULL, true, true, false, false),
                    ('INVENTORY.STOCK_TRANSFERS', 'INVENTORY', true, true, true, true),
                    ('INVENTORY.ITEM_RENTALS', 'INVENTORY', true, true, false, false),
                    ('PROJECTS_TASKS.EXPENSE_CLAIMS', 'PROJECTS_TASKS', false, true, false, false),
                    ('TIME_ATTENDANCE.LEAVE_OVERTIME', 'TIME_ATTENDANCE', false, true, false, true),
                    ('HOUSING', NULL, true, true, true, false)`);

                // Owner A: three "Acme" (one with odd spacing/case), an "Acme (2)"
                // already taken, a deleted "Acme" and a personal "Acme".
                await tx.$executeRawUnsafe(`
                    INSERT INTO "workspaces" ("id", "owner_id", "name", "type", "is_active", "created_at") VALUES
                    ('${ws(1)}', '${ownerA}', 'Acme', 'BUSINESS', true, '2026-01-01'),
                    ('${ws(2)}', '${ownerA}', '  ACME ', 'BUSINESS', true, '2026-01-02'),
                    ('${ws(3)}', '${ownerA}', 'Acme (2)', 'BUSINESS', true, '2026-01-03'),
                    ('${ws(4)}', '${ownerA}', 'acme', 'BUSINESS', true, '2026-01-04'),
                    ('${ws(5)}', '${ownerA}', 'Acme', 'BUSINESS', false, '2026-01-05'),
                    ('${ws(6)}', '${ownerA}', 'Acme', 'PERSONAL', true, '2026-01-06'),
                    ('${ws(7)}', '${ownerB}', 'Acme', 'BUSINESS', true, '2026-01-07')`);

                await tx.$executeRawUnsafe(`
                    INSERT INTO "workspace_features" ("workspace_id", "feature_key", "enabled", "source", "admin_override", "disabled_at") VALUES
                    ('${ws(1)}', 'INVOICING', true, 'DEFAULT', 'NONE', NULL),
                    ('${ws(1)}', 'INVOICING.CATALOG', false, 'SETUP_WIZARD', 'NONE', '2026-02-01'),
                    ('${ws(1)}', 'INVENTORY.STOCK_TRANSFERS', false, 'USER_TOGGLE', 'FORCE_DISABLE', '2026-02-01'),
                    ('${ws(2)}', 'INVOICING.CATALOG', false, 'ADMIN_PREVIEW_TOGGLE', 'NONE', '2026-02-01'),
                    ('${ws(2)}', 'INVENTORY.ITEM_RENTALS', false, 'USER_TOGGLE', 'NONE', '2026-02-01')`);

                for (const statement of statements(sql)) await tx.$executeRawUnsafe(statement);

                const platform = await tx.$queryRawUnsafe<Array<Record<string, unknown>>>(
                    `SELECT key, parent_key, default_personal, default_business FROM "platform_features" ORDER BY key`,
                );
                const pf = new Map(platform.map((p) => [p.key, p]));
                expect(pf.get('INVENTORY.ITEM_RENTALS')).toMatchObject({ parent_key: null });
                expect(pf.get('PROJECTS_TASKS.EXPENSE_CLAIMS')).toMatchObject({ parent_key: null });
                expect(pf.get('INVOICING')).toMatchObject({ default_personal: false, default_business: false });
                expect(pf.get('ACCOUNTING')).toMatchObject({ default_business: false });
                expect(pf.get('TIME_ATTENDANCE.LEAVE_OVERTIME')).toMatchObject({ default_personal: false, default_business: true });
                // A default changed on purpose elsewhere is left alone.
                expect(pf.get('HOUSING')).toMatchObject({ default_personal: true });

                const features = await tx.$queryRawUnsafe<Array<Record<string, unknown>>>(
                    `SELECT workspace_id::text AS ws, feature_key, enabled, admin_override::text AS o, disabled_at
                     FROM "workspace_features" ORDER BY id`,
                );
                expect(features).toEqual([
                    { ws: ws(1), feature_key: 'INVOICING', enabled: true, o: 'NONE', disabled_at: null },
                    // Saved off by the old wizard: back to its default ON.
                    { ws: ws(1), feature_key: 'INVOICING.CATALOG', enabled: true, o: 'NONE', disabled_at: null },
                    // The override still keeps it off.
                    { ws: ws(1), feature_key: 'INVENTORY.STOCK_TRANSFERS', enabled: true, o: 'FORCE_DISABLE', disabled_at: null },
                    // A superadmin's own preview choice is kept.
                    { ws: ws(2), feature_key: 'INVOICING.CATALOG', enabled: false, o: 'NONE', disabled_at: new Date('2026-02-01') },
                    // A promoted module is the workspace's own choice.
                    { ws: ws(2), feature_key: 'INVENTORY.ITEM_RENTALS', enabled: false, o: 'NONE', disabled_at: new Date('2026-02-01') },
                ]);

                const names = await tx.$queryRawUnsafe<Array<{ id: string; name: string }>>(
                    `SELECT id::text AS id, name FROM "workspaces" ORDER BY id`,
                );
                expect(names).toEqual([
                    { id: ws(1), name: 'Acme' },
                    { id: ws(2), name: 'ACME (3)' },
                    { id: ws(3), name: 'Acme (2)' },
                    { id: ws(4), name: 'acme (4)' },
                    { id: ws(5), name: 'Acme' },
                    { id: ws(6), name: 'Acme' },
                    { id: ws(7), name: 'Acme' },
                ]);

                const audits = await tx.$queryRawUnsafe<Array<{ workspace_id: string; details: Record<string, unknown> }>>(
                    `SELECT workspace_id::text AS workspace_id, details FROM "audit_logs" ORDER BY workspace_id`,
                );
                expect(audits).toEqual([
                    {
                        workspace_id: ws(2),
                        details: { name: 'ACME (3)', previousName: '  ACME ', reason: 'DUPLICATE_BUSINESS_NAME_MIGRATION' },
                    },
                    {
                        workspace_id: ws(4),
                        details: { name: 'acme (4)', previousName: 'acme', reason: 'DUPLICATE_BUSINESS_NAME_MIGRATION' },
                    },
                ]);

                // The index now holds: another active "Acme" for owner A is refused.
                await tx.$executeRawUnsafe('SAVEPOINT dup');
                await expect(
                    tx.$executeRawUnsafe(
                        `INSERT INTO "workspaces" ("id", "owner_id", "name", "type", "created_at")
                         VALUES ('${randomUUID()}', '${ownerA}', 'aCmE', 'BUSINESS', NOW())`,
                    ),
                ).rejects.toThrow(/23505[\s\S]*already exists/);
                await tx.$executeRawUnsafe('ROLLBACK TO SAVEPOINT dup');

                // Running it again changes nothing.
                for (const statement of statements(sql)) await tx.$executeRawUnsafe(statement);
                expect(
                    await tx.$queryRawUnsafe(`SELECT id::text AS id, name FROM "workspaces" ORDER BY id`),
                ).toEqual(names);

                await tx.$executeRawUnsafe(`DROP SCHEMA "${schema}" CASCADE`);
            },
            { timeout: 60_000 },
        );
    });
});
