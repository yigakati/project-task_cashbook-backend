/**
 * Dynamic feature control, Phase 1 — against real Postgres.
 *
 * Covers migration 0043 (fresh and with a pre-existing TICKETING grant),
 * the boot-time catalog bootstrap, the data-aware backfill, default seeding
 * at workspace creation, and the two hydration contracts:
 * GET /workspaces → resolvedFeatures (+ legacy features) and
 * GET /users/me → portals.
 */
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { Prisma, WorkspaceRole, WorkspaceType } from '@prisma/client';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import {
    CURRENCY,
    addWorkspaceMember,
    createCashbook,
    createInventoryItem,
    createProject,
    createUser,
    createWorkspace,
} from '../factories';
import {
    FEATURE_CATALOG,
    FEATURE_KEYS,
    type FeatureKeyId,
} from '../../core/features/feature-catalog';
import { FeatureBootstrapService } from '../../core/features/feature-bootstrap.service';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { backfillWorkspaceFeatures } from '../../core/features/feature-backfill';
import { seedDefaultWorkspaceFeatures } from '../../core/features/workspace-feature-seed';
import { isTicketingEnabled } from '../../core/authz/ticketing-access';
import { WorkspacesService } from '../../modules/workspaces/workspaces.service';
import { PlatformService } from '../../modules/platform/platform.service';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

beforeEach(async () => {
    await resetDatabase();
    resolveService(FeatureResolverService).invalidatePlatformFeatureCache();
});

afterEach(() => {
    vi.restoreAllMocks();
    // Tests below change platform rows; never let the 30s cache leak them.
    resolveService(FeatureResolverService).invalidatePlatformFeatureCache();
});

async function cookieFor(user: { id: string; email: string }, isSuperAdmin = false) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

async function personalWorkspace(ownerId: string) {
    return testPrisma.workspace.create({
        data: {
            name: `Personal ${randomUUID().slice(0, 6)}`,
            type: WorkspaceType.PERSONAL,
            ownerId,
            defaultCurrency: CURRENCY,
        },
    });
}

async function featureRows(workspaceId: string) {
    const rows = await testPrisma.workspaceFeature.findMany({
        where: { workspaceId },
        select: {
            featureKey: true,
            enabled: true,
            source: true,
            adminOverride: true,
            updatedAt: true,
        },
    });
    return Object.fromEntries(rows.map((r) => [r.featureKey, r]));
}

const catalogDefaults = (type: 'PERSONAL' | 'BUSINESS') =>
    Object.fromEntries(
        FEATURE_CATALOG.filter((d) =>
            type === 'PERSONAL' ? d.allowPersonal : d.allowBusiness,
        ).map((d) => [
            d.key,
            d.activationMode === 'CORE_LOCKED' ||
                (type === 'PERSONAL' ? d.defaultPersonal : d.defaultBusiness),
        ]),
    );

/** What 0043 seeded differently from today's catalog; 0044 changes these. */
const CATALOG_BEFORE_0044: Partial<Record<FeatureKeyId, Record<string, unknown>>> = {
    INVOICING: { default_business: true },
    ACCOUNTING: { default_business: true },
    'INVENTORY.ITEM_RENTALS': { parent_key: 'INVENTORY' },
    'PROJECTS_TASKS.EXPENSE_CLAIMS': { parent_key: 'PROJECTS_TASKS' },
};

// ─── Migration 0043 ─────────────────────────────────────────────────────────

describe('migration 0043_dynamic_feature_control', () => {
    it('is applied to the freshly migrated test database', async () => {
        const rows = await testPrisma.$queryRaw<Array<{ finished: boolean }>>`
            SELECT finished_at IS NOT NULL AS finished FROM _prisma_migrations
            WHERE migration_name = '0043_dynamic_feature_control' AND rolled_back_at IS NULL`;
        expect(rows).toEqual([{ finished: true }]);
        const enumGone = await testPrisma.$queryRaw<Array<{ n: bigint }>>`
            SELECT count(*)::bigint AS n FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
            WHERE t.typname = 'FeatureKey' AND n.nspname = 'public'`;
        expect(Number(enumGone[0].n)).toBe(0);
    });

    it('keeps a pre-existing TICKETING grant intact and seeds the catalog it now points at', async () => {
        const schema = `m0043_${randomUUID().replace(/-/g, '')}`;
        const sql = readFileSync(
            'prisma/migrations/0043_dynamic_feature_control/migration.sql',
            'utf8',
        );
        const userId = randomUUID();
        const workspaceId = randomUUID();
        const grantId = randomUUID();

        await testPrisma.$transaction(
            async (tx) => {
                await tx.$executeRawUnsafe(`CREATE SCHEMA "${schema}"`);
                // The schema under test first, public after it for "SubscriptionPlan".
                await tx.$executeRawUnsafe(`SET LOCAL search_path TO "${schema}", public`);
                // workspace_features exactly as migrations 0017/0026 left it.
                await tx.$executeRawUnsafe(`CREATE TABLE "users" ("id" UUID PRIMARY KEY)`);
                await tx.$executeRawUnsafe(`CREATE TABLE "workspaces" ("id" UUID PRIMARY KEY)`);
                await tx.$executeRawUnsafe(`CREATE TYPE "FeatureKey" AS ENUM ('TICKETING')`);
                await tx.$executeRawUnsafe(`
                    CREATE TABLE "workspace_features" (
                        "id" UUID NOT NULL,
                        "workspace_id" UUID NOT NULL,
                        "feature" "FeatureKey" NOT NULL,
                        "enabled_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        "enabled_by_id" UUID NOT NULL,
                        CONSTRAINT "workspace_features_pkey" PRIMARY KEY ("id"))`);
                await tx.$executeRawUnsafe(
                    `CREATE UNIQUE INDEX "workspace_features_workspace_id_feature_key" ON "workspace_features"("workspace_id", "feature")`,
                );
                await tx.$executeRawUnsafe(
                    `ALTER TABLE "workspace_features" ADD CONSTRAINT "workspace_features_enabled_by_id_fkey" FOREIGN KEY ("enabled_by_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE`,
                );
                await tx.$executeRawUnsafe(`INSERT INTO "users" VALUES ('${userId}')`);
                await tx.$executeRawUnsafe(`INSERT INTO "workspaces" VALUES ('${workspaceId}')`);
                await tx.$executeRawUnsafe(
                    `INSERT INTO "workspace_features" VALUES ('${grantId}', '${workspaceId}', 'TICKETING', '2026-01-02 03:04:05', '${userId}')`,
                );

                for (const statement of sql
                    .split(';')
                    .map((value) => value.trim())
                    .filter((value) => value.replace(/--[^\n]*/g, '').trim().length > 0)) {
                    await tx.$executeRawUnsafe(statement);
                }

                const grants = await tx.$queryRawUnsafe<Array<Record<string, unknown>>>(
                    `SELECT id, workspace_id, feature_key, enabled, source::text, admin_override::text,
                            enabled_at, enabled_by_id, updated_at, disabled_at
                     FROM "workspace_features"`,
                );
                expect(grants).toEqual([
                    {
                        id: grantId,
                        workspace_id: workspaceId,
                        feature_key: 'TICKETING',
                        enabled: true,
                        source: 'MIGRATION_DATA',
                        admin_override: 'NONE',
                        enabled_at: new Date('2026-01-02T03:04:05.000Z'),
                        enabled_by_id: userId,
                        updated_at: new Date('2026-01-02T03:04:05.000Z'),
                        disabled_at: null,
                    },
                ]);

                const platform = await tx.$queryRawUnsafe<Array<Record<string, unknown>>>(
                    `SELECT key, parent_key, lifecycle::text, activation_mode::text, allow_personal, allow_business,
                            default_personal, default_business, min_plan::text
                     FROM "platform_features"`,
                );
                expect(platform).toHaveLength(21);
                const byKey = new Map(platform.map((p) => [p.key, p]));
                // 0043 seeded the catalog as it was then; 0044 brings it to
                // today's (asserted in the 0044 tests), and 0046 adds GOALS.
                for (const d of FEATURE_CATALOG.filter((f) => f.key !== 'GOALS')) {
                    expect(byKey.get(d.key), d.key).toEqual({
                        key: d.key,
                        parent_key: d.parentKey,
                        lifecycle: d.initialLifecycle,
                        activation_mode: d.activationMode,
                        allow_personal: d.allowPersonal,
                        allow_business: d.allowBusiness,
                        default_personal: d.defaultPersonal,
                        default_business: d.defaultBusiness,
                        min_plan: 'FREE',
                        ...CATALOG_BEFORE_0044[d.key],
                    });
                }

                const oldEnum = await tx.$queryRawUnsafe<Array<{ n: bigint }>>(
                    `SELECT count(*)::bigint AS n FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
                     WHERE t.typname = 'FeatureKey' AND n.nspname = '${schema}'`,
                );
                expect(Number(oldEnum[0].n)).toBe(0);

                // The foreign key now refuses a key the catalog does not have.
                await tx.$executeRawUnsafe('SAVEPOINT bad_key');
                await expect(
                    tx.$executeRawUnsafe(
                        `INSERT INTO "workspace_features" (id, workspace_id, feature_key, updated_at)
                         VALUES ('${randomUUID()}', '${workspaceId}', 'MANUAL_CONTACTS', NOW())`,
                    ),
                ).rejects.toThrow(/foreign key/i);
                await tx.$executeRawUnsafe('ROLLBACK TO SAVEPOINT bad_key');

                await tx.$executeRawUnsafe(`DROP SCHEMA "${schema}" CASCADE`);
            },
            { timeout: 60_000 },
        );
    });
});

// ─── Bootstrap ──────────────────────────────────────────────────────────────

describe('FeatureBootstrapService', () => {
    it('restores a missing catalog key without touching what an admin changed, and is idempotent', async () => {
        const bootstrap = resolveService(FeatureBootstrapService);
        await testPrisma.platformFeature.delete({ where: { key: 'TICKETING.MEMBERSHIPS' } });
        await testPrisma.platformFeature.update({
            where: { key: 'HOUSING' },
            data: { lifecycle: 'ROLLED_BACK', defaultBusiness: true, statusMessage: 'Paused' },
        });

        expect(await bootstrap.run()).toBe(1);
        expect(await testPrisma.platformFeature.count()).toBe(22);
        expect(
            await testPrisma.platformFeature.findUnique({
                where: { key: 'TICKETING.MEMBERSHIPS' },
            }),
        ).toMatchObject({ parentKey: 'TICKETING', lifecycle: 'PUBLISHED', defaultBusiness: true });
        expect(
            await testPrisma.platformFeature.findUnique({ where: { key: 'HOUSING' } }),
        ).toMatchObject({
            lifecycle: 'ROLLED_BACK',
            defaultBusiness: true,
            statusMessage: 'Paused',
        });

        expect(await bootstrap.run()).toBe(0);
        expect(await testPrisma.platformFeature.count()).toBe(22);
    });
});

// ─── Seeding at creation ────────────────────────────────────────────────────

describe('default feature seeding at workspace creation', () => {
    it('gives a new business workspace one DEFAULT row per eligible feature', async () => {
        const owner = await createUser();
        const ws = await resolveService(WorkspacesService).createBusinessWorkspace(owner.id, {
            name: 'Seeded Co',
            type: 'BUSINESS',
            defaultCurrency: CURRENCY,
        } as never);

        const rows = await featureRows(ws.id);
        expect(Object.keys(rows).sort()).toEqual([...FEATURE_KEYS].sort());
        for (const [key, enabled] of Object.entries(catalogDefaults('BUSINESS'))) {
            expect(rows[key], key).toMatchObject({
                enabled,
                source: 'DEFAULT',
                adminOverride: 'NONE',
            });
        }
    });

    it('skips business-only features for a personal workspace and is idempotent', async () => {
        const owner = await createUser();
        const ws = await personalWorkspace(owner.id);
        expect(await seedDefaultWorkspaceFeatures(testPrisma, ws.id, 'PERSONAL')).toBe(15);
        expect(await seedDefaultWorkspaceFeatures(testPrisma, ws.id, 'PERSONAL')).toBe(0);

        const rows = await featureRows(ws.id);
        expect(Object.keys(rows)).toHaveLength(15);
        expect(rows.TICKETING).toBeUndefined();
        expect(rows.TIME_ATTENDANCE).toBeUndefined();
        for (const [key, enabled] of Object.entries(catalogDefaults('PERSONAL'))) {
            expect(rows[key].enabled, key).toBe(enabled);
        }
    });

    it('reads the platform defaults an admin set, not the code catalog', async () => {
        await testPrisma.platformFeature.update({
            where: { key: 'HOUSING' },
            data: { defaultBusiness: true },
        });
        const owner = await createUser();
        const ws = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        await seedDefaultWorkspaceFeatures(testPrisma, ws.id, 'BUSINESS');
        expect((await featureRows(ws.id)).HOUSING.enabled).toBe(true);
    });
});

// ─── Backfill ───────────────────────────────────────────────────────────────

describe('backfillWorkspaceFeatures', () => {
    it('keeps every module a workspace already uses, with its dependencies, and defaults the rest', async () => {
        const owner = await createUser();

        // A business holding inventory and a migrated TICKETING grant.
        const shop = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        await createInventoryItem(shop.id);
        await testPrisma.workspaceFeature.create({
            data: {
                workspaceId: shop.id,
                featureKey: 'TICKETING',
                enabledById: owner.id,
                source: 'MIGRATION_DATA',
            },
        });

        // A personal workspace whose only invoicing trace is a tax rate:
        // INVOICING.CATALOG must bring INVOICING and OBLIGATIONS with it.
        const personal = await personalWorkspace(owner.id);
        await testPrisma.tax.create({
            data: { workspaceId: personal.id, name: 'VAT', rate: new Prisma.Decimal('18') },
        });
        await createProject(personal.id, owner.id);

        // A business someone already chose to keep housing off in.
        const landlord = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        await testPrisma.housingProperty.create({
            data: {
                workspaceId: landlord.id,
                name: 'Block A',
                currency: CURRENCY,
                defaultMonthlyRent: new Prisma.Decimal('100'),
            },
        });
        await testPrisma.workspaceFeature.create({
            data: {
                workspaceId: landlord.id,
                featureKey: 'HOUSING',
                enabled: false,
                source: 'USER_TOGGLE',
            },
        });

        await testPrisma.goal.create({
            data: {
                workspaceId: landlord.id,
                title: 'Fill every unit',
                trackingMode: 'MILESTONE',
                startDate: new Date('2026-01-01'),
                createdById: owner.id,
            },
        });

        const first = await backfillWorkspaceFeatures(testPrisma, { batchSize: 2 });
        expect(first.workspaces).toBe(3);
        expect(first.platformRowsInserted).toBe(0);
        // Inserted ON from data: shop INVENTORY; personal INVOICING.CATALOG,
        // INVOICING, OBLIGATIONS, PROJECTS_TASKS; landlord GOALS. (TICKETING and
        // the landlord's HOUSING already had rows.)
        expect(first.rowsFromData).toBe(6);

        const shopRows = await featureRows(shop.id);
        expect(Object.keys(shopRows)).toHaveLength(22);
        expect(shopRows.INVENTORY).toMatchObject({ enabled: true, source: 'MIGRATION_DATA' });
        expect(shopRows['INVENTORY.STOCK_TRANSFERS']).toMatchObject({
            enabled: true,
            source: 'DEFAULT',
        });
        expect(shopRows['INVENTORY.ITEM_RENTALS']).toMatchObject({
            enabled: false,
            source: 'DEFAULT',
        });
        expect(shopRows.TICKETING).toMatchObject({ enabled: true, source: 'MIGRATION_DATA' });
        expect(shopRows.HOUSING).toMatchObject({ enabled: false, source: 'DEFAULT' });
        // Invoicing is optional for a business since 0044: off unless its data says otherwise.
        expect(shopRows.INVOICING).toMatchObject({ enabled: false, source: 'DEFAULT' });
        expect(shopRows.OBLIGATIONS).toMatchObject({ enabled: true, source: 'DEFAULT' });
        expect(await isTicketingEnabled(testPrisma, shop.id)).toBe(true);

        const personalRows = await featureRows(personal.id);
        expect(Object.keys(personalRows)).toHaveLength(15);
        expect(personalRows.GOALS).toMatchObject({ enabled: true, source: 'DEFAULT' });
        expect(personalRows['INVOICING.CATALOG']).toMatchObject({
            enabled: true,
            source: 'MIGRATION_DATA',
        });
        expect(personalRows.INVOICING).toMatchObject({ enabled: true, source: 'MIGRATION_DATA' });
        expect(personalRows.OBLIGATIONS).toMatchObject({ enabled: true, source: 'MIGRATION_DATA' });
        expect(personalRows.PROJECTS_TASKS).toMatchObject({
            enabled: true,
            source: 'MIGRATION_DATA',
        });
        expect(personalRows.INVENTORY).toMatchObject({ enabled: false, source: 'DEFAULT' });
        expect(personalRows.TICKETING).toBeUndefined();

        // An existing choice is never overwritten, even with data present.
        const landlordRows = await featureRows(landlord.id);
        expect(landlordRows.GOALS).toMatchObject({ enabled: true, source: 'MIGRATION_DATA' });
        expect(landlordRows.HOUSING).toMatchObject({
            enabled: false,
            source: 'USER_TOGGLE',
        });

        // Idempotent: a second run creates nothing and changes nothing.
        const before = await testPrisma.workspaceFeature.findMany({ orderBy: { id: 'asc' } });
        const second = await backfillWorkspaceFeatures(testPrisma);
        expect(second.rowsCreated).toBe(0);
        expect(second.rowsFromData).toBe(0);
        expect(await testPrisma.workspaceFeature.findMany({ orderBy: { id: 'asc' } })).toEqual(
            before,
        );
    });
});

// ─── GET /workspaces hydration ──────────────────────────────────────────────

describe('GET /api/v1/workspaces → resolvedFeatures', () => {
    it('returns every catalog feature per workspace plus the legacy enabled list, resolved in one batch', async () => {
        const owner = await createUser();
        const a = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        const b = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        await addWorkspaceMember(a.id, owner.id, WorkspaceRole.OWNER);
        await addWorkspaceMember(b.id, owner.id, WorkspaceRole.OWNER);
        await seedDefaultWorkspaceFeatures(testPrisma, a.id, 'BUSINESS');
        await seedDefaultWorkspaceFeatures(testPrisma, b.id, 'BUSINESS');
        await testPrisma.workspaceFeature.update({
            where: { workspaceId_featureKey: { workspaceId: a.id, featureKey: 'TICKETING' } },
            data: { enabled: true },
        });

        const resolver = resolveService(FeatureResolverService);
        const batch = vi.spyOn(resolver, 'resolveForWorkspaces');
        const single = vi.spyOn(resolver, 'resolveWorkspaceFeatures');

        const res = await request(app)
            .get('/api/v1/workspaces')
            .set('Cookie', await cookieFor(owner));
        expect(res.status).toBe(200);

        // Every workspace resolved together: no per-workspace resolution.
        expect(batch).toHaveBeenCalledTimes(1);
        expect(batch.mock.calls[0][0]).toHaveLength(2);
        expect(single).not.toHaveBeenCalled();

        const owned = res.body.data.owned as Array<Record<string, any>>;
        const wa = owned.find((w) => w.id === a.id)!;
        const wb = owned.find((w) => w.id === b.id)!;
        expect(Object.keys(wa.resolvedFeatures)).toEqual([...FEATURE_KEYS]);
        expect(wa.resolvedFeatures.TICKETING).toMatchObject({
            key: 'TICKETING',
            enabled: true,
            workspaceEnabled: true,
            lifecycle: 'PUBLISHED',
            canToggle: true,
            visibleInSettings: true,
            isAdminPreview: false,
            adminPreviewAvailable: false,
            adminOverride: 'NONE',
            requires: [],
        });
        expect(wa.resolvedFeatures['TICKETING.MEMBERSHIPS'].enabled).toBe(true);
        expect(wb.resolvedFeatures.TICKETING).toMatchObject({
            enabled: false,
            reason: 'WORKSPACE_DISABLED',
        });
        expect(wb.resolvedFeatures['TICKETING.MEMBERSHIPS']).toMatchObject({
            enabled: false,
            reason: 'PARENT_DISABLED',
        });
        expect(wa.resolvedFeatures.WORKFORCE_HR).toMatchObject({
            enabled: false,
            reason: 'PLATFORM_HIDDEN',
        });

        // Legacy list: enabled keys only, in the old { feature, enabledAt } shape.
        const legacy = (w: Record<string, any>) =>
            (w.features as Array<{ feature: string }>).map((f) => f.feature).sort();
        expect(legacy(wa)).toContain('TICKETING');
        expect(legacy(wa)).toContain('TICKETING.MEMBERSHIPS');
        expect(legacy(wb)).not.toContain('TICKETING');
        expect(legacy(wb)).not.toContain('INVENTORY');
        // Saved ON "with parent", but the parent is off: not listed.
        expect(legacy(wb)).not.toContain('TICKETING.MEMBERSHIPS');
        expect(legacy(wb)).not.toContain('INVENTORY.STOCK_TRANSFERS');
        expect(legacy(wb)).not.toContain('TIME_ATTENDANCE.LEAVE_OVERTIME');
        // The legacy list is exactly what resolves as enabled for this caller.
        for (const w of [wa, wb]) {
            const enabledKeys = Object.values(
                w.resolvedFeatures as Record<string, { key: string; enabled: boolean }>,
            )
                .filter((f) => f.enabled)
                .map((f) => f.key)
                .sort();
            expect(legacy(w)).toEqual(enabledKeys);
        }
        expect(wa.features[0]).toEqual({
            feature: expect.any(String),
            enabledAt: expect.any(String),
        });
    });

    it('previews an unpublished feature only for the superadmin who opted in', async () => {
        const admin = await createUser();
        await testPrisma.user.update({ where: { id: admin.id }, data: { isSuperAdmin: true } });
        const staff = await createUser();
        const ws = await createWorkspace(admin.id, { features: 'PLATFORM_DEFAULTS' });
        await addWorkspaceMember(ws.id, admin.id, WorkspaceRole.OWNER);
        await addWorkspaceMember(ws.id, staff.id, WorkspaceRole.MEMBER);
        await seedDefaultWorkspaceFeatures(testPrisma, ws.id, 'BUSINESS');

        const get = async (user: { id: string; email: string }, claim: boolean) => {
            const res = await request(app)
                .get('/api/v1/workspaces')
                .set('Cookie', await cookieFor(user, claim));
            expect(res.status).toBe(200);
            const all = [...res.body.data.owned, ...res.body.data.member] as Array<
                Record<string, any>
            >;
            return all.find((w) => w.id === ws.id)!.resolvedFeatures;
        };
        const legacyFor = async (user: { id: string; email: string }, claim: boolean) => {
            const res = await request(app)
                .get('/api/v1/workspaces')
                .set('Cookie', await cookieFor(user, claim));
            const all = [...res.body.data.owned, ...res.body.data.member] as Array<
                Record<string, any>
            >;
            return (all.find((w) => w.id === ws.id)!.features as Array<{ feature: string }>).map(
                (f) => f.feature,
            );
        };

        // Not opted in: never auto-enabled, even for the superadmin.
        expect((await get(admin, true)).WORKFORCE_HR).toMatchObject({
            enabled: false,
            adminPreviewAvailable: true,
            canToggle: true,
            visibleInSettings: true,
        });

        await testPrisma.workspaceFeature.update({
            where: { workspaceId_featureKey: { workspaceId: ws.id, featureKey: 'WORKFORCE_HR' } },
            data: { enabled: true, source: 'ADMIN_PREVIEW_TOGGLE' },
        });

        expect((await get(admin, true)).WORKFORCE_HR).toMatchObject({
            enabled: true,
            isAdminPreview: true,
        });
        expect((await get(staff, false)).WORKFORCE_HR).toMatchObject({
            enabled: false,
            visibleInSettings: false,
            reason: 'PLATFORM_HIDDEN',
        });
        // A forged or stale superadmin claim is re-checked against the database.
        expect((await get(staff, true)).WORKFORCE_HR.enabled).toBe(false);

        // The legacy list follows the same isolation: only the superadmin's
        // own list carries the preview.
        expect(await legacyFor(admin, true)).toContain('WORKFORCE_HR');
        expect(await legacyFor(staff, false)).not.toContain('WORKFORCE_HR');
        expect(await legacyFor(staff, true)).not.toContain('WORKFORCE_HR');
    });

    it('lets ROLLED_BACK beat a FORCE_ENABLE pilot for regular members, once the cache is invalidated', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        await addWorkspaceMember(ws.id, owner.id, WorkspaceRole.OWNER);
        await seedDefaultWorkspaceFeatures(testPrisma, ws.id, 'BUSINESS');
        await testPrisma.workspaceFeature.update({
            where: { workspaceId_featureKey: { workspaceId: ws.id, featureKey: 'HOUSING' } },
            data: { adminOverride: 'FORCE_ENABLE' },
        });
        const cookie = await cookieFor(owner);
        const workspace = async () =>
            (
                await request(app).get('/api/v1/workspaces').set('Cookie', cookie)
            ).body.data.owned.find((w: { id: string }) => w.id === ws.id);
        const housing = async () => (await workspace()).resolvedFeatures.HOUSING;
        const legacy = async () =>
            ((await workspace()).features as Array<{ feature: string }>).map((f) => f.feature);

        expect(await housing()).toMatchObject({ enabled: true, canToggle: false });
        expect(await legacy()).toContain('HOUSING');

        await testPrisma.platformFeature.update({
            where: { key: 'HOUSING' },
            data: { lifecycle: 'ROLLED_BACK', statusMessage: 'Investigating' },
        });
        // Still cached for up to 30s on this pod…
        expect((await housing()).enabled).toBe(true);
        // …until an admin write invalidates it.
        resolveService(FeatureResolverService).invalidatePlatformFeatureCache();
        expect(await housing()).toMatchObject({
            enabled: false,
            reason: 'PLATFORM_ROLLED_BACK',
            statusMessage: 'Investigating',
        });
        expect(await legacy()).not.toContain('HOUSING');
    });
});

// ─── Resolver cache ─────────────────────────────────────────────────────────

describe('FeatureResolverService platform cache', () => {
    it('lets a transaction read its own writes without ever caching them', async () => {
        const resolver = resolveService(FeatureResolverService);
        resolver.invalidatePlatformFeatureCache();

        await expect(
            testPrisma.$transaction(async (tx) => {
                await tx.platformFeature.update({
                    where: { key: 'HOUSING' },
                    data: { lifecycle: 'ROLLED_BACK' },
                });
                const inside = await resolver.getPlatformFeatures(tx);
                expect(inside.get('HOUSING')?.lifecycle).toBe('ROLLED_BACK');
                throw new Error('roll back');
            }),
        ).rejects.toThrow('roll back');

        // The rolled-back read never reached the shared cache.
        expect((await resolver.getPlatformFeatures()).get('HOUSING')?.lifecycle).toBe('PUBLISHED');
    });
});

// ─── Legacy platform grant ──────────────────────────────────────────────────

describe('PlatformService.setWorkspaceFeature overrides', () => {
    async function setup(adminOverride: 'FORCE_ENABLE' | 'FORCE_DISABLE', enabled: boolean) {
        const admin = await createUser();
        const ws = await createWorkspace(admin.id, { features: 'PLATFORM_DEFAULTS' });
        await testPrisma.workspaceFeature.create({
            data: { workspaceId: ws.id, featureKey: 'TICKETING', enabled, adminOverride },
        });
        const row = () =>
            testPrisma.workspaceFeature.findUniqueOrThrow({
                where: { workspaceId_featureKey: { workspaceId: ws.id, featureKey: 'TICKETING' } },
            });
        const set = (on: boolean) =>
            resolveService(PlatformService).setWorkspaceFeature({
                workspaceId: ws.id,
                feature: 'TICKETING',
                enabled: on,
                actorId: admin.id,
            });
        return { ws, row, set };
    }

    it('disabling lifts a FORCE_ENABLE, so the module really goes off', async () => {
        const { ws, row, set } = await setup('FORCE_ENABLE', false);
        expect(await isTicketingEnabled(testPrisma, ws.id)).toBe(true);

        await set(false);
        expect(await row()).toMatchObject({ enabled: false, adminOverride: 'NONE' });
        expect(await isTicketingEnabled(testPrisma, ws.id)).toBe(false);
        const audit = await testPrisma.auditLog.findFirstOrThrow({
            where: { workspaceId: ws.id, action: 'WORKSPACE_FEATURE_DISABLED' },
        });
        expect(audit.details).toMatchObject({
            feature: 'TICKETING',
            liftedOverride: 'FORCE_ENABLE',
        });
    });

    it('disabling keeps a FORCE_DISABLE; enabling lifts it', async () => {
        const { ws, row, set } = await setup('FORCE_DISABLE', true);
        await set(false);
        expect(await row()).toMatchObject({ enabled: false, adminOverride: 'FORCE_DISABLE' });

        await set(true);
        expect(await row()).toMatchObject({ enabled: true, adminOverride: 'NONE' });
        expect(await isTicketingEnabled(testPrisma, ws.id)).toBe(true);
    });
});

// ─── GET /users/me portals ──────────────────────────────────────────────────

describe('GET /api/v1/users/me → portals', () => {
    it('is all-empty for a user nobody has invited to anything', async () => {
        const user = await createUser();
        const res = await request(app)
            .get('/api/v1/users/me')
            .set('Cookie', await cookieFor(user));
        expect(res.status).toBe(200);
        expect(res.body.data.portals).toEqual({
            hasTenancies: false,
            pendingTenancyInvites: 0,
            hasWorkDocuments: false,
            pendingSharedEntries: 0,
            pendingPeerLinks: 0,
            pendingStockRequests: 0,
            activeOrPendingBorrowedRentals: 0,
        });
        expect(res.body.data.platform).toEqual({ manualContactsEnabled: false });
    });

    it('counts what waits on the user as a recipient, and hides a rolled-back portal', async () => {
        const provider = await createUser();
        const me = await createUser();
        const ws = await createWorkspace(provider.id, { features: 'PLATFORM_DEFAULTS' });
        const book = await createCashbook(ws.id, provider.id);
        const item = await createInventoryItem(ws.id);

        // A tenancy where I am the tenant.
        const property = await testPrisma.housingProperty.create({
            data: {
                workspaceId: ws.id,
                name: 'Block B',
                currency: CURRENCY,
                defaultMonthlyRent: new Prisma.Decimal('100'),
            },
        });
        const unit = await testPrisma.housingUnit.create({
            data: {
                workspaceId: ws.id,
                propertyId: property.id,
                name: 'B1',
                currency: CURRENCY,
                monthlyRent: new Prisma.Decimal('100'),
            },
        });
        await testPrisma.housingTenancy.create({
            data: {
                workspaceId: ws.id,
                unitId: unit.id,
                tenantName: 'Me',
                tenantUserId: me.id,
                invitationStatus: 'PENDING',
                startDate: new Date('2026-01-01'),
                monthlyRent: new Prisma.Decimal('100'),
                dueDay: 1,
                currency: CURRENCY,
                createdById: provider.id,
            },
        });

        // Two shared entries offered to me, one already answered.
        const contact = await testPrisma.contact.create({
            data: { workspaceId: ws.id, name: 'Me' },
        });
        const shared = (status: 'PENDING' | 'ACCEPTED') =>
            testPrisma.sharedEntry.create({
                data: {
                    recipientUserId: me.id,
                    sourceVersion: 1,
                    sourceContactId: contact.id,
                    sourceWorkspaceId: ws.id,
                    senderName: 'Provider',
                    type: 'INCOME',
                    amount: new Prisma.Decimal('10'),
                    currency: CURRENCY,
                    description: 'Lunch',
                    entryDate: new Date(),
                    status,
                },
            });
        await shared('PENDING');
        await shared('ACCEPTED');

        // A loan proposed to me.
        await testPrisma.peerLink.create({
            data: {
                direction: 'LENDING',
                initiatorUserId: provider.id,
                initiatorWorkspaceId: ws.id,
                initiatorCashbookId: book.id,
                counterpartyUserId: me.id,
                title: 'Loan',
                currency: CURRENCY,
                principalAmount: new Prisma.Decimal('50'),
                totalAmount: new Prisma.Decimal('50'),
            },
        });

        // A stock request I must answer as vendor, and stock sent to me.
        await testPrisma.stockTransfer.create({
            data: {
                senderUserId: me.id,
                recipientUserId: provider.id,
                quantity: 1,
                proposedUnitCost: new Prisma.Decimal('1'),
            },
        });
        await testPrisma.stockTransfer.create({
            data: {
                senderUserId: provider.id,
                recipientUserId: me.id,
                status: 'SENT',
                quantity: 1,
                proposedUnitCost: new Prisma.Decimal('1'),
            },
        });

        // An item rental offered to me, and a declined one that no longer counts.
        const agreement = (status: 'PENDING' | 'DECLINED') =>
            testPrisma.rentalAgreement.create({
                data: {
                    lenderUserId: provider.id,
                    lenderWorkspaceId: ws.id,
                    lenderItemId: item.id,
                    quantity: 1,
                    periodUnit: 'DAY',
                    startDate: new Date(),
                    borrowerUserId: me.id,
                    status,
                },
            });
        await agreement('PENDING');
        await agreement('DECLINED');

        const portals = async () =>
            (
                await request(app)
                    .get('/api/v1/users/me')
                    .set('Cookie', await cookieFor(me))
            ).body.data.portals;

        expect(await portals()).toEqual({
            hasTenancies: true,
            pendingTenancyInvites: 1,
            hasWorkDocuments: false,
            pendingSharedEntries: 1,
            pendingPeerLinks: 1,
            pendingStockRequests: 2,
            activeOrPendingBorrowedRentals: 1,
        });

        // As /my-tenancies: a deactivated landlord workspace's tenancy is not shown.
        await testPrisma.workspace.update({ where: { id: ws.id }, data: { isActive: false } });
        expect((await portals()).hasTenancies).toBe(false);
        await testPrisma.workspace.update({ where: { id: ws.id }, data: { isActive: true } });
        expect((await portals()).hasTenancies).toBe(true);

        // A global kill-switch on a parent hides its portal for regular users.
        await testPrisma.platformFeature.update({
            where: { key: 'OBLIGATIONS' },
            data: { lifecycle: 'ROLLED_BACK' },
        });
        await testPrisma.platformFeature.update({
            where: { key: 'HOUSING' },
            data: { lifecycle: 'HIDDEN' },
        });
        resolveService(FeatureResolverService).invalidatePlatformFeatureCache();
        expect(await portals()).toMatchObject({
            hasTenancies: false,
            pendingTenancyInvites: 0,
            pendingPeerLinks: 0,
            pendingSharedEntries: 1,
        });
    });
});
