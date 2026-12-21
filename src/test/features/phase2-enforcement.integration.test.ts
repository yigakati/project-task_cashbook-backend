/**
 * Dynamic feature control, Phase 2 — enforcement, against real Postgres.
 *
 * Route guards (403 with the reason, 404 while the platform withholds a
 * feature, and never a leak to a stranger), cross-module write guards with
 * history left intact, the setup wizard, the workspace and platform feature
 * APIs, scheduler filtering, the superadmin portal preview and the boot
 * backfill.
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { Prisma, WorkspaceRole } from '@prisma/client';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import {
    addWorkspaceMember,
    createAccount,
    createCashbook,
    createInventoryItem,
    createUser,
    createWorkspace,
    getStock,
    isoDate,
} from '../factories';
import { FEATURE_KEYS, type FeatureKeyId } from '../../core/features/feature-catalog';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { keepWhereFeatureEnabled } from '../../core/features/feature-access';
import {
    FEATURE_BACKFILL_MARKER_KEY,
    catalogFingerprint,
    runBootFeatureBackfill,
} from '../../core/features/feature-backfill-boot';
import { LedgerIntegrityService } from '../../core/ledger/integrity.service';
import {
    ensureCashbookLedgerAccount,
    ensureWalletLedgerAccount,
    provisionWorkspaceAccounting,
} from '../../core/ledger/coa.seed';
import { EntriesService } from '../../modules/entries/entries.service';
import { InvoicingService } from '../../modules/invoicing/invoicing.service';
import { StockTransfersService } from '../../modules/inventory/stock-transfers.service';
import { RentalIssuesService } from '../../modules/rental-issues/rental-issues.service';
import { WorkspacesService } from '../../modules/workspaces/workspaces.service';
import { buildGate, ticketing } from '../ticketing/fixture';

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

async function setFeature(workspaceId: string, key: FeatureKeyId, enabled: boolean) {
    await testPrisma.workspaceFeature.upsert({
        where: { workspaceId_featureKey: { workspaceId, featureKey: key } },
        create: { workspaceId, featureKey: key, enabled, source: 'USER_TOGGLE' },
        update: { enabled },
    });
}

async function setLifecycle(key: FeatureKeyId, lifecycle: 'HIDDEN' | 'ROLLED_BACK' | 'PUBLISHED' | 'BETA') {
    await testPrisma.platformFeature.update({ where: { key }, data: { lifecycle } });
    resolver().invalidatePlatformFeatureCache();
}

/** A business with posted books: CoA, a ledgered cashbook and wallet. */
async function books(features: 'ALL' | 'PLATFORM_DEFAULTS' = 'ALL') {
    const owner = await createUser();
    const workspace = await createWorkspace(owner.id, { features });
    await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
        await provisionWorkspaceAccounting(tx, workspace.id, 'UGX');
    });
    const cashbook = await createCashbook(workspace.id, owner.id);
    await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
        await ensureCashbookLedgerAccount(tx, {
            id: cashbook.id, workspaceId: workspace.id, name: cashbook.name, currency: 'UGX',
        });
    });
    const wallet = await createAccount(workspace.id, { name: 'Cash drawer', balance: '0' });
    await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
        const full = await tx.account.findUniqueOrThrow({
            where: { id: wallet.id },
            include: { accountType: true },
        });
        await ensureWalletLedgerAccount(tx, full, full.accountType.classification);
    });
    return { owner, workspace, cashbook, wallet, cookie: await cookieFor(owner) };
}

// ─── Route guards ───────────────────────────────────────

describe('route guards', () => {
    it('refuses a module the workspace has off with 403 FEATURE_DISABLED and why', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        const res = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/inventory/items`)
            .set('Cookie', await cookieFor(owner));

        expect(res.status).toBe(403);
        expect(res.body.code).toBe('FEATURE_DISABLED');
        expect(res.body.details).toMatchObject({ feature: 'INVENTORY', reason: 'WORKSPACE_DISABLED' });

        // A default-on module is open.
        const targets = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/targets`)
            .set('Cookie', await cookieFor(owner));
        expect(targets.status).toBe(200);
    });

    it('names the parent when a sub-feature is off because its parent is', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        await setFeature(ws.id, 'INVENTORY', false);
        const res = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/inventory/rentals`)
            .set('Cookie', await cookieFor(owner));
        expect(res.status).toBe(403);
        expect(res.body.details.feature).toBe('INVENTORY');
    });

    it('never tells a stranger whether a module is on', async () => {
        const owner = await createUser();
        const stranger = await createUser();
        const ws = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        const res = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/inventory/items`)
            .set('Cookie', await cookieFor(stranger));
        expect(res.status).toBe(403);
        expect(res.body.code).not.toBe('FEATURE_DISABLED');
        expect(res.body.details).toBeUndefined();
    });

    it('answers 404 to regular users while the platform hides a feature, but lets a superadmin preview it', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        await setLifecycle('INVENTORY', 'HIDDEN');

        const user = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/inventory/items`)
            .set('Cookie', await cookieFor(owner));
        expect(user.status).toBe(404);

        // The same owner, now a superadmin in the database.
        await testPrisma.user.update({ where: { id: owner.id }, data: { isSuperAdmin: true } });
        const admin = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/inventory/items`)
            .set('Cookie', await cookieFor(owner, true));
        expect(admin.status).toBe(200);
    });

    it('does not trust a superadmin claim the database no longer backs', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        await setLifecycle('INVENTORY', 'HIDDEN');
        const res = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/inventory/items`)
            .set('Cookie', await cookieFor(owner, true));
        expect(res.status).toBe(404);
    });

    it('a rolled-back feature is refused with its reason, even where it is switched on', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        await setLifecycle('TARGETS', 'ROLLED_BACK');
        const res = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/targets`)
            .set('Cookie', await cookieFor(owner));
        expect(res.status).toBe(403);
        expect(res.body.details).toMatchObject({ feature: 'TARGETS', reason: 'PLATFORM_ROLLED_BACK' });
    });

    it('gates ticketing memberships separately from ticketing', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        await setFeature(ws.id, 'TICKETING.MEMBERSHIPS', false);
        const cookie = await cookieFor(owner);

        const tiers = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/ticketing/membership-tiers`)
            .set('Cookie', cookie);
        expect(tiers.status).toBe(403);
        expect(tiers.body.details.feature).toBe('TICKETING.MEMBERSHIPS');

        const access = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/ticketing/access`)
            .set('Cookie', cookie);
        expect(access.status).toBe(200);
    });
});

// ─── Platform override on one workspace ─────────────────

describe('PATCH /platform/workspaces/:id/features', () => {
    it('FORCE_DISABLE of TICKETING blocks that workspace only, and lifting it restores it', async () => {
        const admin = await superAdmin();
        const a = await createUser();
        const b = await createUser();
        const wsA = await createWorkspace(a.id);
        const wsB = await createWorkspace(b.id);

        const set = await request(app)
            .patch(`/api/v1/platform/workspaces/${wsA.id}/features`)
            .set('Cookie', admin.cookie)
            .send({ featureKey: 'TICKETING', adminOverride: 'FORCE_DISABLE', reason: 'abuse report' });
        expect(set.status).toBe(200);
        expect(set.body.data.resolvedForMembers.enabled).toBe(false);

        const blocked = await request(app)
            .get(`/api/v1/workspaces/${wsA.id}/ticketing/today`)
            .set('Cookie', await cookieFor(a));
        expect(blocked.status).toBe(403);
        expect(blocked.body.details).toMatchObject({ feature: 'TICKETING', reason: 'ADMIN_FORCE_DISABLED' });

        const other = await request(app)
            .get(`/api/v1/workspaces/${wsB.id}/ticketing/access`)
            .set('Cookie', await cookieFor(b));
        expect(other.status).toBe(200);
        expect(other.body.data.enabled).toBe(true);

        const audit = await testPrisma.auditLog.findFirst({
            where: { action: 'WORKSPACE_FEATURE_OVERRIDE_SET', workspaceId: wsA.id },
        });
        expect(audit?.details).toMatchObject({ featureKey: 'TICKETING', to: 'FORCE_DISABLE', reason: 'abuse report' });

        // The saved toggle was never touched: lifting restores it exactly.
        await request(app)
            .patch(`/api/v1/platform/workspaces/${wsA.id}/features`)
            .set('Cookie', admin.cookie)
            .send({ featureKey: 'TICKETING', adminOverride: 'NONE' })
            .expect(200);
        const back = await request(app)
            .get(`/api/v1/workspaces/${wsA.id}/ticketing/today`)
            .set('Cookie', await cookieFor(a));
        expect(back.status).not.toBe(403);
    });

    it('still accepts the legacy { feature, enabled } body', async () => {
        const admin = await superAdmin();
        const owner = await createUser();
        const ws = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        const res = await request(app)
            .patch(`/api/v1/platform/workspaces/${ws.id}/features`)
            .set('Cookie', admin.cookie)
            .send({ feature: 'TICKETING', enabled: true });
        expect(res.status).toBe(200);
        expect(res.body.data.features).toEqual(
            expect.arrayContaining([expect.objectContaining({ feature: 'TICKETING' })]),
        );
    });

    it('refuses unknown keys, core features and business-only modules on a personal workspace', async () => {
        const admin = await superAdmin();
        const owner = await createUser();
        const personal = await testPrisma.workspace.create({
            data: { name: 'Mine', type: 'PERSONAL', ownerId: owner.id, defaultCurrency: 'UGX' },
        });
        const send = (body: object) =>
            request(app)
                .patch(`/api/v1/platform/workspaces/${personal.id}/features`)
                .set('Cookie', admin.cookie)
                .send(body);

        expect((await send({ featureKey: 'NOPE', adminOverride: 'FORCE_ENABLE' })).body.code).toBe('UNKNOWN_FEATURE');
        expect((await send({ featureKey: 'CASHBOOKS', adminOverride: 'FORCE_DISABLE' })).body.code).toBe('FEATURE_CORE_LOCKED');
        expect((await send({ featureKey: 'TICKETING', adminOverride: 'FORCE_ENABLE' })).body.code).toBe('PERSONAL_WORKSPACE_UNSUPPORTED');
    });

    it('is superadmin-only', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        const res = await request(app)
            .patch(`/api/v1/platform/workspaces/${ws.id}/features`)
            .set('Cookie', await cookieFor(owner))
            .send({ featureKey: 'TICKETING', adminOverride: 'FORCE_DISABLE' });
        expect(res.status).toBe(403);
    });
});

// ─── Cross-module writes and history ────────────────────

describe('cross-module write guards', () => {
    it('refuses new inventory lines once INVENTORY is off, but reverses old ones and keeps the ledger whole', async () => {
        const f = await books();
        const item = await createInventoryItem(f.workspace.id);
        const entries = resolveService(EntriesService);

        const purchase = await entries.createEntry(f.cashbook.id, f.owner.id, {
            type: 'EXPENSE', amount: '500', description: 'buy stock', entryDate: isoDate(),
            inventoryItems: [{ itemId: item.id, quantity: 10, unitCost: '50' }],
        } as never);
        expect((await getStock(item.id)).quantityOnHand).toBe(10);

        await setFeature(f.workspace.id, 'INVENTORY', false);

        await expect(
            entries.createEntry(f.cashbook.id, f.owner.id, {
                type: 'EXPENSE', amount: '100', description: 'more', entryDate: isoDate(),
                inventoryItems: [{ itemId: item.id, quantity: 2, unitCost: '50' }],
            } as never),
        ).rejects.toMatchObject({ statusCode: 403, code: 'FEATURE_DISABLED' });

        // Plain entries are unaffected.
        await entries.createEntry(f.cashbook.id, f.owner.id, {
            type: 'INCOME', amount: '900', description: 'sale', entryDate: isoDate(),
        } as never);

        // Undoing history is never blocked.
        await entries.deleteEntry(purchase.id, f.owner.id, 'mistake', 'PRIMARY_ADMIN' as never);
        expect((await getStock(item.id)).quantityOnHand).toBe(0);

        const report = await resolveService(LedgerIntegrityService).verifyWorkspace(f.workspace.id);
        expect(report.findings).toHaveLength(0);
    });

    it('lets an invoice obligation raised before INVOICING was switched off be settled', async () => {
        const f = await books();
        const customer = await testPrisma.contact.create({
            data: { workspaceId: f.workspace.id, name: 'Acme', type: 'CUSTOMER' },
        });
        const invoicing = resolveService(InvoicingService);
        const invoice = await invoicing.createInvoice(f.workspace.id, f.owner.id, {
            customerId: customer.id,
            cashbookId: f.cashbook.id,
            currency: 'UGX',
            issueDate: isoDate(),
            dueDate: new Date(Date.now() + 7 * 86_400_000).toISOString(),
            items: [{ name: 'Service', lineType: 'SALE', quantity: '1', unitPrice: '1000' }],
        } as never);
        await invoicing.sendInvoice(invoice!.id, f.workspace.id, f.owner.id);
        const obligation = await testPrisma.cashbookObligation.findFirstOrThrow({
            where: { cashbookId: f.cashbook.id },
        });

        await setFeature(f.workspace.id, 'INVOICING', false);
        await setFeature(f.workspace.id, 'INVOICING.CATALOG', false);
        await setFeature(f.workspace.id, 'INVENTORY', false);

        // New invoices are refused at the route…
        const res = await request(app)
            .get(`/api/v1/workspaces/${f.workspace.id}/invoices`)
            .set('Cookie', f.cookie);
        expect(res.status).toBe(403);
        expect(res.body.details.feature).toBe('INVOICING');

        // …but the receivable it raised can still be collected.
        await resolveService(EntriesService).createEntry(f.cashbook.id, f.owner.id, {
            type: 'INCOME', amount: '1000', description: 'Acme paid', entryDate: isoDate(),
            obligationId: obligation.id,
        } as never);
        const settled = await testPrisma.cashbookObligation.findUniqueOrThrow({ where: { id: obligation.id } });
        expect(settled.status).toBe('PAID');

        const report = await resolveService(LedgerIntegrityService).verifyWorkspace(f.workspace.id);
        expect(report.findings).toHaveLength(0);
    });

    it('refuses invoice lines from a switched-off catalog', async () => {
        const f = await books();
        const customer = await testPrisma.contact.create({
            data: { workspaceId: f.workspace.id, name: 'Acme', type: 'CUSTOMER' },
        });
        const item = await createInventoryItem(f.workspace.id, { quantityOnHand: 5, averageCost: '10' });
        await setFeature(f.workspace.id, 'INVENTORY', false);
        await expect(
            resolveService(InvoicingService).createInvoice(f.workspace.id, f.owner.id, {
                customerId: customer.id,
                cashbookId: f.cashbook.id,
                currency: 'UGX',
                issueDate: isoDate(),
                dueDate: isoDate(),
                items: [{ name: 'Widget', lineType: 'SALE', quantity: '1', unitPrice: '20', inventoryItemId: item.id }],
            } as never),
        ).rejects.toMatchObject({ code: 'FEATURE_DISABLED' });
    });
});

// ─── Workspace feature settings ─────────────────────────

describe('workspace feature settings', () => {
    it('lists features, refuses stranding dependents, and cascades on request', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        const cookie = await cookieFor(owner);
        const url = `/api/v1/workspaces/${ws.id}/features`;

        const list = await request(app).get(url).set('Cookie', cookie);
        expect(list.status).toBe(200);
        expect(list.body.data.features.map((f: { key: string }) => f.key)).toContain('INVENTORY');

        const refused = await request(app)
            .patch(url).set('Cookie', cookie)
            .send({ changes: [{ featureKey: 'INVENTORY', enabled: false }] });
        expect(refused.status).toBe(400);
        expect(refused.body.code).toBe('FEATURE_HAS_ACTIVE_DEPENDENTS');
        // Item rentals is a module that needs Inventory; Stock transfers is
        // Inventory's own sub-feature and simply rests with it (Phase 7).
        expect(refused.body.details.dependents).toEqual(['INVENTORY.ITEM_RENTALS']);

        const cascaded = await request(app)
            .patch(url).set('Cookie', cookie)
            .send({ changes: [{ featureKey: 'INVENTORY', enabled: false }], cascadeDependents: true });
        expect(cascaded.status).toBe(200);
        expect(cascaded.body.data.resolvedFeatures.INVENTORY.enabled).toBe(false);
        expect(cascaded.body.data.resolvedFeatures['INVENTORY.STOCK_TRANSFERS']).toMatchObject({
            enabled: false,
            reason: 'PARENT_DISABLED',
            workspaceEnabled: true,
        });
        expect(
            await testPrisma.auditLog.count({ where: { workspaceId: ws.id, action: 'WORKSPACE_FEATURE_DISABLED' } }),
        ).toBe(2);

        const core = await request(app)
            .patch(url).set('Cookie', cookie)
            .send({ changes: [{ featureKey: 'CASHBOOKS', enabled: false }] });
        expect(core.body.code).toBe('FEATURE_CORE_LOCKED');

        const missing = await request(app)
            .patch(url).set('Cookie', cookie)
            .send({
                changes: [
                    { featureKey: 'PROJECTS_TASKS', enabled: false },
                    { featureKey: 'PROJECTS_TASKS.EXPENSE_CLAIMS', enabled: true },
                ],
            });
        expect(missing.status).toBe(400);
        expect(missing.body.code).toBe('FEATURE_DEPENDENCY_VIOLATION');

        // Receivables & payables is included by default: never switched off.
        const included = await request(app)
            .patch(url).set('Cookie', cookie)
            .send({ changes: [{ featureKey: 'OBLIGATIONS', enabled: false }, { featureKey: 'INVOICING', enabled: true }] });
        expect(included.status).toBe(403);
        expect(included.body.code).toBe('FEATURE_DEFAULT_LOCKED');
    });

    it('only a member who may update the workspace can change features', async () => {
        const owner = await createUser();
        const member = await createUser();
        const ws = await createWorkspace(owner.id);
        await addWorkspaceMember(ws.id, member.id, WorkspaceRole.MEMBER);
        const res = await request(app)
            .patch(`/api/v1/workspaces/${ws.id}/features`)
            .set('Cookie', await cookieFor(member))
            .send({ changes: [{ featureKey: 'TARGETS', enabled: false }] });
        expect(res.status).toBe(403);
    });

    it('serves the setup catalog without the hidden or core-only noise', async () => {
        const user = await createUser();
        const res = await request(app)
            .get('/api/v1/features/setup-catalog?workspaceType=BUSINESS')
            .set('Cookie', await cookieFor(user));
        expect(res.status).toBe(200);
        const keys = res.body.data.features.map((f: { key: string }) => f.key);
        expect(keys).toContain('INVENTORY');
        expect(keys).not.toContain('WORKFORCE_HR');
    });
});

// ─── The setup wizard ───────────────────────────────────

describe('POST /workspaces (wizard)', () => {
    const create = async (cookie: string, body: object) =>
        request(app).post('/api/v1/workspaces').set('Cookie', cookie)
            .send({ name: 'Acme Ltd', type: 'BUSINESS', defaultCurrency: 'UGX', ...body });

    it('creates the workspace with exactly the selected features and its quick setup, atomically', async () => {
        const user = await createUser();
        const cookie = await cookieFor(user);
        const res = await create(cookie, {
            timezone: 'Africa/Nairobi',
            selectedFeatures: ['OBLIGATIONS', 'INVOICING', 'INVENTORY'],
            quickSetup: { invoicing: { defaultTerms: 'Net 14' }, branding: { accentColor: '#112233' } },
        });
        expect(res.status).toBe(201);
        const id = res.body.data.id;
        expect(res.body.data.resolvedFeatures.INVENTORY.enabled).toBe(true);
        expect(res.body.data.resolvedFeatures['INVENTORY.STOCK_TRANSFERS'].enabled).toBe(true);
        // Included by default, selected or not.
        expect(res.body.data.resolvedFeatures.TARGETS).toMatchObject({ enabled: true, defaultLocked: true });
        expect(res.body.data.resolvedFeatures.ACCOUNTING.enabled).toBe(false);
        expect(res.body.data.resolvedFeatures.CASHBOOKS.enabled).toBe(true);

        const ws = await testPrisma.workspace.findUniqueOrThrow({ where: { id } });
        expect(ws.timezone).toBe('Africa/Nairobi');
        const settings = await testPrisma.invoiceSettings.findUnique({ where: { workspaceId: id } });
        expect(settings).not.toBeNull();
    });

    it('refuses quick setup for a module not selected, and creates nothing', async () => {
        const user = await createUser();
        const res = await create(await cookieFor(user), {
            selectedFeatures: ['OBLIGATIONS'],
            quickSetup: { invoicing: { defaultTerms: 'Net 14' } },
        });
        expect(res.status).toBe(400);
        expect(res.body.code).toBe('QUICK_SETUP_FEATURE_NOT_SELECTED');
        expect(await testPrisma.workspace.count({ where: { ownerId: user.id, type: 'BUSINESS' } })).toBe(0);
    });

    it('refuses a selection with an unmet dependency, and creates nothing', async () => {
        const user = await createUser();
        const res = await create(await cookieFor(user), { selectedFeatures: ['INVENTORY.ITEM_RENTALS'] });
        expect(res.status).toBe(400);
        expect(res.body.code).toBe('FEATURE_DEPENDENCY_VIOLATION');
        expect(await testPrisma.workspace.count({ where: { ownerId: user.id, type: 'BUSINESS' } })).toBe(0);
    });
});

// ─── Platform catalog administration ────────────────────

describe('platform feature catalog', () => {
    it('lists every feature with per-type counts', async () => {
        const admin = await superAdmin();
        const owner = await createUser();
        await createWorkspace(owner.id);
        const res = await request(app).get('/api/v1/platform/features').set('Cookie', admin.cookie);
        expect(res.status).toBe(200);
        expect(res.body.data).toHaveLength(FEATURE_KEYS.length);
        const inv = res.body.data.find((f: { key: string }) => f.key === 'INVENTORY');
        expect(inv.enabledWorkspaceCount.business).toBeGreaterThanOrEqual(1);
    });

    it('guards core features and requires a reason to roll back', async () => {
        const admin = await superAdmin();
        const patch = (key: string, body: object) =>
            request(app).patch(`/api/v1/platform/features/${key}`).set('Cookie', admin.cookie).send(body);

        expect((await patch('CASHBOOKS', { lifecycle: 'ROLLED_BACK', rollbackReason: 'x' })).body.code)
            .toBe('FEATURE_CORE_LOCKED');
        expect((await patch('TARGETS', { lifecycle: 'ROLLED_BACK' })).body.code).toBe('ROLLBACK_REASON_REQUIRED');
        expect((await patch('NOPE', { statusMessage: 'x' })).status).toBe(404);
    });

    it('rolls a feature back for everyone at once, warns about its children, and audits it', async () => {
        const admin = await superAdmin();
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        // Warm the resolver cache, so the rollback has to invalidate it.
        await resolver().getPlatformFeatures();

        const res = await request(app)
            .patch('/api/v1/platform/features/INVENTORY')
            .set('Cookie', admin.cookie)
            .send({ lifecycle: 'ROLLED_BACK', rollbackReason: 'stock bug', statusMessage: 'Back soon' });
        expect(res.status).toBe(200);
        expect(res.body.data.feature.unpublishedAt).toBeTruthy();
        expect(res.body.data.affectedChildren.map((c: { key: string }) => c.key)).toEqual([
            'INVENTORY.STOCK_TRANSFERS',
        ]);
        // Item rentals is a module of its own now, unavailable because it needs Inventory.
        expect(res.body.data.liveDependents.map((c: { key: string }) => c.key)).toEqual([
            'INVENTORY.ITEM_RENTALS',
        ]);
        expect(res.body.data.warning).toBe(
            'Unavailable with it: Stock transfers. Also unavailable while this is off (require it): Item rentals.',
        );

        const user = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/inventory/items`)
            .set('Cookie', await cookieFor(owner));
        expect(user.status).toBe(403);
        expect(user.body.details).toMatchObject({ reason: 'PLATFORM_ROLLED_BACK', statusMessage: 'Back soon' });

        expect(await testPrisma.auditLog.count({ where: { action: 'PLATFORM_FEATURE_ROLLED_BACK' } })).toBe(1);

        const republished = await request(app)
            .patch('/api/v1/platform/features/INVENTORY')
            .set('Cookie', admin.cookie)
            .send({ lifecycle: 'PUBLISHED' });
        expect(republished.body.data.feature.publishedAt).toBeTruthy();
        expect(republished.body.data.feature.rollbackReason).toBeNull();
        expect(await testPrisma.auditLog.count({ where: { action: 'PLATFORM_FEATURE_PUBLISHED' } })).toBe(1);
    });
});

// ─── Schedulers, portals, boot backfill ─────────────────

describe('background work and hydration', () => {
    it('schedulers skip workspaces with the module off', async () => {
        const a = await createUser();
        const on = await createWorkspace(a.id);
        const off = await createWorkspace(a.id);
        await setFeature(off.id, 'HOUSING', false);
        const kept = await keepWhereFeatureEnabled(
            'HOUSING',
            [{ workspaceId: on.id }, { workspaceId: off.id }],
            (r) => r.workspaceId,
        );
        expect(kept.map((r) => r.workspaceId)).toEqual([on.id]);

        // Targets is included by default: its jobs run even where an older
        // workspace saved it off.
        await setFeature(off.id, 'TARGETS', false);
        const targets = await keepWhereFeatureEnabled(
            'TARGETS',
            [{ workspaceId: on.id }, { workspaceId: off.id }],
            (r) => r.workspaceId,
        );
        expect(targets.map((r) => r.workspaceId)).toEqual([on.id, off.id]);
    });

    it('marks unpublished portals as previews for a verified superadmin only', async () => {
        await setLifecycle('HOUSING', 'BETA');
        const admin = await superAdmin();
        const me = await request(app).get('/api/v1/users/me').set('Cookie', admin.cookie);
        expect(me.body.data.portalsPreview).toMatchObject({ hasTenancies: 'BETA', hasWorkDocuments: 'HIDDEN' });

        const user = await createUser();
        const plain = await request(app).get('/api/v1/users/me').set('Cookie', await cookieFor(user, true));
        expect(plain.body.data.portalsPreview).toBeUndefined();
    });

    it('runs the boot backfill once per catalog fingerprint', async () => {
        await testPrisma.platformSetting.deleteMany({ where: { key: FEATURE_BACKFILL_MARKER_KEY } });
        const owner = await createUser();
        const ws = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        await createInventoryItem(ws.id);

        const first = await runBootFeatureBackfill(testPrisma);
        expect(first.ran).toBe(true);
        const row = await testPrisma.workspaceFeature.findUnique({
            where: { workspaceId_featureKey: { workspaceId: ws.id, featureKey: 'INVENTORY' } },
        });
        expect(row?.enabled).toBe(true);

        const second = await runBootFeatureBackfill(testPrisma);
        expect(second).toMatchObject({ ran: false, reason: 'UP_TO_DATE', fingerprint: catalogFingerprint() });

        expect((await runBootFeatureBackfill(testPrisma, { force: true })).ran).toBe(true);
    });
});

// ─── Review fixes ───────────────────────────────────────

describe('stock request send checks the sending workspace', () => {
    async function pendingRequest() {
        const buyer = await createUser();
        const vendor = await createUser();
        const buyerWs = await createWorkspace(buyer.id);
        const vendorWs = await createWorkspace(vendor.id);
        const wanted = await createInventoryItem(buyerWs.id);
        const stock = await createInventoryItem(vendorWs.id, { quantityOnHand: 10, averageCost: '50' });
        const transfer = await resolveService(StockTransfersService).createRequest(buyerWs.id, buyer.id, {
            itemId: wanted.id,
            quantity: 2,
            vendorEmail: vendor.email,
        } as never);
        const send = async () =>
            request(app)
                .post(`/api/v1/agreements/stock-requests/${transfer.id}/send`)
                .set('Cookie', await cookieFor(vendor))
                .set('Idempotency-Key', randomUUID())
                .send({ senderWorkspaceId: vendorWs.id, senderItemId: stock.id });
        return { vendorWs, send };
    }

    it('auto-unlocks stock transfers when the vendor owner has them off, and sends cleanly', async () => {
        const f = await pendingRequest();
        await setFeature(f.vendorWs.id, 'INVENTORY.STOCK_TRANSFERS', false);
        const sent = await f.send();
        expect(sent.status).toBe(200);
        expect(sent.body.data.status).toBe('SENT');
        expect(sent.body.data.autoUnlockedFeatures).toEqual(['INVENTORY.STOCK_TRANSFERS']);

        const row = await testPrisma.workspaceFeature.findUniqueOrThrow({
            where: {
                workspaceId_featureKey: {
                    workspaceId: f.vendorWs.id,
                    featureKey: 'INVENTORY.STOCK_TRANSFERS',
                },
            },
        });
        expect(row).toMatchObject({
            enabled: true,
            source: 'AUTO_UNLOCK',
            autoUnlockedReason: 'STOCK_TRANSFER_ACCEPTED',
        });
    });

    it('refuses while InChange has forced stock transfers, or the sender\'s whole inventory, off', async () => {
        const f = await pendingRequest();
        const force = (featureKey: string, adminOverride: 'FORCE_DISABLE' | 'NONE') =>
            testPrisma.workspaceFeature.update({
                where: { workspaceId_featureKey: { workspaceId: f.vendorWs.id, featureKey } },
                data: { adminOverride },
            });

        await force('INVENTORY.STOCK_TRANSFERS', 'FORCE_DISABLE');
        const child = await f.send();
        expect(child.status).toBe(403);
        expect(child.body.details).toMatchObject({
            feature: 'INVENTORY.STOCK_TRANSFERS',
            reason: 'ADMIN_FORCE_DISABLED',
        });

        // Forced off at the parent: the route's feature is reported with
        // PARENT_DISABLED, and the message names the parent that is off.
        await force('INVENTORY.STOCK_TRANSFERS', 'NONE');
        await force('INVENTORY', 'FORCE_DISABLE');
        const parent = await f.send();
        expect(parent.status).toBe(403);
        expect(parent.body.details).toMatchObject({
            feature: 'INVENTORY.STOCK_TRANSFERS',
            reason: 'PARENT_DISABLED',
        });
        expect(parent.body.message).toMatch(/Inventory/);
    });
});

describe('platform override on a workspace without a saved row', () => {
    it('lifting a FORCE_DISABLE restores the workspace-type default', async () => {
        const admin = await superAdmin();
        const owner = await createUser();
        const ws = await createWorkspace(owner.id, { features: 'PLATFORM_DEFAULTS' });
        await testPrisma.workspaceFeature.deleteMany({ where: { workspaceId: ws.id, featureKey: 'TARGETS' } });
        const override = (adminOverride: string) =>
            request(app)
                .patch(`/api/v1/platform/workspaces/${ws.id}/features`)
                .set('Cookie', admin.cookie)
                .send({ featureKey: 'TARGETS', adminOverride });
        const targets = async () =>
            request(app).get(`/api/v1/workspaces/${ws.id}/targets`).set('Cookie', await cookieFor(owner));

        expect((await override('FORCE_DISABLE')).status).toBe(200);
        const row = await testPrisma.workspaceFeature.findUniqueOrThrow({
            where: { workspaceId_featureKey: { workspaceId: ws.id, featureKey: 'TARGETS' } },
        });
        expect(row).toMatchObject({ enabled: true, adminOverride: 'FORCE_DISABLE', source: 'DEFAULT' });
        expect((await targets()).status).toBe(403);

        const lifted = await override('NONE');
        expect(lifted.body.data.resolvedForMembers.enabled).toBe(true);
        expect((await targets()).status).toBe(200);
    });
});

describe('wizard quick setup and premium invoice templates', () => {
    const dto = {
        name: 'Acme Ltd',
        type: 'BUSINESS',
        defaultCurrency: 'UGX',
        selectedFeatures: ['OBLIGATIONS', 'INVOICING'],
        quickSetup: { invoicing: { template: 'executive' } },
    };

    it('refuses a premium template to a free owner once subscriptions are live, creating nothing', async () => {
        const { config } = await import('../../config');
        const saved = { NODE_ENV: config.NODE_ENV, active: config.INVOICE_SUBSCRIPTIONS_ACTIVE };
        const user = await createUser();
        try {
            (config as { NODE_ENV: string }).NODE_ENV = 'production';
            (config as { INVOICE_SUBSCRIPTIONS_ACTIVE: boolean }).INVOICE_SUBSCRIPTIONS_ACTIVE = true;
            await expect(
                resolveService(WorkspacesService).createBusinessWorkspace(user.id, dto as never),
            ).rejects.toMatchObject({ statusCode: 403, code: 'PREMIUM_TEMPLATE_REQUIRED' });
        } finally {
            (config as { NODE_ENV: string }).NODE_ENV = saved.NODE_ENV;
            (config as { INVOICE_SUBSCRIPTIONS_ACTIVE: boolean }).INVOICE_SUBSCRIPTIONS_ACTIVE = saved.active;
        }
        expect(await testPrisma.workspace.count({ where: { ownerId: user.id, type: 'BUSINESS' } })).toBe(0);
    });

    it('allows it where the design gate is open (development and test)', async () => {
        const user = await createUser();
        const ws = await resolveService(WorkspacesService).createBusinessWorkspace(user.id, dto as never);
        const settings = await testPrisma.invoiceSettings.findUniqueOrThrow({ where: { workspaceId: ws.id } });
        expect(settings.template).toBe('executive');
    });
});

describe('superadmin preview continuity', () => {
    it('lets a verified superadmin price against a member card while Memberships is rolled back', async () => {
        const g = await buildGate();
        await setFeature(g.workspace.id, 'TICKETING.MEMBERSHIPS', true);
        await setLifecycle('TICKETING.MEMBERSHIPS', 'ROLLED_BACK');
        const quote = (userId: string) =>
            ticketing().quote(
                g.workspace.id,
                { sessionId: g.sessionId, lines: [{ ticketTypeId: g.adultTypeId, quantity: 1 }], memberNo: 'M-001' },
                userId,
            );

        await expect(quote(g.owner.id)).rejects.toMatchObject({ code: 'FEATURE_DISABLED' });

        await testPrisma.user.update({ where: { id: g.owner.id }, data: { isSuperAdmin: true } });
        await expect(quote(g.owner.id)).resolves.toBeTruthy();
    });

    it('lets a verified superadmin tenant raise an issue while Housing is rolled back', async () => {
        const landlord = await createUser();
        const tenant = await createUser();
        const ws = await createWorkspace(landlord.id);
        const property = await testPrisma.housingProperty.create({
            data: { workspaceId: ws.id, name: 'Sunrise', currency: 'UGX', defaultMonthlyRent: '100' },
        });
        const unit = await testPrisma.housingUnit.create({
            data: { workspaceId: ws.id, propertyId: property.id, name: 'A1', currency: 'UGX', monthlyRent: '100' },
        });
        const tenancy = await testPrisma.housingTenancy.create({
            data: {
                workspaceId: ws.id,
                unitId: unit.id,
                tenantName: 'Tenant',
                tenantUserId: tenant.id,
                invitationStatus: 'ACCEPTED',
                startDate: new Date('2026-01-01'),
                monthlyRent: '100',
                dueDay: 1,
                currency: 'UGX',
                createdById: landlord.id,
            },
        });
        await setLifecycle('HOUSING', 'ROLLED_BACK');
        const raise = () =>
            resolveService(RentalIssuesService).create(tenant.id, {
                tenancyId: tenancy.id,
                title: 'Leaking tap',
                description: 'The kitchen tap leaks',
                kind: 'MAINTENANCE',
            } as never);

        await expect(raise()).rejects.toMatchObject({ code: 'FEATURE_DISABLED' });

        await testPrisma.user.update({ where: { id: tenant.id }, data: { isSuperAdmin: true } });
        await expect(raise()).resolves.toBeTruthy();
    });

    it('reports the strongest withdrawal across a portal\'s chain', async () => {
        await setLifecycle('INVENTORY.ITEM_RENTALS', 'BETA');
        await setLifecycle('INVENTORY', 'ROLLED_BACK');
        const admin = await superAdmin();
        const me = await request(app).get('/api/v1/users/me').set('Cookie', admin.cookie);
        expect(me.body.data.portalsPreview).toMatchObject({
            activeOrPendingBorrowedRentals: 'ROLLED_BACK',
            pendingStockRequests: 'ROLLED_BACK',
        });
    });
});

describe('ledger reports aging exemption', () => {
    it('serves /aging/ with a trailing slash under Obligations alone', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        await setFeature(ws.id, 'ACCOUNTING', false);
        const cookie = await cookieFor(owner);
        for (const path of ['aging', 'aging/']) {
            const res = await request(app).get(`/api/v1/workspaces/${ws.id}/ledger-reports/${path}`).set('Cookie', cookie);
            expect(res.body.code).not.toBe('FEATURE_DISABLED');
        }
        const statements = await request(app)
            .get(`/api/v1/workspaces/${ws.id}/ledger-reports/trial-balance`)
            .set('Cookie', cookie);
        expect(statements.body.code).toBe('FEATURE_DISABLED');
    });
});
