/**
 * Dynamic feature control, Phase 6 — Auto-unlocking, RBAC guardrails,
 * transaction rollback atomicity, counterparty portals, and ledger integrity
 * against real Postgres.
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { CashbookRole, Prisma, WorkspaceRole, WorkspaceType } from '@prisma/client';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import {
    addWorkspaceMember,
    createAccount,
    createCashbook,
    createInventoryItem,
    createUser,
    createWorkspace,
    isoDate,
} from '../factories';
import { type FeatureKeyId } from '../../core/features/feature-catalog';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { LedgerIntegrityService } from '../../core/ledger/integrity.service';
import {
    ensureCashbookLedgerAccount,
    ensureWalletLedgerAccount,
    provisionWorkspaceAccounting,
} from '../../core/ledger/coa.seed';
import { EntriesService } from '../../modules/entries/entries.service';
import { InvoicingService } from '../../modules/invoicing/invoicing.service';
import { InventoryService } from '../../modules/inventory/inventory.service';
import { PeerLinksService } from '../../modules/peer-links/peer-links.service';
import { StockTransfersService } from '../../modules/inventory/stock-transfers.service';
import { WorkspacesService } from '../../modules/workspaces/workspaces.service';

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

async function setFeature(
    workspaceId: string,
    key: FeatureKeyId,
    enabled: boolean,
    adminOverride: 'NONE' | 'FORCE_ENABLE' | 'FORCE_DISABLE' = 'NONE',
) {
    await testPrisma.workspaceFeature.upsert({
        where: { workspaceId_featureKey: { workspaceId, featureKey: key } },
        create: { workspaceId, featureKey: key, enabled, source: 'USER_TOGGLE', adminOverride },
        update: { enabled, adminOverride },
    });
}

async function setLifecycle(
    key: FeatureKeyId,
    lifecycle: 'HIDDEN' | 'ROLLED_BACK' | 'PUBLISHED' | 'BETA' | 'COMING_SOON',
) {
    await testPrisma.platformFeature.update({ where: { key }, data: { lifecycle } });
    resolver().invalidatePlatformFeatureCache();
}

async function createLedgeredWorkspace(
    ownerId: string,
    opts: { type?: WorkspaceType; features?: 'ALL' | 'PLATFORM_DEFAULTS' } = {},
) {
    let workspace = await createWorkspace(ownerId, {
        features: opts.features ?? 'ALL',
    });
    if (opts.type === WorkspaceType.PERSONAL) {
        workspace = await testPrisma.workspace.update({
            where: { id: workspace.id },
            data: { type: WorkspaceType.PERSONAL },
        });
    }
    await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
        await provisionWorkspaceAccounting(tx, workspace.id, 'UGX');
    });
    const cashbook = await createCashbook(workspace.id, ownerId, { currency: 'UGX' });
    await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
        await ensureCashbookLedgerAccount(tx, {
            id: cashbook.id,
            workspaceId: workspace.id,
            name: cashbook.name,
            currency: 'UGX',
        });
    });
    const wallet = await createAccount(workspace.id, { name: 'Main Cash', balance: '10000' });
    await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
        const full = await tx.account.findUniqueOrThrow({
            where: { id: wallet.id },
            include: { accountType: true },
        });
        await ensureWalletLedgerAccount(tx, full, full.accountType.classification);
    });
    return { workspace, cashbook, wallet };
}

describe('Phase 6 — Peer-Link auto-unlock', () => {
    it('auto-unlocks OBLIGATIONS + OBLIGATIONS.PEER_LINKS for a personal owner and audits it', async () => {
        const lender = await createUser();
        const borrower = await createUser();
        const lenderSetup = await createLedgeredWorkspace(lender.id);
        const borrowerSetup = await createLedgeredWorkspace(borrower.id, {
            type: WorkspaceType.PERSONAL,
        });

        await setFeature(borrowerSetup.workspace.id, 'OBLIGATIONS', false);
        await setFeature(borrowerSetup.workspace.id, 'OBLIGATIONS.PEER_LINKS', false);

        const link = await resolveService(PeerLinksService).createPeerLink(
            lenderSetup.cashbook.id,
            lender.id,
            {
                direction: 'LENDING',
                counterpartyEmail: borrower.email,
                title: 'Short-term loan',
                totalAmount: '5000',
            } as never,
        );

        const borrowerCookie = await cookieFor(borrower);

        // Counterparty portal surfaces the pending peer link even while OBLIGATIONS is off.
        const me = await request(app).get('/api/v1/users/me').set('Cookie', borrowerCookie);
        expect(me.status).toBe(200);
        expect(me.body.data.portals.pendingPeerLinks).toBe(1);

        // Acceptable cashbooks report the exact keys that will auto-unlock.
        const books = await request(app)
            .get(`/api/v1/peer-links/${link.id}/acceptable-cashbooks`)
            .set('Cookie', borrowerCookie);
        expect(books.status).toBe(200);
        expect(books.body.data.data[0]).toMatchObject({
            id: borrowerSetup.cashbook.id,
            willAutoUnlockFeatures: ['OBLIGATIONS', 'OBLIGATIONS.PEER_LINKS'],
        });

        // Accepting atomically enables BOTH features and records the audit trail.
        const accepted = await request(app)
            .post(`/api/v1/peer-links/${link.id}/accept`)
            .set('Cookie', borrowerCookie)
            .set('Idempotency-Key', randomUUID())
            .send({ cashbookId: borrowerSetup.cashbook.id });
        expect(accepted.status).toBe(200);
        expect(accepted.body.data.status).toBe('ACCEPTED');
        expect(accepted.body.data.autoUnlockedFeatures).toEqual([
            'OBLIGATIONS',
            'OBLIGATIONS.PEER_LINKS',
        ]);

        const rows = await testPrisma.workspaceFeature.findMany({
            where: {
                workspaceId: borrowerSetup.workspace.id,
                featureKey: { in: ['OBLIGATIONS', 'OBLIGATIONS.PEER_LINKS'] },
            },
        });
        expect(rows).toHaveLength(2);
        for (const r of rows) {
            expect(r).toMatchObject({
                enabled: true,
                source: 'AUTO_UNLOCK',
                autoUnlockedReason: 'PEER_LINK_ACCEPTED',
            });
        }

        const audit = await testPrisma.auditLog.findFirst({
            where: {
                workspaceId: borrowerSetup.workspace.id,
                action: 'WORKSPACE_FEATURE_AUTO_UNLOCKED',
            },
        });
        expect(audit?.details).toMatchObject({
            featureKey: 'OBLIGATIONS.PEER_LINKS',
            unlockedKeys: ['OBLIGATIONS', 'OBLIGATIONS.PEER_LINKS'],
            reason: 'PEER_LINK_ACCEPTED',
            triggerResourceId: link.id,
        });
    });

    it('refuses privilege escalation when a non-admin business staff member tries to auto-unlock', async () => {
        const lender = await createUser();
        const bizOwner = await createUser();
        const accountant = await createUser();
        const lenderSetup = await createLedgeredWorkspace(lender.id);
        const bizSetup = await createLedgeredWorkspace(bizOwner.id, {
            type: WorkspaceType.BUSINESS,
        });
        await addWorkspaceMember(bizSetup.workspace.id, accountant.id, WorkspaceRole.ACCOUNTANT);
        await testPrisma.cashbookMember.create({
            data: {
                cashbookId: bizSetup.cashbook.id,
                userId: accountant.id,
                role: CashbookRole.BOOK_ADMIN,
            },
        });

        await setFeature(bizSetup.workspace.id, 'OBLIGATIONS', false);
        await setFeature(bizSetup.workspace.id, 'OBLIGATIONS.PEER_LINKS', false);

        const link = await resolveService(PeerLinksService).createPeerLink(
            lenderSetup.cashbook.id,
            lender.id,
            {
                direction: 'LENDING',
                counterpartyEmail: accountant.email,
                title: 'Vendor advance',
                totalAmount: '3000',
            } as never,
        );

        const cookie = await cookieFor(accountant);

        const books = await request(app)
            .get(`/api/v1/peer-links/${link.id}/acceptable-cashbooks`)
            .set('Cookie', cookie);
        expect(books.status).toBe(200);
        expect(books.body.data.data[0]).toMatchObject({
            id: bizSetup.cashbook.id,
            willAutoUnlockFeatures: [],
            autoUnlockBlockedReason: 'WORKSPACE_ADMIN_REQUIRED',
        });

        const res = await request(app)
            .post(`/api/v1/peer-links/${link.id}/accept`)
            .set('Cookie', cookie)
            .set('Idempotency-Key', randomUUID())
            .send({ cashbookId: bizSetup.cashbook.id });
        expect(res.status).toBe(403);
        expect(res.body.code).toBe('FEATURE_DISABLED');
        expect(res.body.message).toMatch(/workspace owner or admin/i);

        // Features remain OFF and no audit row was written.
        const row = await testPrisma.workspaceFeature.findUniqueOrThrow({
            where: {
                workspaceId_featureKey: {
                    workspaceId: bizSetup.workspace.id,
                    featureKey: 'OBLIGATIONS',
                },
            },
        });
        expect(row.enabled).toBe(false);
        expect(
            await testPrisma.auditLog.count({ where: { action: 'WORKSPACE_FEATURE_AUTO_UNLOCKED' } }),
        ).toBe(0);
    });

    it('never bypasses FORCE_DISABLE or PLATFORM_ROLLED_BACK', async () => {
        const lender = await createUser();
        const borrower = await createUser();
        const lenderSetup = await createLedgeredWorkspace(lender.id);
        const borrowerSetup = await createLedgeredWorkspace(borrower.id, {
            type: WorkspaceType.PERSONAL,
        });

        const link = await resolveService(PeerLinksService).createPeerLink(
            lenderSetup.cashbook.id,
            lender.id,
            {
                direction: 'LENDING',
                counterpartyEmail: borrower.email,
                title: 'Guarded loan',
                totalAmount: '1000',
            } as never,
        );

        const cookie = await cookieFor(borrower);

        // FORCE_DISABLE on parent OBLIGATIONS refuses auto-unlock.
        await setFeature(borrowerSetup.workspace.id, 'OBLIGATIONS', false, 'FORCE_DISABLE');
        const forced = await request(app)
            .post(`/api/v1/peer-links/${link.id}/accept`)
            .set('Cookie', cookie)
            .set('Idempotency-Key', randomUUID())
            .send({ cashbookId: borrowerSetup.cashbook.id });
        expect(forced.status).toBe(403);
        expect(forced.body.code).toBe('FEATURE_DISABLED');

        // ROLLED_BACK blocks even after lifting FORCE_DISABLE.
        await setFeature(borrowerSetup.workspace.id, 'OBLIGATIONS', false, 'NONE');
        await setLifecycle('OBLIGATIONS.PEER_LINKS', 'ROLLED_BACK');
        const rolledBack = await request(app)
            .post(`/api/v1/peer-links/${link.id}/accept`)
            .set('Cookie', cookie)
            .set('Idempotency-Key', randomUUID())
            .send({ cashbookId: borrowerSetup.cashbook.id });
        expect(rolledBack.status).toBe(403);
        expect(rolledBack.body.details).toMatchObject({ reason: 'PLATFORM_ROLLED_BACK' });
    });
});

describe('Phase 6 — Shared-Entry auto-unlock & transaction rollback atomicity', () => {
    async function createPendingSharedEntry() {
        const sender = await createUser();
        const recipient = await createUser();
        const senderSetup = await createLedgeredWorkspace(sender.id);
        const recipientSetup = await createLedgeredWorkspace(recipient.id, {
            type: WorkspaceType.PERSONAL,
        });

        // Link sender's contact to recipient so syncSharedEntry delivers an offer.
        const contact = await testPrisma.contact.create({
            data: {
                workspaceId: senderSetup.workspace.id,
                name: 'Recipient User',
                type: 'VENDOR',
                userId: recipient.id,
                email: recipient.email,
            },
        });
        await resolveService(EntriesService).createEntry(
            senderSetup.cashbook.id,
            sender.id,
            {
                type: 'EXPENSE',
                amount: '2500',
                description: 'Shared supplies payment',
                entryDate: isoDate(),
                accountId: senderSetup.wallet.id,
                contactId: contact.id,
            } as never,
        );
        const shared = await testPrisma.sharedEntry.findFirstOrThrow({
            where: { recipientUserId: recipient.id },
        });
        return { sender, recipient, senderSetup, recipientSetup, shared };
    }

    it('enriches destinations, auto-unlocks CASHBOOKS.SHARED_ENTRIES on accept, and rolls back cleanly on 409', async () => {
        const f = await createPendingSharedEntry();
        await setFeature(f.recipientSetup.workspace.id, 'CASHBOOKS.SHARED_ENTRIES', false);
        const cookie = await cookieFor(f.recipient);

        // Destinations include pre-confirmation metadata.
        const dests = await request(app)
            .get(`/api/v1/shared-entries/${f.shared.id}/destinations`)
            .set('Cookie', cookie);
        expect(dests.status).toBe(200);
        expect(dests.body.data[0]).toMatchObject({
            id: f.recipientSetup.cashbook.id,
            willAutoUnlockFeatures: ['CASHBOOKS.SHARED_ENTRIES'],
        });

        // Stale expectedVersion fails (409) and leaves the feature OFF (atomic rollback).
        const stale = await request(app)
            .post(`/api/v1/shared-entries/${f.shared.id}/accept`)
            .set('Cookie', cookie)
            .set('Idempotency-Key', randomUUID())
            .send({
                cashbookId: f.recipientSetup.cashbook.id,
                accountId: f.recipientSetup.wallet.id,
                expectedVersion: f.shared.sourceVersion + 99,
            });
        expect(stale.status).toBe(409);
        const stillOff = await testPrisma.workspaceFeature.findUniqueOrThrow({
            where: {
                workspaceId_featureKey: {
                    workspaceId: f.recipientSetup.workspace.id,
                    featureKey: 'CASHBOOKS.SHARED_ENTRIES',
                },
            },
        });
        expect(stillOff.enabled).toBe(false);

        // Valid accept auto-unlocks and audits.
        const ok = await request(app)
            .post(`/api/v1/shared-entries/${f.shared.id}/accept`)
            .set('Cookie', cookie)
            .set('Idempotency-Key', randomUUID())
            .send({
                cashbookId: f.recipientSetup.cashbook.id,
                accountId: f.recipientSetup.wallet.id,
                expectedVersion: f.shared.sourceVersion,
            });
        expect(ok.status).toBe(200);
        expect(ok.body.data.autoUnlockedFeatures).toEqual(['CASHBOOKS.SHARED_ENTRIES']);

        const row = await testPrisma.workspaceFeature.findUniqueOrThrow({
            where: {
                workspaceId_featureKey: {
                    workspaceId: f.recipientSetup.workspace.id,
                    featureKey: 'CASHBOOKS.SHARED_ENTRIES',
                },
            },
        });
        expect(row).toMatchObject({
            enabled: true,
            source: 'AUTO_UNLOCK',
            autoUnlockedReason: 'SHARED_ENTRY_ACCEPTED',
        });
    });

    it('blocks non-admin business staff and FORCE_DISABLE destinations', async () => {
        const f = await createPendingSharedEntry();
        const bizOwner = await createUser();
        const bizSetup = await createLedgeredWorkspace(bizOwner.id, {
            type: WorkspaceType.BUSINESS,
        });
        await addWorkspaceMember(bizSetup.workspace.id, f.recipient.id, WorkspaceRole.MEMBER);
        await testPrisma.cashbookMember.create({
            data: {
                cashbookId: bizSetup.cashbook.id,
                userId: f.recipient.id,
                role: CashbookRole.DATA_OPERATOR,
            },
        });
        await setFeature(bizSetup.workspace.id, 'CASHBOOKS.SHARED_ENTRIES', false);
        await setFeature(
            f.recipientSetup.workspace.id,
            'CASHBOOKS.SHARED_ENTRIES',
            false,
            'FORCE_DISABLE',
        );

        const cookie = await cookieFor(f.recipient);
        const dests = await request(app)
            .get(`/api/v1/shared-entries/${f.shared.id}/destinations`)
            .set('Cookie', cookie);
        expect(dests.status).toBe(200);

        const personalDest = dests.body.data.find(
            (d: { workspaceId: string }) => d.workspaceId === f.recipientSetup.workspace.id,
        );
        const bizDest = dests.body.data.find(
            (d: { workspaceId: string }) => d.workspaceId === bizSetup.workspace.id,
        );
        expect(personalDest.autoUnlockBlockedReason).toBe('ADMIN_FORCE_DISABLED');
        expect(bizDest.autoUnlockBlockedReason).toBe('WORKSPACE_ADMIN_REQUIRED');

        const staffAttempt = await request(app)
            .post(`/api/v1/shared-entries/${f.shared.id}/accept`)
            .set('Cookie', cookie)
            .set('Idempotency-Key', randomUUID())
            .send({
                cashbookId: bizSetup.cashbook.id,
                accountId: bizSetup.wallet.id,
                expectedVersion: f.shared.sourceVersion,
            });
        expect(staffAttempt.status).toBe(403);
        expect(staffAttempt.body.code).toBe('FEATURE_DISABLED');
    });
});

describe('Phase 6 — Stock Transfer auto-unlock & mid-transit receipt safety', () => {
    it('auto-unlocks INVENTORY + INVENTORY.STOCK_TRANSFERS on send and allows receive even when buyer turns INVENTORY off', async () => {
        const buyer = await createUser();
        const vendor = await createUser();
        const buyerWs = await createWorkspace(buyer.id);
        const vendorWs = await createWorkspace(vendor.id);
        const wanted = await createInventoryItem(buyerWs.id);
        const stock = await createInventoryItem(vendorWs.id, { quantityOnHand: 10, averageCost: '50' });

        const transfer = await resolveService(StockTransfersService).createRequest(buyerWs.id, buyer.id, {
            itemId: wanted.id,
            quantity: 3,
            vendorEmail: vendor.email,
        } as never);

        await setFeature(vendorWs.id, 'INVENTORY', false);
        await setFeature(vendorWs.id, 'INVENTORY.STOCK_TRANSFERS', false);

        const vendorCookie = await cookieFor(vendor);
        const sendOpts = await request(app)
            .get(`/api/v1/agreements/stock-requests/${transfer.id}/send-options`)
            .set('Cookie', vendorCookie);
        expect(sendOpts.status).toBe(200);
        expect(sendOpts.body.data.workspaces[0]).toMatchObject({
            id: vendorWs.id,
            type: 'BUSINESS',
            willAutoUnlockFeatures: ['INVENTORY', 'INVENTORY.STOCK_TRANSFERS'],
        });

        const sent = await request(app)
            .post(`/api/v1/agreements/stock-requests/${transfer.id}/send`)
            .set('Cookie', vendorCookie)
            .set('Idempotency-Key', randomUUID())
            .send({ senderWorkspaceId: vendorWs.id, senderItemId: stock.id });
        expect(sent.status).toBe(200);
        expect(sent.body.data.status).toBe('SENT');
        expect(sent.body.data.autoUnlockedFeatures).toEqual([
            'INVENTORY',
            'INVENTORY.STOCK_TRANSFERS',
        ]);

        // Buyer disables INVENTORY while goods are mid-transit; receive stays global-only.
        await setFeature(buyerWs.id, 'INVENTORY', false);
        await setFeature(buyerWs.id, 'INVENTORY.STOCK_TRANSFERS', false);

        const received = await request(app)
            .post(`/api/v1/agreements/stock-requests/${transfer.id}/receive`)
            .set('Cookie', await cookieFor(buyer))
            .set('Idempotency-Key', randomUUID())
            .send({});
        expect(received.status).toBe(200);
        expect(received.body.data.status).toBe('COMPLETED');
    });

    it('rolls back auto-unlock atomically when stock send fails (both INSUFFICIENT_STOCK and mid-tx processStockOut failure)', async () => {
        const buyer = await createUser();
        const vendor = await createUser();
        const buyerWs = await createWorkspace(buyer.id);
        const vendorWs = await createWorkspace(vendor.id);
        const wanted = await createInventoryItem(buyerWs.id);
        const lowStock = await createInventoryItem(vendorWs.id, { quantityOnHand: 1, averageCost: '50' });
        const enoughStock = await createInventoryItem(vendorWs.id, { quantityOnHand: 10, averageCost: '50' });

        const transfer = await resolveService(StockTransfersService).createRequest(buyerWs.id, buyer.id, {
            itemId: wanted.id,
            quantity: 5,
            vendorEmail: vendor.email,
        } as never);

        await setFeature(vendorWs.id, 'INVENTORY', false);
        await setFeature(vendorWs.id, 'INVENTORY.STOCK_TRANSFERS', false);

        const vendorCookie = await cookieFor(vendor);

        // 1) Insufficient stock refuses with 400 and leaves both features OFF.
        const insufficient = await request(app)
            .post(`/api/v1/agreements/stock-requests/${transfer.id}/send`)
            .set('Cookie', vendorCookie)
            .set('Idempotency-Key', randomUUID())
            .send({ senderWorkspaceId: vendorWs.id, senderItemId: lowStock.id });
        expect(insufficient.status).toBe(400);
        expect(insufficient.body.code).toBe('INSUFFICIENT_STOCK');

        // 2) Failure AFTER ensureOrAutoUnlockFeature has executed inside the transaction
        //    (simulated inside InventoryService.processStockOut) rolls back BOTH the
        //    workspace_features upserts and the WORKSPACE_FEATURE_AUTO_UNLOCKED audit log.
        const spy = vi
            .spyOn(resolveService(InventoryService), 'processStockOut')
            .mockRejectedValueOnce(new Error('Simulated mid-transaction stock-out failure'));
        try {
            const failed = await request(app)
                .post(`/api/v1/agreements/stock-requests/${transfer.id}/send`)
                .set('Cookie', vendorCookie)
                .set('Idempotency-Key', randomUUID())
                .send({ senderWorkspaceId: vendorWs.id, senderItemId: enoughStock.id });
            expect(failed.status).toBe(500);
        } finally {
            spy.mockRestore();
        }

        const rows = await testPrisma.workspaceFeature.findMany({
            where: {
                workspaceId: vendorWs.id,
                featureKey: { in: ['INVENTORY', 'INVENTORY.STOCK_TRANSFERS'] },
            },
        });
        expect(rows).toHaveLength(2);
        for (const r of rows) {
            expect(r.enabled).toBe(false);
        }
        expect(
            await testPrisma.auditLog.count({
                where: { workspaceId: vendorWs.id, action: 'WORKSPACE_FEATURE_AUTO_UNLOCKED' },
            }),
        ).toBe(0);
    });
});

describe('Phase 6 — Counterparty portal isolation & ledger integrity', () => {
    it('surfaces My Tenancies portal for tenant without enabling Landlord HOUSING on tenant personal workspace', async () => {
        const landlord = await createUser();
        const tenant = await createUser();
        const landlordWs = await createWorkspace(landlord.id);
        const tenantPersonal = await testPrisma.workspace.create({
            data: {
                name: 'Tenant Personal',
                type: WorkspaceType.PERSONAL,
                ownerId: tenant.id,
                defaultCurrency: 'UGX',
            },
        });

        const property = await testPrisma.housingProperty.create({
            data: { workspaceId: landlordWs.id, name: 'Palm Heights', currency: 'UGX', defaultMonthlyRent: '500' },
        });
        const unit = await testPrisma.housingUnit.create({
            data: { workspaceId: landlordWs.id, propertyId: property.id, name: 'Unit 2B', currency: 'UGX', monthlyRent: '500' },
        });
        const tenancy = await testPrisma.housingTenancy.create({
            data: {
                workspaceId: landlordWs.id,
                unitId: unit.id,
                tenantName: 'Tenant User',
                tenantUserId: tenant.id,
                invitationStatus: 'PENDING',
                startDate: new Date('2026-01-01'),
                monthlyRent: '500',
                dueDay: 1,
                currency: 'UGX',
                createdById: landlord.id,
            },
        });

        const tenantCookie = await cookieFor(tenant);

        // Tenant portal flags hasTenancies === true while personal HOUSING stays OFF.
        const [me, wsList] = await Promise.all([
            request(app).get('/api/v1/users/me').set('Cookie', tenantCookie),
            request(app).get('/api/v1/workspaces').set('Cookie', tenantCookie),
        ]);
        expect(me.body.data.portals.hasTenancies).toBe(true);
        const allWorkspaces = [
            ...(wsList.body.data.owned ?? []),
            ...(wsList.body.data.member ?? []),
        ];
        const personalRes = allWorkspaces.find((w: { id: string }) => w.id === tenantPersonal.id);
        expect(personalRes.resolvedFeatures.HOUSING.enabled).toBe(false);

        // Tenant portal routes work cleanly…
        const tenanciesRes = await request(app)
            .get('/api/v1/housing/tenancies')
            .set('Cookie', tenantCookie);
        expect(tenanciesRes.status).toBe(200);
        expect(tenanciesRes.body.data.data).toEqual(
            expect.arrayContaining([expect.objectContaining({ id: tenancy.id })]),
        );

        // …while landlord management routes on tenant's personal workspace stay blocked.
        const landlordRes = await request(app)
            .get(`/api/v1/workspaces/${tenantPersonal.id}/housing/properties`)
            .set('Cookie', tenantCookie);
        expect(landlordRes.status).toBe(403);
        expect(landlordRes.body.details).toMatchObject({
            feature: 'HOUSING',
            reason: 'WORKSPACE_DISABLED',
        });

        // Ledger integrity stays 0 findings across the landlord workspace too.
        await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
            await provisionWorkspaceAccounting(tx, landlordWs.id, 'UGX');
        });
        const report = await resolveService(LedgerIntegrityService).verifyWorkspace(landlordWs.id);
        expect(report.findings).toHaveLength(0);
    });

    it('provisions default ticketing desk cleanly when gateCashbookName/revenueCategoryName are omitted on direct service call', async () => {
        const owner = await createUser();
        const ws = await resolveService(WorkspacesService).createBusinessWorkspace(owner.id, {
            name: 'Default Gate Venue',
            type: 'BUSINESS',
            defaultCurrency: 'UGX',
            selectedFeatures: ['OBLIGATIONS', 'TICKETING'],
            quickSetup: {
                ticketing: { provisionDefaultDesk: true },
            },
        } as never);

        const settings = await testPrisma.ticketSettings.findUniqueOrThrow({
            where: { workspaceId: ws.id },
            include: { cashbook: true, revenueCategory: true },
        });
        expect(settings.isConfigured).toBe(true);
        expect(settings.cashbook?.name).toBe('Gate / Tickets');
        expect(settings.revenueCategory?.name).toBe('Ticket Sales');
    });
});

describe('Phase 6 re-review — hard dependency cascade (M1) & platform notice lifecycle (m1, m2)', () => {
    it('blocks invoice create, invoice send, and expense claims when OBLIGATIONS is force-disabled', async () => {
        const owner = await createUser();
        const setup = await createLedgeredWorkspace(owner.id);
        const customer = await testPrisma.contact.create({
            data: { workspaceId: setup.workspace.id, name: 'Acme Client', type: 'CUSTOMER' },
        });
        // Create a draft invoice while everything is enabled.
        const draft = await resolveService(InvoicingService).createInvoice(
            setup.workspace.id,
            owner.id,
            {
                customerId: customer.id,
                cashbookId: setup.cashbook.id,
                currency: 'UGX',
                issueDate: isoDate(),
                dueDate: new Date(Date.now() + 7 * 86_400_000).toISOString(),
                items: [{ name: 'Design', lineType: 'SALE', quantity: '1', unitPrice: '50000' }],
            } as never,
        );

        // Superadmin force-disables OBLIGATIONS while INVOICING and EXPENSE_CLAIMS stay saved ON.
        await setFeature(setup.workspace.id, 'OBLIGATIONS', true, 'FORCE_DISABLE');
        const cookie = await cookieFor(owner);

        // Sending the draft invoice MUST be blocked with 403 and create ZERO obligations.
        const sendRes = await request(app)
            .post(`/api/v1/workspaces/${setup.workspace.id}/invoices/${draft!.id}/send`)
            .set('Cookie', cookie)
            .send({});
        expect(sendRes.status).toBe(403);
        expect(sendRes.body.code).toBe('FEATURE_DISABLED');
        expect(sendRes.body.details).toMatchObject({
            feature: 'INVOICING',
            reason: 'DEPENDENCY_DISABLED',
        });
        expect(sendRes.body.message).toMatch(/Receivables & payables/);
        expect(
            await testPrisma.cashbookObligation.count({
                where: { cashbookId: setup.cashbook.id },
            }),
        ).toBe(0);

        // Creating a new invoice and reading expense claims are also blocked.
        const createRes = await request(app)
            .post(`/api/v1/workspaces/${setup.workspace.id}/invoices`)
            .set('Cookie', cookie)
            .send({});
        expect(createRes.status).toBe(403);
        expect(createRes.body.details).toMatchObject({
            feature: 'INVOICING',
            reason: 'DEPENDENCY_DISABLED',
        });

        const claimsRes = await request(app)
            .get(`/api/v1/workspaces/${setup.workspace.id}/expense-claims`)
            .set('Cookie', cookie);
        expect(claimsRes.status).toBe(403);
        expect(claimsRes.body.details).toMatchObject({
            feature: 'PROJECTS_TASKS.EXPENSE_CLAIMS',
            reason: 'DEPENDENCY_DISABLED',
        });
    });

    it('uses human-readable labels in rollback warnings, cascades INVOICING off, and clears stale statusMessage on re-publish', async () => {
        const admin = await createUser();
        await testPrisma.user.update({ where: { id: admin.id }, data: { isSuperAdmin: true } });
        const adminCookie = await cookieFor(admin, true);

        const owner = await createUser();
        const setup = await createLedgeredWorkspace(owner.id);
        const ownerCookie = await cookieFor(owner);

        const rollback = await request(app)
            .patch('/api/v1/platform/features/OBLIGATIONS')
            .set('Cookie', adminCookie)
            .send({
                lifecycle: 'ROLLED_BACK',
                rollbackReason: 'Emergency ledger check',
                statusMessage: 'Receivables paused briefly',
            });
        expect(rollback.status).toBe(200);
        // Human-readable labels, NOT raw enum-like keys (m2).
        expect(rollback.body.data.warning).toContain('Peer loans');
        expect(rollback.body.data.warning).toContain('Invoicing');
        expect(rollback.body.data.warning).not.toContain('OBLIGATIONS.PEER_LINKS');
        expect(rollback.body.data.warning).not.toContain('INVOICING');

        // Invoicing is immediately blocked by OBLIGATIONS rollback.
        const invList = await request(app)
            .get(`/api/v1/workspaces/${setup.workspace.id}/invoices`)
            .set('Cookie', ownerCookie);
        expect(invList.status).toBe(403);
        expect(invList.body.details).toMatchObject({
            feature: 'INVOICING',
            reason: 'DEPENDENCY_DISABLED',
        });

        // Re-publishing without a new statusMessage clears the old rollback notice (m1).
        const republish = await request(app)
            .patch('/api/v1/platform/features/OBLIGATIONS')
            .set('Cookie', adminCookie)
            .send({ lifecycle: 'PUBLISHED' });
        expect(republish.status).toBe(200);
        expect(republish.body.data.feature.statusMessage).toBeNull();
        expect(republish.body.data.feature.rollbackReason).toBeNull();
    });
});
