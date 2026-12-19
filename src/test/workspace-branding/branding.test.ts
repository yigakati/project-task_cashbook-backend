/**
 * Core workspace branding — /workspaces/:workspaceId/branding.
 *
 * Phase 0 of dynamic feature control moved the logo and accent colour out from
 * behind invoicing permissions so payment receipts stay brandable when a
 * workspace does not invoice. The data did NOT move: it is still the
 * InvoiceSettings row, so these tests also pin the things that must not
 * change — the public /invoice-logos URL, the storage bytes charged, and what
 * a receipt prints.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import sharp from 'sharp';
import { Prisma, WorkspaceRole } from '@prisma/client';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import {
    addWorkspaceMember,
    createAccount,
    createCashbook,
    createUser,
    createWorkspace,
} from '../factories';
import { StorageService } from '../../modules/files/storage.service';
import { InvoicingService } from '../../modules/invoicing/invoicing.service';
import { EntriesService } from '../../modules/entries/entries.service';
import { LOGO_PREFIX, invoiceLogoUrl } from '../../modules/invoicing/invoice-logo';
import { getStorageUsedBytes } from '../../modules/storage/storage-quota.service';
import {
    WORKSPACE_PERMISSION_MATRIX,
    WorkspacePermission,
} from '../../core/types/workspace-permissions';
import {
    ensureCashbookLedgerAccount,
    ensureWalletLedgerAccount,
    provisionWorkspaceAccounting,
} from '../../core/ledger/coa.seed';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

async function cookieFor(user: { id: string; email: string }) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${user.id}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

const png = () =>
    sharp({ create: { width: 64, height: 64, channels: 3, background: { r: 1, g: 2, b: 3 } } })
        .png()
        .toBuffer();

function stubStore() {
    return {
        uploadBuffer: vi
            .spyOn(StorageService.prototype, 'uploadBuffer')
            .mockResolvedValue(undefined),
        deleteObject: vi
            .spyOn(StorageService.prototype, 'deleteObject')
            .mockResolvedValue(undefined),
    };
}
let store: ReturnType<typeof stubStore>;
let workspaceId: string;
let owner: { id: string; email: string };
let ownerCookie: string;

async function memberCookie(role: WorkspaceRole) {
    const user = await createUser();
    await addWorkspaceMember(workspaceId, user.id, role);
    return cookieFor(user);
}

const url = (path = '') => `/api/v1/workspaces/${workspaceId}/branding${path}`;

beforeEach(async () => {
    await resetDatabase();
    store = stubStore();
    owner = await createUser();
    const workspace = await createWorkspace(owner.id);
    workspaceId = workspace.id;
    await addWorkspaceMember(workspaceId, owner.id, WorkspaceRole.OWNER);
    ownerCookie = await cookieFor(owner);
});

afterEach(() => {
    vi.restoreAllMocks();
});

describe('GET /branding', () => {
    it('returns defaults without creating a settings row', async () => {
        const res = await request(app).get(url()).set('Cookie', ownerCookie);
        expect(res.status).toBe(200);
        expect(res.body.data).toEqual({
            logoUrl: null,
            logoKey: null,
            logoSize: null,
            accentColor: '#4F46E5',
        });
        expect(await testPrisma.invoiceSettings.count({ where: { workspaceId } })).toBe(0);
    });

    it('is readable by any member, including a plain MEMBER', async () => {
        const res = await request(app)
            .get(url())
            .set('Cookie', await memberCookie(WorkspaceRole.MEMBER));
        expect(res.status).toBe(200);
    });

    it('is refused to someone outside the workspace', async () => {
        const outsider = await createUser();
        const res = await request(app)
            .get(url())
            .set('Cookie', await cookieFor(outsider));
        expect(res.status).toBe(403);
    });
});

describe('PATCH /branding', () => {
    it('sets the accent colour, upserting the settings row', async () => {
        const res = await request(app)
            .patch(url())
            .set('Cookie', ownerCookie)
            .send({ accentColor: '#0F766E' });
        expect(res.status).toBe(200);
        expect(res.body.data.accentColor).toBe('#0F766E');
        const row = await testPrisma.invoiceSettings.findUniqueOrThrow({ where: { workspaceId } });
        expect(row.accentColor).toBe('#0F766E');
        const audit = await testPrisma.auditLog.findFirst({
            where: { workspaceId, action: 'WORKSPACE_BRANDING_UPDATED' },
        });
        expect(audit).not.toBeNull();
    });

    it('bumps the invoice settings version so an open invoice editor sees a conflict', async () => {
        const before = await resolveService(InvoicingService).getSettings(workspaceId);
        await request(app).patch(url()).set('Cookie', ownerCookie).send({ accentColor: '#123456' });
        const after = await resolveService(InvoicingService).getSettings(workspaceId);
        expect(after.version).toBe(before.version + 1);
        expect(after.accentColor).toBe('#123456');
    });

    it.each(['red', '#fff', '#12345G', '123456', ''])('rejects accent %j', async (accentColor) => {
        const res = await request(app)
            .patch(url())
            .set('Cookie', ownerCookie)
            .send({ accentColor });
        expect(res.status).toBe(400);
    });

    it('rejects invoice-only fields', async () => {
        const res = await request(app)
            .patch(url())
            .set('Cookie', ownerCookie)
            .send({ accentColor: '#123456', template: 'modern' });
        expect(res.status).toBe(400);
    });

    it.each([WorkspaceRole.GENERAL_MANAGER, WorkspaceRole.ACCOUNTANT, WorkspaceRole.MEMBER])(
        'is refused to %s, who lacks UPDATE_WORKSPACE',
        async (role) => {
            const cookie = await memberCookie(role);
            const res = await request(app)
                .patch(url())
                .set('Cookie', cookie)
                .send({ accentColor: '#123456' });
            expect(res.status).toBe(403);
        },
    );

    it('needs UPDATE_WORKSPACE and nothing from invoicing', async () => {
        // ADMIN holds both today; take every invoicing grant away and the
        // branding endpoints must still answer.
        const admin = WORKSPACE_PERMISSION_MATRIX[WorkspaceRole.ADMIN];
        const invoicing = [
            WorkspacePermission.VIEW_INVOICING,
            WorkspacePermission.MANAGE_INVOICING,
        ].filter((p) => admin.delete(p));
        try {
            const cookie = await memberCookie(WorkspaceRole.ADMIN);
            const patched = await request(app)
                .patch(url())
                .set('Cookie', cookie)
                .send({ accentColor: '#ABCDEF' });
            expect(patched.status).toBe(200);
            const uploaded = await request(app)
                .post(url('/logo'))
                .set('Cookie', cookie)
                .attach('file', await png(), { filename: 'logo.png', contentType: 'image/png' });
            expect(uploaded.status).toBe(200);
            const removed = await request(app).delete(url('/logo')).set('Cookie', cookie);
            expect(removed.status).toBe(200);
            // ...while the invoice settings endpoint is closed to them.
            const invoiceSettings = await request(app)
                .patch(`/api/v1/workspaces/${workspaceId}/invoices/settings/current`)
                .set('Cookie', cookie)
                .send({ accentColor: '#ABCDEF' });
            expect(invoiceSettings.status).toBe(403);
        } finally {
            for (const p of invoicing) admin.add(p);
        }
    });
});

describe('POST/DELETE /branding/logo', () => {
    it('stores the logo exactly where invoice settings would, at the same public URL', async () => {
        const res = await request(app)
            .post(url('/logo'))
            .set('Cookie', ownerCookie)
            .attach('file', await png(), { filename: 'logo.png', contentType: 'image/png' });
        expect(res.status).toBe(200);
        const { logoKey, logoSize, logoUrl } = res.body.data;
        expect(logoKey).toMatch(new RegExp(`^${LOGO_PREFIX}${workspaceId}-\\d+\\.png$`));
        expect(logoSize).toBeGreaterThan(0);
        expect(logoUrl).toBe(invoiceLogoUrl(logoKey));
        expect(store.uploadBuffer).toHaveBeenCalledWith(logoKey, expect.any(Buffer), 'image/png');

        // The public /invoice-logos route serves it.
        const invoicing = resolveService(InvoicingService);
        await expect(invoicing.resolveLogoKey(logoKey.slice(LOGO_PREFIX.length))).resolves.toBe(
            logoKey,
        );
        // Invoice settings see the same logo.
        const settings = await invoicing.getSettings(workspaceId);
        expect(settings.logoUrl).toBe(logoUrl);
        // Storage charges exactly the logo's bytes, once.
        expect(await getStorageUsedBytes(testPrisma, workspaceId)).toBe(logoSize);
    });

    it('replacing frees the old file and its bytes', async () => {
        const first = await request(app)
            .post(url('/logo'))
            .set('Cookie', ownerCookie)
            .attach('file', await png(), { filename: 'a.png', contentType: 'image/png' });
        const second = await request(app)
            .post(url('/logo'))
            .set('Cookie', ownerCookie)
            .attach('file', await png(), { filename: 'b.png', contentType: 'image/png' });
        expect(second.body.data.logoKey).not.toBe(first.body.data.logoKey);
        expect(store.deleteObject).toHaveBeenCalledWith(first.body.data.logoKey);
        expect(await getStorageUsedBytes(testPrisma, workspaceId)).toBe(second.body.data.logoSize);
    });

    it('removal clears the row, deletes the file and frees the bytes', async () => {
        const uploaded = await request(app)
            .post(url('/logo'))
            .set('Cookie', ownerCookie)
            .attach('file', await png(), { filename: 'a.png', contentType: 'image/png' });
        const res = await request(app).delete(url('/logo')).set('Cookie', ownerCookie);
        expect(res.status).toBe(200);
        expect(res.body.data).toMatchObject({ logoUrl: null, logoKey: null, logoSize: null });
        expect(store.deleteObject).toHaveBeenCalledWith(uploaded.body.data.logoKey);
        expect(await getStorageUsedBytes(testPrisma, workspaceId)).toBe(0);
    });

    it('removing when there is no logo is a no-op', async () => {
        const res = await request(app).delete(url('/logo')).set('Cookie', ownerCookie);
        expect(res.status).toBe(200);
        expect(res.body.data.logoKey).toBeNull();
        expect(store.deleteObject).not.toHaveBeenCalled();
    });

    it('leaves the invoice settings version alone, as invoice logo uploads always have', async () => {
        const before = await resolveService(InvoicingService).getSettings(workspaceId);
        await request(app)
            .post(url('/logo'))
            .set('Cookie', ownerCookie)
            .attach('file', await png(), { filename: 'a.png', contentType: 'image/png' });
        const after = await resolveService(InvoicingService).getSettings(workspaceId);
        expect(after.version).toBe(before.version);
    });

    it('refuses a logo that does not fit the storage allowance, storing nothing', async () => {
        await testPrisma.workspace.update({
            where: { id: workspaceId },
            data: { storageQuotaBytes: BigInt(10) },
        });
        const res = await request(app)
            .post(url('/logo'))
            .set('Cookie', ownerCookie)
            .attach('file', await png(), { filename: 'a.png', contentType: 'image/png' });
        expect(res.status).toBe(403);
        expect(res.body.code).toBe('STORAGE_QUOTA_EXCEEDED');
        expect(store.uploadBuffer).not.toHaveBeenCalled();
    });

    it('answers 400 when no file is sent', async () => {
        const res = await request(app).post(url('/logo')).set('Cookie', ownerCookie);
        expect(res.status).toBe(400);
    });

    it('is refused to a GENERAL_MANAGER', async () => {
        const res = await request(app)
            .post(url('/logo'))
            .set('Cookie', await memberCookie(WorkspaceRole.GENERAL_MANAGER))
            .attach('file', await png(), { filename: 'a.png', contentType: 'image/png' });
        expect(res.status).toBe(403);
        expect(store.uploadBuffer).not.toHaveBeenCalled();
    });

    it('the invoice settings upload and the branding upload are the same code path', async () => {
        const invoicing = resolveService(InvoicingService);
        const viaInvoices = await invoicing.uploadLogo(workspaceId, owner.id, {
            buffer: await png(),
        } as Express.Multer.File);
        const viaBranding = await request(app).get(url()).set('Cookie', ownerCookie);
        expect(viaBranding.body.data).toMatchObject({
            logoKey: viaInvoices.logoKey,
            logoSize: viaInvoices.logoSize,
            logoUrl: viaInvoices.logoUrl,
        });
    });
});

describe('payment receipts', () => {
    async function incomeEntry() {
        await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
            await provisionWorkspaceAccounting(tx, workspaceId, 'UGX');
        });
        const cashbook = await createCashbook(workspaceId, owner.id, { name: 'Shop' });
        await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
            await ensureCashbookLedgerAccount(tx, {
                id: cashbook.id,
                workspaceId,
                name: cashbook.name,
                currency: 'UGX',
            });
        });
        const wallet = await createAccount(workspaceId, { name: 'Till', balance: '0' });
        await testPrisma.$transaction(async (tx: Prisma.TransactionClient) => {
            const full = await tx.account.findUniqueOrThrow({
                where: { id: wallet.id },
                include: { accountType: true },
            });
            await ensureWalletLedgerAccount(tx, full, full.accountType.classification);
        });
        const contact = await testPrisma.contact.create({
            data: { workspaceId, name: 'Jane Customer', type: 'CUSTOMER' },
        });
        const entries = resolveService(EntriesService);
        const entry = await entries.createEntry(cashbook.id, owner.id, {
            type: 'INCOME',
            amount: '25000',
            description: 'Sodas',
            accountId: wallet.id,
            contactId: contact.id,
            entryDate: new Date('2026-03-10').toISOString(),
        } as never);
        return { entries, entry, cashbookId: cashbook.id };
    }

    it('print the logo and accent colour set through /branding', async () => {
        const { entries, entry, cashbookId } = await incomeEntry();
        await request(app).patch(url()).set('Cookie', ownerCookie).send({ accentColor: '#0F766E' });
        const uploaded = await request(app)
            .post(url('/logo'))
            .set('Cookie', ownerCookie)
            .attach('file', await png(), { filename: 'a.png', contentType: 'image/png' });

        const receipt = await entries.getReceiptModel(entry.id, cashbookId);
        expect(receipt.business.accentColor).toBe('#0F766E');
        expect(receipt.business.logoUrl).toBe(uploaded.body.data.logoUrl);

        await request(app).delete(url('/logo')).set('Cookie', ownerCookie);
        const fallback = await entries.getReceiptModel(entry.id, cashbookId);
        expect(fallback.business.logoUrl).toBe('https://inchange.odixtec.com/logo.png');
    });
});

describe('route order', () => {
    it('does not shadow GET /workspaces/:workspaceId', async () => {
        const res = await request(app)
            .get(`/api/v1/workspaces/${workspaceId}`)
            .set('Cookie', ownerCookie);
        expect(res.status).toBe(200);
        expect(res.body.data.id).toBe(workspaceId);
    });

    it('is not swallowed by the workspaces router', async () => {
        const res = await request(app).get(url()).set('Cookie', ownerCookie);
        expect(res.status).toBe(200);
        expect(res.body.data).toHaveProperty('accentColor');
    });
});
