/**
 * Workspace logos in workspace lists, and GET /platform/analytics, against
 * real Postgres (INCHANGE_CLIENT docs/vega-ui-platform-architecture.md §4.1, §5.2).
 */
import { randomUUID } from 'node:crypto';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import {
    AccountDeletionStatus,
    AuthProvider,
    ContactMessageStatus,
    EntryStatus,
    StorageRequestStatus,
    WorkspaceRole,
    WorkspaceType,
} from '@prisma/client';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import {
    CURRENCY,
    addWorkspaceMember,
    createCashbook,
    createUser,
    createWorkspace,
} from '../factories';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { invoiceLogoUrl, logoObjectKey } from '../../modules/invoicing/invoice-logo';

let app: import('express').Express;
let admin: { id: string; email: string };
let adminCookie: string;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

beforeEach(async () => {
    await resetDatabase();
    resolveService(FeatureResolverService).invalidatePlatformFeatureCache();
    admin = await createUser({ email: `admin-${randomUUID()}@test.local` });
    // Long before any window, so the admin never counts as a new user.
    await testPrisma.user.update({
        where: { id: admin.id },
        data: { isSuperAdmin: true, createdAt: new Date('2020-01-01T00:00:00.000Z') },
    });
    adminCookie = await cookieFor(admin, true);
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

const get = (path: string, cookie: string) =>
    request(app).get(`/api/v1${path}`).set('Cookie', cookie);

const DAY_MS = 24 * 60 * 60 * 1000;
/** Midnight UTC `daysAgo` days before today, plus an offset into that day. */
const utcDay = (daysAgo: number, offsetMs = 0) => {
    const now = new Date();
    const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    return new Date(today - daysAgo * DAY_MS + offsetMs);
};
const isoDay = (daysAgo: number) => utcDay(daysAgo).toISOString().slice(0, 10);

/** Nothing about how a logo is stored may reach a client. */
function expectNoStorageDetails(body: unknown) {
    const text = JSON.stringify(body);
    expect(text).not.toContain('logoKey');
    expect(text).not.toContain('invoiceSettings');
    // The storage key itself; the public path is `/invoice-logos/…`.
    expect(text).not.toContain('"logos/');
}

describe('workspace logos', () => {
    it('come with every workspace a user owns or belongs to', async () => {
        const [user, employer] = [await createUser(), await createUser()];
        const plain = await createWorkspace(user.id, { name: 'Plain Ltd' });
        const branded = await createWorkspace(user.id, { name: 'Branded Ltd' });
        const joined = await createWorkspace(employer.id, { name: 'Employer Ltd' });
        await addWorkspaceMember(joined.id, user.id, WorkspaceRole.MEMBER);

        const brandedKey = logoObjectKey(branded.id);
        const joinedKey = logoObjectKey(joined.id);
        await testPrisma.invoiceSettings.createMany({
            data: [
                { workspaceId: branded.id, logoKey: brandedKey, accentColor: '#0F766E' },
                { workspaceId: joined.id, logoKey: joinedKey, accentColor: null },
            ],
        });

        const cookie = await cookieFor(user);
        const res = await get('/workspaces', cookie);
        expect(res.status).toBe(200);
        const byName: Record<string, { logoUrl: string | null }> = Object.fromEntries(
            [...res.body.data.owned, ...res.body.data.member].map(
                (w: { name: string; logoUrl: string | null }) => [w.name, w],
            ),
        );
        expect(byName['Plain Ltd']).toMatchObject({ logoUrl: null, accentColor: null });
        expect(byName['Branded Ltd']).toMatchObject({
            logoUrl: invoiceLogoUrl(brandedKey),
            accentColor: '#0F766E',
        });
        expect(byName['Branded Ltd'].logoUrl).toMatch(
            new RegExp(`/api/v1/invoice-logos/${branded.id}-\\d+\\.png$`),
        );
        expect(byName['Employer Ltd']).toMatchObject({
            logoUrl: invoiceLogoUrl(joinedKey),
            accentColor: null,
        });
        // Still the full workspace, not only its branding.
        expect(byName['Branded Ltd']).toHaveProperty('resolvedFeatures');
        expect(byName['Branded Ltd']).toHaveProperty('_count');
        expectNoStorageDetails(res.body);

        const one = await get(`/workspaces/${branded.id}`, cookie);
        expect(one.status).toBe(200);
        expect(one.body.data).toMatchObject({
            id: branded.id,
            logoUrl: invoiceLogoUrl(brandedKey),
            accentColor: '#0F766E',
        });
        expectNoStorageDetails(one.body);
    });

    it('are in the reply to creating a workspace, with the accent chosen in the wizard', async () => {
        const cookie = await cookieFor(await createUser());
        const create = (body: Record<string, unknown>) =>
            request(app).post('/api/v1/workspaces').set('Cookie', cookie)
                .send({ type: 'BUSINESS', defaultCurrency: CURRENCY, ...body });

        const accented = await create({
            name: 'Accented Ltd',
            quickSetup: { branding: { accentColor: '#0F766E' } },
        });
        expect(accented.status).toBe(201);
        expect(accented.body.data).toMatchObject({ logoUrl: null, accentColor: '#0F766E' });
        expectNoStorageDetails(accented.body);

        const plain = await create({ name: 'Plain Ltd' });
        expect(plain.status).toBe(201);
        expect(plain.body.data).toMatchObject({ logoUrl: null, accentColor: null });
        expectNoStorageDetails(plain.body);
    });

    it('are in the reply to renaming a workspace, exactly as when it is read', async () => {
        const owner = await createUser();
        const cookie = await cookieFor(owner);
        const rename = (id: string, name: string) =>
            request(app).patch(`/api/v1/workspaces/${id}`).set('Cookie', cookie).send({ name });

        const branded = await createWorkspace(owner.id, { name: 'Before Ltd' });
        const logoKey = logoObjectKey(branded.id);
        await testPrisma.invoiceSettings.create({
            data: { workspaceId: branded.id, logoKey, accentColor: '#0F766E' },
        });
        const renamed = await rename(branded.id, 'After Ltd');
        expect(renamed.status).toBe(200);
        expect(renamed.body.data).toMatchObject({
            name: 'After Ltd',
            logoUrl: invoiceLogoUrl(logoKey),
            accentColor: '#0F766E',
        });
        expectNoStorageDetails(renamed.body);
        const read = await get(`/workspaces/${branded.id}`, cookie);
        expect(renamed.body.data).toEqual(read.body.data);

        const plain = await createWorkspace(owner.id, { name: 'Plain Ltd' });
        const renamedPlain = await rename(plain.id, 'Still Plain Ltd');
        expect(renamedPlain.status).toBe(200);
        expect(renamedPlain.body.data).toMatchObject({ logoUrl: null, accentColor: null });
        expectNoStorageDetails(renamedPlain.body);
    });

    it('come with every row of the platform workspace directory', async () => {
        const owner = await createUser();
        const plain = await createWorkspace(owner.id);
        const branded = await createWorkspace(owner.id);
        const logoKey = logoObjectKey(branded.id);
        await testPrisma.invoiceSettings.create({
            data: { workspaceId: branded.id, logoKey, accentColor: '#0F766E' },
        });
        await testPrisma.workspaceFeature.update({
            where: { workspaceId_featureKey: { workspaceId: branded.id, featureKey: 'HOUSING' } },
            data: { adminOverride: 'FORCE_DISABLE' },
        });

        const res = await get('/platform/workspaces', adminCookie);
        expect(res.status).toBe(200);
        const byId = Object.fromEntries(res.body.data.map((w: { id: string }) => [w.id, w]));
        expect(byId[plain.id]).toMatchObject({ logoUrl: null, accentColor: null, featureOverrides: [] });
        expect(byId[branded.id]).toMatchObject({
            logoUrl: invoiceLogoUrl(logoKey),
            accentColor: '#0F766E',
            featureOverrides: [{ featureKey: 'HOUSING', adminOverride: 'FORCE_DISABLE', enabled: true }],
        });
        expect(byId[branded.id].features).toEqual(expect.any(Array));
        expectNoStorageDetails(res.body);
    });
});

describe('GET /platform/analytics', () => {
    const analytics = async (range?: string) => {
        const res = await get(`/platform/analytics${range ? `?range=${range}` : ''}`, adminCookie);
        expect(res.status, JSON.stringify(res.body)).toBe(200);
        return res.body.data;
    };

    const userAt = async (createdAt: Date, data: Record<string, unknown> = {}) => {
        const user = await createUser();
        return testPrisma.user.update({ where: { id: user.id }, data: { createdAt, ...data } });
    };

    it('is for superadmins only', async () => {
        const user = await createUser();
        expect((await request(app).get('/api/v1/platform/analytics')).status).toBe(401);
        expect((await get('/platform/analytics', await cookieFor(user))).status).toBe(403);
        // A superadmin claim in the token does not make one.
        expect((await get('/platform/analytics', await cookieFor(user, true))).status).toBe(403);
    });

    it('refuses a range it does not offer', async () => {
        const res = await get('/platform/analytics?range=999d', adminCookie);
        expect(res.status).toBe(400);
        expect(Object.keys(res.body.errors)).toEqual(['range']);
    });

    it.each([['7d', 7], ['30d', 30], ['90d', 90]] as const)(
        '%s returns every one of its %i days up to today, zero-filled',
        async (range, days) => {
            const data = await analytics(range);
            expect(data.range).toBe(range);
            expect(new Date(data.generatedAt).toISOString()).toBe(data.generatedAt);
            expect(data.series).toEqual(
                Array.from({ length: days }, (_, i) => ({
                    date: isoDay(days - 1 - i),
                    newUsers: 0,
                    newWorkspaces: 0,
                    postedEntries: 0,
                })),
            );
        },
    );

    it('covers 30 days when no range is given', async () => {
        const data = await analytics();
        expect(data.range).toBe('30d');
        expect(data.series).toHaveLength(30);
    });

    it('counts each window by whole UTC days and matches the daily series', async () => {
        await userAt(utcDay(0)); // today, from its first instant
        await userAt(utcDay(6)); // the first instant of the 7-day window
        await userAt(utcDay(6, DAY_MS - 1)); // the last instant of that day
        await userAt(utcDay(6, -1)); // one millisecond earlier: the previous window
        await userAt(utcDay(13)); // the previous window's first instant
        await userAt(utcDay(13, -1)); // before both
        await userAt(utcDay(1), { deletedAt: new Date() }); // a deleted account counts nowhere
        await userAt(utcDay(100), { isActive: false, emailVerified: false });

        const data = await analytics('7d');
        // The seven above that are not deleted, plus the superadmin.
        expect(data.summary.users).toEqual({
            total: 8, active: 7, verified: 7, newInRange: 3, previousRange: 2,
        });
        const daily = Object.fromEntries(
            data.series.map((d: { date: string; newUsers: number }) => [d.date, d.newUsers]),
        );
        expect(daily[isoDay(6)]).toBe(2);
        expect(daily[isoDay(1)]).toBe(0);
        expect(daily[isoDay(0)]).toBe(1);

        const month = await analytics('30d');
        expect(month.summary.users).toMatchObject({ newInRange: 6, previousRange: 0 });
    });

    it('counts workspaces, books and entries, by when an entry was recorded', async () => {
        const ownerId = admin.id;
        const recent = await createWorkspace(ownerId);
        const older = await createWorkspace(ownerId);
        const closed = await createWorkspace(ownerId);
        await testPrisma.workspace.update({ where: { id: recent.id }, data: { createdAt: utcDay(2) } });
        await testPrisma.workspace.update({ where: { id: older.id }, data: { createdAt: utcDay(9) } });
        await testPrisma.workspace.update({
            where: { id: closed.id },
            data: { createdAt: utcDay(2), isActive: false },
        });
        await testPrisma.workspace.create({
            data: {
                name: 'Personal', type: WorkspaceType.PERSONAL, ownerId,
                defaultCurrency: CURRENCY, createdAt: utcDay(40),
            },
        });

        const book = await createCashbook(recent.id, ownerId);
        const archived = await createCashbook(recent.id, ownerId);
        await testPrisma.cashbook.update({ where: { id: archived.id }, data: { isActive: false } });
        const entry = (createdAt: Date, status: EntryStatus = EntryStatus.POSTED, entryDate = createdAt) =>
            testPrisma.entry.create({
                data: {
                    cashbookId: book.id, createdById: ownerId, type: 'INCOME', amount: '100',
                    description: 'Entry', entryDate, createdAt, status,
                    isDeleted: status === EntryStatus.REVERSED,
                },
            });
        await entry(utcDay(1, 1000));
        await entry(utcDay(1, 2000));
        await entry(utcDay(3), EntryStatus.POSTED, utcDay(300)); // recorded this week, dated last year
        await entry(utcDay(3), EntryStatus.REVERSED);
        await entry(utcDay(8));

        const data = await analytics('7d');
        expect(data.summary.workspaces).toEqual({
            total: 3, personal: 1, business: 2, newInRange: 1, previousRange: 1,
        });
        expect(data.summary.cashbooks).toEqual({ active: 1 });
        expect(data.summary.entries).toEqual({
            posted: 4, reversed: 1, postedInRange: 3, previousRange: 1,
        });
        const active = data.series.filter(
            (d: { newWorkspaces: number; postedEntries: number }) => d.newWorkspaces || d.postedEntries,
        );
        expect(active).toEqual([
            { date: isoDay(3), newUsers: 0, newWorkspaces: 0, postedEntries: 1 },
            { date: isoDay(2), newUsers: 0, newWorkspaces: 1, postedEntries: 0 },
            { date: isoDay(1), newUsers: 0, newWorkspaces: 0, postedEntries: 2 },
        ]);

        // The older stats endpoint is unchanged and agrees with the totals.
        const stats = (await get('/platform/stats', adminCookie)).body.data;
        expect(stats).toEqual({
            users: { total: data.summary.users.total, active: data.summary.users.active },
            workspaces: 3,
            cashbooks: 1,
            entries: { posted: 4, reversed: 1 },
            ledger: { journalEntries: data.summary.ledger.journalEntries },
        });
    });

    it('adds up live files, logos and artwork of active workspaces', async () => {
        const live = await createWorkspace(admin.id);
        const closed = await createWorkspace(admin.id);
        await testPrisma.workspace.update({ where: { id: closed.id }, data: { isActive: false } });
        const [liveBook, closedBook] = [
            await createCashbook(live.id, admin.id),
            await createCashbook(closed.id, admin.id),
        ];
        const file = (book: { id: string; workspaceId: string }, fileSize: number, isDeleted = false) => ({
            workspaceId: book.workspaceId, cashbookId: book.id, fileSize, isDeleted, fileName: 'f.png', mimeType: 'image/png',
            s3Key: randomUUID(), uploadedById: admin.id,
        });
        await testPrisma.attachment.createMany({
            data: [
                // Together past 2^31: a 32-bit sum would overflow.
                file(liveBook, 2_000_000_000),
                file(liveBook, 2_000_000_000),
                file(liveBook, 5_000, true),
                file(closedBook, 7_000),
            ],
        });
        await testPrisma.invoiceSettings.createMany({
            data: [
                { workspaceId: live.id, logoSize: 300, artworkSize: 20 },
                { workspaceId: closed.id, logoSize: 999 },
            ],
        });

        const data = await analytics('7d');
        expect(data.summary.storage).toEqual({ usedBytes: 4_000_000_320 });
    });

    it('splits accounts by how they signed up, leaving deleted ones out', async () => {
        await userAt(utcDay(0), { provider: AuthProvider.GOOGLE, providerId: 'g1' });
        await userAt(utcDay(0), { provider: AuthProvider.GOOGLE, providerId: 'g2' });
        await userAt(utcDay(0), { provider: AuthProvider.APPLE, providerId: 'a1' });
        await userAt(utcDay(0), {
            provider: AuthProvider.APPLE, providerId: 'a2', deletedAt: new Date(),
        });

        const data = await analytics();
        expect(data.authProviders).toEqual([
            { provider: 'GOOGLE', count: 2 },
            { provider: 'APPLE', count: 1 },
            { provider: 'LOCAL', count: 1 }, // the superadmin
        ]);
    });

    it('ranks modules by the active workspaces that have them on', async () => {
        const withFeatures = async (
            type: WorkspaceType,
            features: Array<{ featureKey: string; enabled: boolean; adminOverride?: 'FORCE_DISABLE' }>,
        ) =>
            testPrisma.workspace.create({
                data: {
                    name: `W ${randomUUID()}`, type, ownerId: admin.id, defaultCurrency: CURRENCY,
                    features: { create: features },
                },
            });
        await withFeatures(WorkspaceType.BUSINESS, [
            { featureKey: 'INVENTORY', enabled: true },
            { featureKey: 'HOUSING', enabled: true },
        ]);
        await withFeatures(WorkspaceType.BUSINESS, [
            { featureKey: 'INVENTORY', enabled: true },
            { featureKey: 'HOUSING', enabled: true, adminOverride: 'FORCE_DISABLE' },
        ]);
        await withFeatures(WorkspaceType.PERSONAL, [{ featureKey: 'INVENTORY', enabled: true }]);
        const closed = await withFeatures(WorkspaceType.BUSINESS, [{ featureKey: 'HOUSING', enabled: true }]);
        await testPrisma.workspace.update({ where: { id: closed.id }, data: { isActive: false } });

        const { moduleAdoption } = await analytics();
        const keys = moduleAdoption.map((m: { key: string }) => m.key);
        expect(keys).not.toContain('CASHBOOKS');
        expect(keys).not.toContain('INVOICING.CATALOG');
        const totals = moduleAdoption.map((m: { total: number }) => m.total);
        expect(totals).toEqual([...totals].sort((a, b) => b - a));
        const find = (key: string) => moduleAdoption.find((m: { key: string }) => m.key === key);
        expect(find('INVENTORY')).toEqual({
            key: 'INVENTORY', label: 'Inventory', personal: 1, business: 2, total: 3,
        });
        expect(find('HOUSING')).toMatchObject({ personal: 0, business: 1, total: 1 });
        // Included by default, so on in all three without a saved row.
        expect(find('OBLIGATIONS')).toMatchObject({ personal: 1, business: 2, total: 3 });
    });

    it('counts what is waiting in each superadmin queue, as those pages do', async () => {
        const quiet = await analytics();
        expect(quiet.attention).toEqual({
            pendingStorageRequests: 0,
            openSupportMessages: 0,
            deletionsNeedingAttention: 0,
            rolledBackFeatures: 0,
        });

        for (const status of Object.values(StorageRequestStatus)) {
            const workspace = await createWorkspace(admin.id);
            await testPrisma.storageQuotaRequest.create({
                data: { workspaceId: workspace.id, requestedById: admin.id, requestedBytes: 1n, status },
            });
        }
        await testPrisma.contactMessage.createMany({
            data: [ContactMessageStatus.OPEN, ContactMessageStatus.OPEN, ContactMessageStatus.RESOLVED].map(
                (status) => ({
                    name: 'Pat', email: 'pat@example.test', category: 'other',
                    subject: 'Hi', message: 'Hello', status,
                }),
            ),
        });
        for (const status of Object.values(AccountDeletionStatus)) {
            const user = await createUser();
            await testPrisma.accountDeletionRequest.create({
                data: { userId: user.id, source: 'ADMIN', status },
            });
        }
        await testPrisma.platformFeature.updateMany({
            where: { key: { in: ['HOUSING', 'INVOICING.CATALOG'] } },
            data: { lifecycle: 'ROLLED_BACK' },
        });
        await testPrisma.platformFeature.update({
            where: { key: 'TICKETING' },
            data: { lifecycle: 'COMING_SOON' },
        });
        // A row for a feature no longer in the catalog is on no page.
        await testPrisma.platformFeature.create({
            data: { key: 'RETIRED_MODULE', lifecycle: 'ROLLED_BACK' },
        });

        const { attention } = await analytics();
        expect(attention).toEqual({
            pendingStorageRequests: 1,
            openSupportMessages: 2,
            deletionsNeedingAttention: 2, // BLOCKED and FAILED
            rolledBackFeatures: 2,
        });

        // Each figure is the one its own page shows.
        const [storage, support, deletions, features] = await Promise.all([
            get('/platform/storage/requests?status=PENDING', adminCookie),
            get('/platform/support/messages/open-count', adminCookie),
            get('/platform/account-deletions/attention-count', adminCookie),
            get('/platform/features', adminCookie),
        ]);
        expect(storage.body.pagination.total).toBe(attention.pendingStorageRequests);
        expect(support.body.data.count).toBe(attention.openSupportMessages);
        expect(deletions.body.data.count).toBe(attention.deletionsNeedingAttention);
        expect(
            features.body.data.filter((f: { lifecycle: string }) => f.lifecycle === 'ROLLED_BACK'),
        ).toHaveLength(attention.rolledBackFeatures);
    });
});
