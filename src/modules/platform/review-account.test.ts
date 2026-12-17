/**
 * The app-store review account: created once, left alone when healthy,
 * repaired when it drifts, and never duplicated by replicas booting together.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { WorkspaceType } from '@prisma/client';
import { config } from '../../config';
import { resetDatabase, testPrisma } from '../../test/setup';
import { resolveService } from '../../test/container';
import { AuthService } from '../auth/auth.service';
import { AccountDeletionService } from '../account-deletion/account-deletion.service';
import { LedgerIntegrityService } from '../../core/ledger/integrity.service';
import { ReviewAccountService } from './review-account.service';

const creds = { email: 'user@playstore.com', password: 'secret2026' };
const appleCreds = {
    email: 'apple-review@inchange.odixtec.com',
    password: 'InChangeReview2026!',
    firstName: 'App Store',
    lastName: 'Reviewer',
    seedDemoData: true,
};
const review = () => resolveService(ReviewAccountService);
const signIn = (c = creds) =>
    resolveService(AuthService).login({ email: c.email, password: c.password } as never);

const accounts = (email = creds.email) => testPrisma.user.findMany({ where: { email } });
const personalWorkspaces = (ownerId: string) =>
    testPrisma.workspace.findMany({ where: { ownerId, type: WorkspaceType.PERSONAL, isActive: true } });

describe('review account', () => {
    const superAdmins = config.SUPER_ADMIN_EMAILS;
    beforeEach(async () => { await resetDatabase(); });
    afterEach(() => { (config as { SUPER_ADMIN_EMAILS: string }).SUPER_ADMIN_EMAILS = superAdmins; });

    it('creates a verified, ordinary account with a ready personal workspace, which can sign in', async () => {
        expect(await review().ensure(creds)).toMatchObject({ status: 'created', email: creds.email });

        const [user] = await accounts();
        expect(user).toMatchObject({ emailVerified: true, isActive: true, isSuperAdmin: false, provider: 'LOCAL' });
        const [workspace] = await personalWorkspaces(user.id);
        expect(workspace.defaultCurrency).toBe('UGX');
        expect(await testPrisma.cashbook.count({ where: { workspaceId: workspace.id } })).toBeGreaterThan(0);

        const session = await signIn();
        expect(session.accessToken).toBeTruthy();
    });

    it('leaves a healthy account alone on the next boot', async () => {
        await review().ensure(creds);
        const before = (await accounts())[0];
        const audits = await testPrisma.auditLog.count();

        expect(await review().ensure(creds)).toMatchObject({ status: 'unchanged' });
        const after = (await accounts())[0];
        expect(after.updatedAt).toEqual(before.updatedAt);
        expect(await testPrisma.auditLog.count()).toBe(audits);
    });

    it('creates exactly one account when several replicas boot at once', async () => {
        const results = await Promise.all(Array.from({ length: 5 }, () => review().ensure(creds)));

        expect(results.filter((r) => r.status === 'created')).toHaveLength(1);
        expect(results.filter((r) => r.status === 'unchanged')).toHaveLength(4);
        const users = await accounts();
        expect(users).toHaveLength(1);
        expect(await personalWorkspaces(users[0].id)).toHaveLength(1);
    });

    it('repairs a changed password, lost verification and deactivation, and ends old sessions', async () => {
        await review().ensure(creds);
        await signIn();
        const [user] = await accounts();
        await testPrisma.user.update({
            where: { id: user.id },
            data: { passwordHash: 'not-a-real-hash', emailVerified: false, isActive: false },
        });

        const result = await review().ensure(creds);
        expect(result.status).toBe('repaired');
        expect(result.repaired).toEqual(expect.arrayContaining(['password', 'unverified', 'inactive']));
        expect(await testPrisma.refreshToken.count({ where: { userId: user.id, isRevoked: false } })).toBe(0);
        expect((await signIn()).accessToken).toBeTruthy();
        expect(await accounts()).toHaveLength(1);
    });

    it('gives it a personal workspace again if it lost its own', async () => {
        await review().ensure(creds);
        const [user] = await accounts();
        await testPrisma.workspace.updateMany({ where: { ownerId: user.id }, data: { isActive: false } });

        expect(await review().ensure(creds)).toMatchObject({ status: 'repaired', repaired: ['workspace'] });
        expect(await personalWorkspaces(user.id)).toHaveLength(1);
    });

    it('starts afresh after the account was deleted', async () => {
        await review().ensure(creds);
        const [old] = await accounts();
        // What account deletion leaves: an anonymised tombstone with no email.
        await testPrisma.user.update({
            where: { id: old.id },
            data: { email: `deleted-${old.id}@deleted.invalid`, deletedAt: new Date(), isActive: false },
        });

        expect(await review().ensure(creds)).toMatchObject({ status: 'created' });
        const [fresh] = await accounts();
        expect(fresh.id).not.toBe(old.id);
    });

    it('is off when no email is configured, and refuses to seed a superadmin', async () => {
        expect(await review().ensure({ email: '', password: 'x' })).toEqual({ status: 'disabled' });

        (config as { SUPER_ADMIN_EMAILS: string }).SUPER_ADMIN_EMAILS = creds.email;
        expect(await review().ensure(creds)).toMatchObject({ status: 'refused' });
        expect(await accounts()).toHaveLength(0);
    });

    it('clears a failed-login lockout when repairing a review account', async () => {
        await review().ensure(creds);
        const [user] = await accounts();
        await testPrisma.loginHistory.createMany({
            data: Array.from({ length: 6 }, () => ({
                userId: user.id,
                status: 'FAILED',
                reason: 'Invalid password',
            })),
        });

        await expect(signIn()).rejects.toThrow(/temporarily locked/i);

        const repaired = await review().ensure(creds);
        expect(repaired).toMatchObject({ status: 'repaired', repaired: ['locked'] });
        expect((await signIn()).accessToken).toBeTruthy();
    });

    it('provisions the Apple review account with balanced fictional demo data and zero deletion blockers', async () => {
        const created = await review().ensure(appleCreds);
        expect(created).toMatchObject({
            status: 'created',
            email: appleCreds.email,
            demoSeeded: true,
        });

        const [user] = await accounts(appleCreds.email);
        expect(user).toMatchObject({
            firstName: 'App Store',
            lastName: 'Reviewer',
            emailVerified: true,
            isActive: true,
            isSuperAdmin: false,
        });

        const session = await signIn(appleCreds);
        expect(session.accessToken).toBeTruthy();

        const workspaces = await testPrisma.workspace.findMany({
            where: { ownerId: user.id, isActive: true },
        });
        const personal = workspaces.find((w) => w.type === WorkspaceType.PERSONAL);
        const business = workspaces.find((w) => w.type === WorkspaceType.BUSINESS);
        expect(personal).toBeDefined();
        expect(business).toBeDefined();

        // Populated across core modules
        expect(await testPrisma.entry.count({ where: { cashbook: { workspaceId: personal!.id } } })).toBeGreaterThanOrEqual(5);
        expect(await testPrisma.entry.count({ where: { cashbook: { workspaceId: business!.id } } })).toBeGreaterThanOrEqual(7);
        expect(await testPrisma.invoice.count({ where: { workspaceId: business!.id } })).toBe(2);
        expect(await testPrisma.inventoryItem.count({ where: { workspaceId: business!.id } })).toBe(2);
        expect(await testPrisma.housingProperty.count({ where: { workspaceId: business!.id } })).toBe(1);
        expect(await testPrisma.housingUnit.count({ where: { workspaceId: business!.id } })).toBe(3);
        expect(await testPrisma.housingTenancy.count({ where: { workspaceId: business!.id } })).toBe(1);
        expect(await testPrisma.target.count({ where: { workspaceId: business!.id } })).toBe(1);
        expect(await testPrisma.project.count({ where: { workspaceId: business!.id } })).toBe(1);
        expect(await testPrisma.task.count({ where: { workspaceId: business!.id } })).toBe(2);

        // Every seeded workspace must balance with zero ledger integrity findings
        const integrity = resolveService(LedgerIntegrityService);
        for (const ws of workspaces) {
            const report = await integrity.verifyWorkspace(ws.id);
            expect(report.findings).toEqual([]);
            expect(report.ok).toBe(true);
        }

        // Sole-owner demo business must NOT block in-app account deletion
        const deletionPlan = await resolveService(AccountDeletionService).plan(user.id);
        expect(deletionPlan.blockers).toEqual([]);
        expect(deletionPlan.workspacesToDelete).toHaveLength(2);

        // Re-running is completely idempotent
        const beforeAudits = await testPrisma.auditLog.count();
        expect(await review().ensure(appleCreds)).toMatchObject({ status: 'unchanged' });
        expect(await testPrisma.auditLog.count()).toBe(beforeAudits);
    });

    it('ensureAll provisions both Google Play and Apple App Store review accounts cleanly', async () => {
        const results = await review().ensureAll();
        expect(results.map((r) => r.email)).toEqual(
            expect.arrayContaining([
                config.REVIEW_ACCOUNT_EMAIL,
                config.APPLE_REVIEW_ACCOUNT_EMAIL,
            ]),
        );
        expect(results.every((r) => r.status === 'created')).toBe(true);

        const secondPass = await review().ensureAll();
        expect(secondPass.every((r) => r.status === 'unchanged')).toBe(true);
    });
});
