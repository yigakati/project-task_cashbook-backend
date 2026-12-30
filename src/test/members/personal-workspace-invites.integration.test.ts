/**
 * Personal workspace invite & member guards — against real Postgres.
 *
 * Covers:
 * - Personal workspace owners cannot invite or import members into Personal.
 * - Workspace-level pending invite and importable queries safely return [] on Personal.
 * - Personal-only users receive, accept, and decline Business workspace invitations,
 *   including case-insensitive email matching and expired-invite refresh.
 * - Invite email links target APP_URL/team?tab=received rather than CORS_ORIGINS.
 */
import { randomUUID } from 'node:crypto';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { addWorkspaceMember, createUser, createWorkspace } from '../factories';
import { config } from '../../config';
import {
    workspaceInviteEmailTemplate,
    workspaceInviteSignupEmailTemplate,
} from '../../utils/emailTemplates';

let app: import('express').Express;
type User = Awaited<ReturnType<typeof createUser>>;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

beforeEach(async () => {
    await resetDatabase();
});

const cookieFor = (user: User) =>
    `accessToken=${jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    )}`;

const createPersonalWorkspace = (ownerId: string, name = 'Personal') =>
    testPrisma.workspace.create({
        data: {
            name,
            type: 'PERSONAL',
            ownerId,
            defaultCurrency: 'UGX',
        },
    });

describe('Personal workspace member guards & received invitations', () => {
    it('blocks inviting or importing members into a PERSONAL workspace and returns empty lists', async () => {
        const owner = await createUser({ email: 'owner@test.local' });
        const colleague = await createUser({ email: 'colleague@test.local' });

        const personal = await createPersonalWorkspace(owner.id, 'Personal');
        const business = await createWorkspace(owner.id, { name: 'Acme Business' });
        await addWorkspaceMember(business.id, owner.id, 'OWNER');
        await addWorkspaceMember(business.id, colleague.id, 'MEMBER');

        // Personal owner can read their workspace members list cleanly (0 rows; owner synthesized on client)
        const membersRes = await request(app)
            .get(`/api/v1/workspaces/${personal.id}/members`)
            .set('Cookie', cookieFor(owner));
        expect(membersRes.status).toBe(200);
        expect(membersRes.body.data).toEqual([]);

        // Outbound pending invites & importable members return [] on PERSONAL
        const pendingRes = await request(app)
            .get(`/api/v1/workspaces/${personal.id}/members/invites/pending`)
            .set('Cookie', cookieFor(owner));
        expect(pendingRes.status).toBe(200);
        expect(pendingRes.body.data).toEqual([]);

        const importableRes = await request(app)
            .get(`/api/v1/workspaces/${personal.id}/members/importable`)
            .set('Cookie', cookieFor(owner));
        expect(importableRes.status).toBe(200);
        expect(importableRes.body.data).toEqual([]);

        // Inviting into PERSONAL is rejected
        const inviteRes = await request(app)
            .post(`/api/v1/workspaces/${personal.id}/members`)
            .set('Cookie', cookieFor(owner))
            .send({ email: 'someone@test.local', role: 'MEMBER' });
        expect(inviteRes.status).toBe(400);
        expect(inviteRes.body.code).toBe('INVALID_OPERATION');

        // Importing into PERSONAL is rejected even when owner owns a business with members
        const importRes = await request(app)
            .post(`/api/v1/workspaces/${personal.id}/members/import`)
            .set('Cookie', cookieFor(owner))
            .send({
                sourceWorkspaceId: business.id,
                members: [{ userId: colleague.id, role: 'MEMBER' }],
            });
        expect(importRes.status).toBe(400);
        expect(importRes.body.code).toBe('INVALID_OPERATION');
    });

    it('lets a Personal-only user see and accept a Business invite even when invited with mixed-case email', async () => {
        const bizOwner = await createUser({ email: 'boss@test.local' });
        const recipient = await createUser({ email: 'alice.personal@test.local' });

        const business = await createWorkspace(bizOwner.id, { name: 'Savannah Co' });
        await addWorkspaceMember(business.id, bizOwner.id, 'OWNER');
        const personal = await createPersonalWorkspace(recipient.id, 'Alice Personal');

        // Invite with mixed case and surrounding spaces
        const inviteRes = await request(app)
            .post(`/api/v1/workspaces/${business.id}/members`)
            .set('Cookie', cookieFor(bizOwner))
            .send({ email: '  Alice.Personal@Test.Local  ', role: 'ACCOUNTANT' });
        expect(inviteRes.status).toBe(200);
        expect(inviteRes.body.data.email).toBe('alice.personal@test.local');

        // Personal-only user fetches received invitations
        const receivedRes = await request(app)
            .get('/api/v1/invites/pending')
            .set('Cookie', cookieFor(recipient));
        expect(receivedRes.status).toBe(200);
        expect(receivedRes.body.data).toHaveLength(1);
        expect(receivedRes.body.data[0].workspace.name).toBe('Savannah Co');
        const inviteId = receivedRes.body.data[0].id as string;

        // Accept invitation
        const acceptRes = await request(app)
            .post(`/api/v1/invites/${inviteId}/accept`)
            .set('Cookie', cookieFor(recipient));
        expect(acceptRes.status).toBe(200);
        expect(acceptRes.body.data.workspaceId).toBe(business.id);
        expect(acceptRes.body.data.role).toBe('ACCOUNTANT');

        // Invite is cleared and user now sees both Personal and Business workspaces
        const afterReceived = await request(app)
            .get('/api/v1/invites/pending')
            .set('Cookie', cookieFor(recipient));
        expect(afterReceived.body.data).toEqual([]);

        const wsRes = await request(app)
            .get('/api/v1/workspaces')
            .set('Cookie', cookieFor(recipient));
        expect(wsRes.status).toBe(200);
        const ownedIds = wsRes.body.data.owned.map((w: { id: string }) => w.id);
        const memberIds = wsRes.body.data.member.map((w: { id: string }) => w.id);
        expect(ownedIds).toContain(personal.id);
        expect(memberIds).toContain(business.id);
    });

    it('handles legacy mixed-case pendingInvite rows for both listing and declining, and refreshes expired invites', async () => {
        const bizOwner = await createUser({ email: 'owner2@test.local' });
        const recipient = await createUser({ email: 'bob@test.local' });
        const business = await createWorkspace(bizOwner.id, { name: 'Kibo Ltd' });
        await addWorkspaceMember(business.id, bizOwner.id, 'OWNER');

        // Seed a legacy mixed-case invite directly
        const legacy = await testPrisma.pendingInvite.create({
            data: {
                email: 'Bob@Test.Local',
                workspaceId: business.id,
                role: 'MEMBER',
                invitedById: bizOwner.id,
                token: randomUUID(),
                expiresAt: new Date(Date.now() + 60_000),
            },
        });

        const receivedRes = await request(app)
            .get('/api/v1/invites/pending')
            .set('Cookie', cookieFor(recipient));
        expect(receivedRes.status).toBe(200);
        expect(receivedRes.body.data.map((i: { id: string }) => i.id)).toEqual([legacy.id]);

        const declineRes = await request(app)
            .post(`/api/v1/invites/${legacy.id}/decline`)
            .set('Cookie', cookieFor(recipient));
        expect(declineRes.status).toBe(200);

        // Seed an expired invite and re-invite: should refresh expiry and role cleanly
        const expired = await testPrisma.pendingInvite.create({
            data: {
                email: 'bob@test.local',
                workspaceId: business.id,
                role: 'MEMBER',
                invitedById: bizOwner.id,
                token: randomUUID(),
                expiresAt: new Date(Date.now() - 60_000),
            },
        });

        const reinviteRes = await request(app)
            .post(`/api/v1/workspaces/${business.id}/members`)
            .set('Cookie', cookieFor(bizOwner))
            .send({ email: 'BOB@test.local', role: 'HR' });
        expect(reinviteRes.status).toBe(200);
        expect(reinviteRes.body.data.id).toBe(expired.id);
        expect(reinviteRes.body.data.role).toBe('HR');
        expect(new Date(reinviteRes.body.data.expiresAt).getTime()).toBeGreaterThan(Date.now());
    });

    it('rejects accepting an expired invitation with 400 INVITE_EXPIRED and hides it from pending list', async () => {
        const bizOwner = await createUser({ email: 'owner3@test.local' });
        const recipient = await createUser({ email: 'carol@test.local' });
        const business = await createWorkspace(bizOwner.id, { name: 'Expired Test Co' });
        await addWorkspaceMember(business.id, bizOwner.id, 'OWNER');

        const expired = await testPrisma.pendingInvite.create({
            data: {
                email: 'carol@test.local',
                workspaceId: business.id,
                role: 'MEMBER',
                invitedById: bizOwner.id,
                token: randomUUID(),
                expiresAt: new Date(Date.now() - 60_000),
            },
        });

        const listRes = await request(app)
            .get('/api/v1/invites/pending')
            .set('Cookie', cookieFor(recipient));
        expect(listRes.status).toBe(200);
        expect(listRes.body.data).toEqual([]);

        const acceptRes = await request(app)
            .post(`/api/v1/invites/${expired.id}/accept`)
            .set('Cookie', cookieFor(recipient));
        expect(acceptRes.status).toBe(400);
        expect(acceptRes.body.code).toBe('INVITE_EXPIRED');

        const stillExists = await testPrisma.pendingInvite.findUnique({
            where: { id: expired.id },
        });
        expect(stillExists).toBeNull();
    });

    it('renders APP_URL links, prefilled signup email, HTML escaping, and dynamic expiry in invite templates', () => {
        const expectedBase = config.APP_URL.replace(/\/$/, '');
        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

        const existingHtml = workspaceInviteEmailTemplate(
            '<b>Alice</b>',
            '<a href="https://evil.test">Savannah Co</a>',
            'Boss',
            'ACCOUNTANT',
            expiresAt,
        );
        expect(existingHtml).toContain(`href="${expectedBase}/team?tab=received"`);
        expect(existingHtml).toContain('7 days');
        expect(existingHtml).not.toContain('<a href="https://evil.test">');
        expect(existingHtml).toContain(
            '&lt;a href=&quot;https://evil.test&quot;&gt;Savannah Co&lt;/a&gt;',
        );

        const signupHtml = workspaceInviteSignupEmailTemplate(
            'alice@test.local',
            'Savannah Co',
            'Boss',
            'MEMBER',
            expiresAt,
        );
        expect(signupHtml).toContain(`href="${expectedBase}/signup?email=alice%40test.local"`);
        expect(signupHtml).toContain('7 days');
    });

    it('updates role on re-invite, enforces role-authority on overwrite & cancel, and writes INVITE_CANCELLED audit (Major #1)', async () => {
        const owner = await createUser({ email: 'owner-m1@test.local' });
        const hr = await createUser({ email: 'hr-m1@test.local' });
        const invitee = await createUser({ email: 'invitee-m1@test.local' });
        const business = await createWorkspace(owner.id, { name: 'Role Fix Co' });
        await addWorkspaceMember(business.id, owner.id, 'OWNER');
        await addWorkspaceMember(business.id, hr.id, 'HR');

        // Owner invites as ADMIN
        const first = await request(app)
            .post(`/api/v1/workspaces/${business.id}/members`)
            .set('Cookie', cookieFor(owner))
            .send({ email: invitee.email, role: 'ADMIN' });
        expect(first.status).toBe(200);
        expect(first.body.data.role).toBe('ADMIN');
        const inviteId = first.body.data.id as string;

        // HR cannot overwrite Owner's ADMIN invitation with MEMBER
        const hrOverwrite = await request(app)
            .post(`/api/v1/workspaces/${business.id}/members`)
            .set('Cookie', cookieFor(hr))
            .send({ email: invitee.email, role: 'MEMBER' });
        expect(hrOverwrite.status).toBe(403);

        // HR cannot cancel Owner's ADMIN invitation
        const hrCancel = await request(app)
            .delete(`/api/v1/workspaces/${business.id}/members/invites/${inviteId}`)
            .set('Cookie', cookieFor(hr));
        expect(hrCancel.status).toBe(403);

        // Owner corrects ADMIN invite to MEMBER -> recipient joins as MEMBER
        const corrected = await request(app)
            .post(`/api/v1/workspaces/${business.id}/members`)
            .set('Cookie', cookieFor(owner))
            .send({ email: invitee.email, role: 'MEMBER' });
        expect(corrected.status).toBe(200);
        expect(corrected.body.data.id).toBe(inviteId);
        expect(corrected.body.data.role).toBe('MEMBER');

        const accepted = await request(app)
            .post(`/api/v1/invites/${inviteId}/accept`)
            .set('Cookie', cookieFor(invitee));
        expect(accepted.status).toBe(200);
        expect(accepted.body.data.role).toBe('MEMBER');

        // Owner invites another user and cancels -> deleted + audited
        const second = await request(app)
            .post(`/api/v1/workspaces/${business.id}/members`)
            .set('Cookie', cookieFor(owner))
            .send({ email: 'cancelme@test.local', role: 'ACCOUNTANT' });
        expect(second.status).toBe(200);
        const cancelId = second.body.data.id as string;

        const cancelled = await request(app)
            .delete(`/api/v1/workspaces/${business.id}/members/invites/${cancelId}`)
            .set('Cookie', cookieFor(owner));
        expect(cancelled.status).toBe(200);
        expect(await testPrisma.pendingInvite.findUnique({ where: { id: cancelId } })).toBeNull();

        const audit = await testPrisma.auditLog.findFirst({
            where: { workspaceId: business.id, action: 'INVITE_CANCELLED', resourceId: cancelId },
        });
        expect(audit).not.toBeNull();
    });

    it('handles concurrent double-accept cleanly without 500 and merges legacy mixed-case duplicates on re-invite (Minor #16)', async () => {
        const owner = await createUser({ email: 'owner-m16@test.local' });
        const invitee = await createUser({ email: 'dup.user@test.local' });
        const business = await createWorkspace(owner.id, { name: 'Dup Co' });
        await addWorkspaceMember(business.id, owner.id, 'OWNER');

        // Seed two legacy mixed-case duplicate invites
        await testPrisma.pendingInvite.createMany({
            data: [
                {
                    email: 'Dup.User@Test.Local',
                    workspaceId: business.id,
                    role: 'MEMBER',
                    invitedById: owner.id,
                    token: randomUUID(),
                    expiresAt: new Date(Date.now() + 60_000),
                },
                {
                    email: 'DUP.USER@test.local',
                    workspaceId: business.id,
                    role: 'MEMBER',
                    invitedById: owner.id,
                    token: randomUUID(),
                    expiresAt: new Date(Date.now() + 60_000),
                },
            ],
        });

        // Re-inviting merges legacy duplicates cleanly into one lowercase row
        const merged = await request(app)
            .post(`/api/v1/workspaces/${business.id}/members`)
            .set('Cookie', cookieFor(owner))
            .send({ email: 'dup.user@test.local', role: 'HR' });
        expect(merged.status).toBe(200);
        expect(merged.body.data.role).toBe('HR');
        const rows = await testPrisma.pendingInvite.findMany({
            where: { workspaceId: business.id },
        });
        expect(rows).toHaveLength(1);
        expect(rows[0].email).toBe('dup.user@test.local');

        // Concurrent double-accept -> one 200 and one 404, zero 500s
        const [r1, r2] = await Promise.all([
            request(app)
                .post(`/api/v1/invites/${rows[0].id}/accept`)
                .set('Cookie', cookieFor(invitee)),
            request(app)
                .post(`/api/v1/invites/${rows[0].id}/accept`)
                .set('Cookie', cookieFor(invitee)),
        ]);
        const statuses = [r1.status, r2.status].sort();
        expect(statuses).toEqual([200, 404]);
    });

    it('serializes concurrent re-invite with accept so zero 500s or stale-role/orphan invites occur (Item #7)', async () => {
        const owner = await createUser({ email: 'owner-race7@test.local' });
        const business = await createWorkspace(owner.id, { name: 'Race7 Corp' });
        await addWorkspaceMember(business.id, owner.id, 'OWNER');

        for (let i = 0; i < 10; i += 1) {
            const invitee = await createUser({ email: `race7-${i}@test.local` });
            const initial = await request(app)
                .post(`/api/v1/workspaces/${business.id}/members`)
                .set('Cookie', cookieFor(owner))
                .send({ email: invitee.email, role: 'ADMIN' });
            expect(initial.status).toBe(200);
            const inviteId = initial.body.data.id as string;

            const [reinviteRes, acceptRes] = await Promise.all([
                request(app)
                    .post(`/api/v1/workspaces/${business.id}/members`)
                    .set('Cookie', cookieFor(owner))
                    .send({ email: invitee.email, role: 'MEMBER' }),
                request(app)
                    .post(`/api/v1/invites/${inviteId}/accept`)
                    .set('Cookie', cookieFor(invitee)),
            ]);

            expect(reinviteRes.status).toBeLessThan(500);
            expect(acceptRes.status).toBe(200);
            expect([200, 409]).toContain(reinviteRes.status);

            // If re-invite committed before accept (200), invitee MUST have joined as MEMBER, never ADMIN.
            if (reinviteRes.status === 200) {
                expect(acceptRes.body.data.role).toBe('MEMBER');
            }

            // Never leave an orphaned pending_invite after acceptance.
            const leftover = await testPrisma.pendingInvite.count({
                where: { workspaceId: business.id, email: invitee.email },
            });
            expect(leftover).toBe(0);
        }
    });

    it('deletes open pending invitations for imported members so stale Admin invites cannot survive removal (Gap #1)', async () => {
        const owner = await createUser({ email: 'owner-import@test.local' });
        const staff = await createUser({ email: 'staff-import@test.local' });
        const sourceBiz = await createWorkspace(owner.id, { name: 'Source Corp' });
        const targetBiz = await createWorkspace(owner.id, { name: 'Target Corp' });
        await addWorkspaceMember(sourceBiz.id, owner.id, 'OWNER');
        await addWorkspaceMember(sourceBiz.id, staff.id, 'MEMBER');
        await addWorkspaceMember(targetBiz.id, owner.id, 'OWNER');

        // Invite staff as ADMIN into targetBiz first
        const inv = await request(app)
            .post(`/api/v1/workspaces/${targetBiz.id}/members`)
            .set('Cookie', cookieFor(owner))
            .send({ email: staff.email, role: 'ADMIN' });
        expect(inv.status).toBe(200);
        const oldInviteId = inv.body.data.id as string;

        // Import staff as MEMBER into targetBiz -> old ADMIN invite must be deleted
        const imported = await request(app)
            .post(`/api/v1/workspaces/${targetBiz.id}/members/import`)
            .set('Cookie', cookieFor(owner))
            .send({
                sourceWorkspaceId: sourceBiz.id,
                members: [{ userId: staff.id, role: 'MEMBER' }],
            });
        expect(imported.status).toBe(200);
        expect(imported.body.data.importedCount).toBe(1);
        expect(
            await testPrisma.pendingInvite.findUnique({ where: { id: oldInviteId } }),
        ).toBeNull();

        // Remove staff and verify the old invite cannot bring them back as ADMIN
        const removed = await request(app)
            .delete(`/api/v1/workspaces/${targetBiz.id}/members/${staff.id}`)
            .set('Cookie', cookieFor(owner));
        expect(removed.status).toBe(200);

        const tryAccept = await request(app)
            .post(`/api/v1/invites/${oldInviteId}/accept`)
            .set('Cookie', cookieFor(staff));
        expect(tryAccept.status).toBe(404);
    });
});
