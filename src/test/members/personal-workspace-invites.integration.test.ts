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
import { workspaceInviteEmailTemplate, workspaceInviteSignupEmailTemplate } from '../../utils/emailTemplates';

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

        const stillExists = await testPrisma.pendingInvite.findUnique({ where: { id: expired.id } });
        expect(stillExists).toBeNull();
    });

    it('renders APP_URL links and 7-day expiry date in both invite email templates', () => {
        const expectedBase = config.APP_URL.replace(/\/$/, '');
        const expiresAt = new Date('2027-01-05T12:00:00.000Z');

        const existingHtml = workspaceInviteEmailTemplate(
            'Alice',
            'Savannah Co',
            'Boss',
            'ACCOUNTANT',
            expiresAt,
        );
        expect(existingHtml).toContain(`href="${expectedBase}/team?tab=received"`);
        expect(existingHtml).toContain('7 days');
        expect(existingHtml).toContain('Jan 5, 2027');

        const signupHtml = workspaceInviteSignupEmailTemplate(
            'alice@test.local',
            'Savannah Co',
            'Boss',
            'MEMBER',
            expiresAt,
        );
        expect(signupHtml).toContain(`href="${expectedBase}/signup"`);
        expect(signupHtml).toContain('7 days');
        expect(signupHtml).toContain('Jan 5, 2027');
    });
});
