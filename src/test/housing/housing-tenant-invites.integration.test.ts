/**
 * Inline tenant contact linking, tenancy-contextualized invitations, and
 * automatic contact-acceptance-to-tenancy bridging — against real Postgres.
 */
import { randomUUID } from 'node:crypto';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { container } from 'tsyringe';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { addWorkspaceMember, createUser, createWorkspace } from '../factories';
import { claimPendingContactInvites } from '../../modules/contact-links/contact-links.service';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import {
    contactInviteSignupEmailTemplate,
    housingTenancyAssignedEmailTemplate,
    housingTenantConnectEmailTemplate,
    housingTenantSignupEmailTemplate,
} from '../../utils/emailTemplates';
import { config } from '../../config';

let app: import('express').Express;
type User = Awaited<ReturnType<typeof createUser>>;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

beforeEach(async () => {
    await resetDatabase();
    container.resolve(FeatureResolverService).invalidatePlatformFeatureCache({ broadcast: false });
});

const cookieFor = (user: User) =>
    `accessToken=${jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    )}`;

const createPersonalWorkspace = (ownerId: string, name = 'Personal') =>
    testPrisma.workspace.create({
        data: { name, type: 'PERSONAL', ownerId, defaultCurrency: 'UGX' },
    });

async function seedPropertyAndUnits(workspaceId: string, unitNames = ['Unit 1A']) {
    const property = await testPrisma.housingProperty.create({
        data: {
            workspaceId,
            name: 'Sunset Apartments',
            address: '12 Acacia Ave',
            currency: 'UGX',
            defaultKind: 'APARTMENT',
            defaultMonthlyRent: '1000000',
            unitLabelPrefix: 'Unit ',
            unitNumberStart: 1,
        },
    });
    const units = [];
    for (const name of unitNames) {
        units.push(
            await testPrisma.housingUnit.create({
                data: {
                    workspaceId,
                    propertyId: property.id,
                    name,
                    kind: 'APARTMENT',
                    monthlyRent: '1000000',
                    currency: 'UGX',
                },
            }),
        );
    }
    return { property, units };
}

describe('Housing inline tenant invites & contact-link bridge', () => {
    it('invites an unregistered email from createTenancy, claims on signup, and auto-bridges on contact acceptance', async () => {
        const landlord = await createUser({ email: 'landlord@test.local' });
        const biz = await createWorkspace(landlord.id, { name: 'Acme Properties' });
        await addWorkspaceMember(biz.id, landlord.id, 'OWNER');
        const { units } = await seedPropertyAndUnits(biz.id, ['Unit 4B']);

        // 1. Landlord assigns unregistered tenant by email right from createTenancy
        const createRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[0].id,
                tenantName: 'New Tenant',
                inviteEmail: '  New.Tenant@Test.Local ',
                inviteMessage: 'Welcome to Unit 4B!',
                startDate: '2026-01-01',
                monthlyRent: '1000000',
                dueDay: 1,
            });
        expect(createRes.status).toBe(200);
        const tenancyId = createRes.body.data.id as string;
        expect(createRes.body.data.pendingContactLinkRequestId).toBeTruthy();
        expect(createRes.body.data.invitationStatus).toBeNull();

        // Landlord tenancy detail exposes pendingInvite (awaiting signup)
        const detailBefore = await request(app)
            .get(`/api/v1/workspaces/${biz.id}/housing/tenancies/${tenancyId}`)
            .set('Cookie', cookieFor(landlord));
        expect(detailBefore.status).toBe(200);
        expect(detailBefore.body.data.pendingInvite).toMatchObject({
            email: 'new.tenant@test.local',
            isRegisteredUser: false,
        });

        // 2. New tenant signs up & claims pending contact invites
        const tenant = await createUser({ email: 'new.tenant@test.local' });
        const tenantPersonal = await createPersonalWorkspace(tenant.id, 'New Tenant Personal');
        const claimed = await testPrisma.$transaction((tx) =>
            claimPendingContactInvites(tx, tenant.id, tenant.email),
        );
        expect(claimed).toBe(1);

        // Incoming contact request displays the attached property & unit context
        const incomingRes = await request(app)
            .get('/api/v1/contact-links/requests/incoming')
            .set('Cookie', cookieFor(tenant));
        expect(incomingRes.status).toBe(200);
        expect(incomingRes.body.data).toHaveLength(1);
        expect(incomingRes.body.data[0].housingTenancies).toEqual([
            {
                id: tenancyId,
                tenantName: 'New Tenant',
                unit: { name: 'Unit 4B', property: { name: 'Sunset Apartments' } },
            },
        ]);
        const requestId = incomingRes.body.data[0].id as string;

        // 3. Tenant accepts the contact link -> auto-bridges tenancy to PENDING
        const acceptContactRes = await request(app)
            .post(`/api/v1/contact-links/requests/${requestId}/accept`)
            .set('Cookie', cookieFor(tenant))
            .send({ workspaceId: tenantPersonal.id });
        expect(acceptContactRes.status).toBe(200);
        expect(acceptContactRes.body.data.linkedTenancies).toEqual([
            { id: tenancyId, propertyName: 'Sunset Apartments', unitName: 'Unit 4B' },
        ]);

        // Tenancy now appears in My tenancies as PENDING and tenant can accept terms
        const myTenancies = await request(app)
            .get('/api/v1/housing/tenancies')
            .set('Cookie', cookieFor(tenant));
        expect(myTenancies.status).toBe(200);
        expect(myTenancies.body.data.data).toHaveLength(1);
        expect(myTenancies.body.data.data[0].invitationStatus).toBe('PENDING');

        const acceptTenancy = await request(app)
            .post(`/api/v1/housing/tenancies/${tenancyId}/accept`)
            .set('Cookie', cookieFor(tenant));
        expect(acceptTenancy.status).toBe(200);
        expect(acceptTenancy.body.data.accepted).toBe(true);
    });

    it('reuses a pending ContactLinkRequest across multiple units and bridges both on acceptance, while ignoring ended tenancies', async () => {
        const landlord = await createUser({ email: 'landlord2@test.local' });
        const tenant = await createUser({ email: 'existing.tenant@test.local' });
        const biz = await createWorkspace(landlord.id, { name: 'Kibo Estates' });
        await addWorkspaceMember(biz.id, landlord.id, 'OWNER');
        const tenantPersonal = await createPersonalWorkspace(tenant.id, 'Tenant Personal');
        const { units } = await seedPropertyAndUnits(biz.id, ['Unit 1', 'Unit 2', 'Unit 3']);

        // Assign existing unlinked user to Unit 1, Unit 2, and Unit 3
        const t1 = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[0].id,
                tenantName: 'Existing Tenant',
                inviteEmail: tenant.email,
                startDate: '2026-01-01',
                monthlyRent: '500000',
                dueDay: 1,
            });
        const t2 = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[1].id,
                tenantName: 'Existing Tenant',
                inviteEmail: tenant.email,
                startDate: '2026-01-01',
                monthlyRent: '600000',
                dueDay: 1,
            });
        const t3 = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[2].id,
                tenantName: 'Existing Tenant',
                inviteEmail: tenant.email,
                startDate: '2026-01-01',
                monthlyRent: '700000',
                dueDay: 1,
            });
        expect(t1.status).toBe(200);
        expect(t2.status).toBe(200);
        expect(t3.status).toBe(200);
        // All 3 reuse the single pending ContactLinkRequest cleanly
        expect(t2.body.data.pendingContactLinkRequestId).toBe(
            t1.body.data.pendingContactLinkRequestId,
        );

        // End Unit 3 before tenant accepts -> should detach and never bridge
        const endRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${t3.body.data.id}/end`)
            .set('Cookie', cookieFor(landlord))
            .send({
                endDate: '2026-01-01',
                reason: 'Cancelled before move-in',
                expectedVersion: 1,
            });
        expect(endRes.status).toBe(200);

        // Tenant accepts the single contact link -> bridges Unit 1 and Unit 2, skips Unit 3
        const requestId = t1.body.data.pendingContactLinkRequestId as string;
        const acceptRes = await request(app)
            .post(`/api/v1/contact-links/requests/${requestId}/accept`)
            .set('Cookie', cookieFor(tenant))
            .send({ workspaceId: tenantPersonal.id });
        expect(acceptRes.status).toBe(200);
        expect(acceptRes.body.data.linkedTenancies).toHaveLength(2);
        const bridgedIds = acceptRes.body.data.linkedTenancies.map((x: { id: string }) => x.id);
        expect(bridgedIds).toContain(t1.body.data.id);
        expect(bridgedIds).toContain(t2.body.data.id);
        expect(bridgedIds).not.toContain(t3.body.data.id);
    });

    it('supports invite by email on existing offline tenancies, resend, cancel, and rejects self-tenancy', async () => {
        const landlord = await createUser({ email: 'landlord3@test.local' });
        const biz = await createWorkspace(landlord.id, { name: 'Nile Homes' });
        await addWorkspaceMember(biz.id, landlord.id, 'OWNER');
        const { units } = await seedPropertyAndUnits(biz.id, ['Unit 9']);

        // Create offline tenancy first
        const offline = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[0].id,
                tenantName: 'Offline Bob',
                startDate: '2026-01-01',
                monthlyRent: '800000',
                dueDay: 1,
            });
        expect(offline.status).toBe(200);
        const tenancyId = offline.body.data.id as string;

        // Self-invite rejected
        const selfRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${tenancyId}/invite`)
            .set('Cookie', cookieFor(landlord))
            .send({ inviteEmail: landlord.email, expectedVersion: 1 });
        expect(selfRes.status).toBe(400);
        expect(selfRes.body.code).toBe('SELF_TENANCY');

        // Invite by email on existing offline tenancy
        const inviteRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${tenancyId}/invite`)
            .set('Cookie', cookieFor(landlord))
            .send({ inviteEmail: 'bob.offline@test.local', expectedVersion: 1 });
        expect(inviteRes.status).toBe(200);
        expect(inviteRes.body.data.version).toBe(2);

        // Resend refreshes expiry and increments version
        const resendRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${tenancyId}/invite/resend`)
            .set('Cookie', cookieFor(landlord))
            .send({ expectedVersion: 2 });
        expect(resendRes.status).toBe(200);
        expect(resendRes.body.data.version).toBe(3);

        // Cancel detaches tenancy and cancels orphaned pending ContactLinkRequest
        const cancelRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${tenancyId}/invite/cancel`)
            .set('Cookie', cookieFor(landlord))
            .send({ expectedVersion: 3 });
        expect(cancelRes.status).toBe(200);
        expect(cancelRes.body.data.pendingContactLinkRequestId).toBeNull();
    });

    it('escapes HTML and computes dynamic expiry days in all housing & contact templates', () => {
        const in14Days = new Date(Date.now() + 14 * 24 * 60 * 60 * 1000);
        const in30Days = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
        const signupHtml = housingTenantSignupEmailTemplate({
            senderName: 'Acme <Properties>',
            propertyName: 'Sunset & Palms',
            unitName: 'Unit "4B"',
            message: '<script>alert(1)</script>',
            signupUrl: `${config.APP_URL}/signup?email=test%40example.com`,
            expiresAt: in14Days,
            expiryDays: 14,
        });
        expect(signupHtml).toContain('Acme &lt;Properties&gt;');
        expect(signupHtml).toContain('Sunset &amp; Palms · Unit &quot;4B&quot;');
        expect(signupHtml).not.toContain('<script>');
        expect(signupHtml).toContain('14 days');

        const connectHtml = housingTenantConnectEmailTemplate({
            recipientName: 'Jane',
            senderName: 'Acme Properties',
            propertyName: 'Sunset Apartments',
            unitName: 'Unit 4B',
            message: null,
            contactsUrl: `${config.APP_URL}/settings?section=contacts`,
            expiresAt: in14Days,
            expiryDays: 14,
            needsVerification: true,
        });
        expect(connectHtml).toContain('Sunset Apartments · Unit 4B');
        expect(connectHtml).toContain('verify your account email address first');

        const assignedHtml = housingTenancyAssignedEmailTemplate({
            recipientName: 'Jane',
            senderName: 'Acme Properties',
            propertyName: 'Sunset Apartments',
            unitName: 'Unit 4B',
            reviewUrl: `${config.APP_URL}/rental-notices/123`,
        });
        expect(assignedHtml).toContain('Sunset Apartments · Unit 4B');
        expect(assignedHtml).toContain('/rental-notices/123');

        const contactHtml = contactInviteSignupEmailTemplate({
            senderName: 'Acme <Ltd>',
            message: '<b>Hi</b>',
            signupUrl: `${config.APP_URL}/signup`,
            expiresAt: in30Days,
            expiryDays: 30,
        });
        expect(contactHtml).toContain('Acme &lt;Ltd&gt;');
        expect(contactHtml).not.toContain('<b>Hi</b>');
        expect(contactHtml).toContain('30 days');
    });

    it('clears and notifies a replaced pending tenant so they cannot accept (Major #3)', async () => {
        const landlord = await createUser({ email: 'landlord-m3@test.local' });
        const tenantX = await createUser({ email: 'tenant-x@test.local' });
        const tenantY = await createUser({ email: 'tenant-y@test.local' });
        const biz = await createWorkspace(landlord.id, { name: 'Replace Homes' });
        await addWorkspaceMember(biz.id, landlord.id, 'OWNER');
        const txPersonal = await createPersonalWorkspace(tenantX.id, 'X Personal');
        const tyPersonal = await createPersonalWorkspace(tenantY.id, 'Y Personal');
        const { units } = await seedPropertyAndUnits(biz.id, ['Unit M3']);

        // Connect landlord with X first
        const reqX = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/contact-links/requests`)
            .set('Cookie', cookieFor(landlord))
            .send({ email: tenantX.email, requestedType: 'CUSTOMER' });
        await request(app)
            .post(`/api/v1/contact-links/requests/${reqX.body.data.id}/accept`)
            .set('Cookie', cookieFor(tenantX))
            .send({ workspaceId: txPersonal.id });

        // Assign tenancy to X (status: PENDING)
        const created = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[0].id,
                tenantName: 'Tenant X',
                inviteEmail: tenantX.email,
                startDate: '2026-01-01',
                monthlyRent: '500000',
                dueDay: 1,
            });
        expect(created.status).toBe(200);
        const tenancyId = created.body.data.id as string;
        expect(created.body.data.tenantUserId).toBe(tenantX.id);
        expect(created.body.data.invitationStatus).toBe('PENDING');

        // Landlord replaces X with email invite to Y
        const replaced = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${tenancyId}/invite`)
            .set('Cookie', cookieFor(landlord))
            .send({ inviteEmail: tenantY.email, expectedVersion: 1 });
        expect(replaced.status).toBe(200);
        expect(replaced.body.data.tenantUserId).toBeNull();
        expect(replaced.body.data.contactId).toBeNull();
        expect(replaced.body.data.invitationStatus).toBeNull();
        expect(replaced.body.data.pendingContactLinkRequestId).toBeTruthy();

        // X can NO LONGER accept
        const xAccept = await request(app)
            .post(`/api/v1/housing/tenancies/${tenancyId}/accept`)
            .set('Cookie', cookieFor(tenantX));
        expect(xAccept.status).toBe(404);

        // X received a withdrawal notification with NO dead link to the tenancy page (Item #9)
        const withdrawalNotice = await testPrisma.notification.findFirst({
            where: { userId: tenantX.id, title: 'Tenancy invitation withdrawn' },
        });
        expect(withdrawalNotice).not.toBeNull();
        expect(withdrawalNotice!.entityType).toBeNull();
        expect(withdrawalNotice!.entityId).toBeNull();

        // Y accepts contact request and accepts the tenancy cleanly
        const yReqId = replaced.body.data.pendingContactLinkRequestId as string;
        const yConnect = await request(app)
            .post(`/api/v1/contact-links/requests/${yReqId}/accept`)
            .set('Cookie', cookieFor(tenantY))
            .send({ workspaceId: tyPersonal.id });
        expect(yConnect.status).toBe(200);
        expect(yConnect.body.data.linkedTenancies).toHaveLength(1);

        const yAccept = await request(app)
            .post(`/api/v1/housing/tenancies/${tenancyId}/accept`)
            .set('Cookie', cookieFor(tenantY));
        expect(yAccept.status).toBe(200);
    });

    it('enforces entryRecipient signatory across lookup, invite, and acceptance so staff members are not routed to business owner (Major #5)', async () => {
        const landlord = await createUser({ email: 'landlord-m5@test.local' });
        const bizOwner = await createUser({ email: 'biz-owner-m5@test.local' });
        const staffMember = await createUser({ email: 'staff-m5@test.local' });

        const landlordWs = await createWorkspace(landlord.id, { name: 'Landlord Co' });
        await addWorkspaceMember(landlordWs.id, landlord.id, 'OWNER');

        const tenantBiz = await createWorkspace(bizOwner.id, { name: 'Client Org' });
        await addWorkspaceMember(tenantBiz.id, bizOwner.id, 'OWNER');
        await addWorkspaceMember(tenantBiz.id, staffMember.id, 'ADMIN');
        const staffPersonal = await createPersonalWorkspace(staffMember.id, 'Staff Personal');

        const { units } = await seedPropertyAndUnits(landlordWs.id, ['Unit M5']);

        // Landlord links with Client Org via bizOwner
        const ownerReq = await request(app)
            .post(`/api/v1/workspaces/${landlordWs.id}/contact-links/requests`)
            .set('Cookie', cookieFor(landlord))
            .send({ email: bizOwner.email, requestedType: 'CUSTOMER' });
        await request(app)
            .post(`/api/v1/contact-links/requests/${ownerReq.body.data.id}/accept`)
            .set('Cookie', cookieFor(bizOwner))
            .send({ workspaceId: tenantBiz.id });

        // Lookup for staffMember must NOT say alreadyConnected
        const lookup = await request(app)
            .get(`/api/v1/workspaces/${landlordWs.id}/contact-links/lookup`)
            .query({ email: staffMember.email })
            .set('Cookie', cookieFor(landlord));
        expect(lookup.status).toBe(200);
        expect(lookup.body.data.alreadyConnected).toBe(false);

        // Landlord invites staffMember by email
        const tenancyRes = await request(app)
            .post(`/api/v1/workspaces/${landlordWs.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[0].id,
                tenantName: 'Staff Member',
                inviteEmail: staffMember.email,
                startDate: '2026-01-01',
                monthlyRent: '600000',
                dueDay: 1,
            });
        expect(tenancyRes.status).toBe(200);
        const reqId = tenancyRes.body.data.pendingContactLinkRequestId as string;
        const tenancyId = tenancyRes.body.data.id as string;
        expect(reqId).toBeTruthy();

        // Staff member trying to accept using Client Org (linked via bizOwner) gets 409 and request stays PENDING
        const wrongAccept = await request(app)
            .post(`/api/v1/contact-links/requests/${reqId}/accept`)
            .set('Cookie', cookieFor(staffMember))
            .send({ workspaceId: tenantBiz.id });
        expect(wrongAccept.status).toBe(409);
        expect(wrongAccept.body.code).toBe('WORKSPACE_LINKED_TO_OTHER_USER');

        // Staff member retries with their Personal workspace -> bridges and accepts cleanly!
        const goodAccept = await request(app)
            .post(`/api/v1/contact-links/requests/${reqId}/accept`)
            .set('Cookie', cookieFor(staffMember))
            .send({ workspaceId: staffPersonal.id });
        expect(goodAccept.status).toBe(200);
        expect(goodAccept.body.data.linkedTenancies).toHaveLength(1);

        const acceptTenancy = await request(app)
            .post(`/api/v1/housing/tenancies/${tenancyId}/accept`)
            .set('Cookie', cookieFor(staffMember));
        expect(acceptTenancy.status).toBe(200);
    });

    it('never attaches to soft-deleted contacts and reactivates an inactive linked contact (Major #6)', async () => {
        const landlord = await createUser({ email: 'landlord-m6@test.local' });
        const tenant = await createUser({ email: 'deleted-contact@test.local' });
        const biz = await createWorkspace(landlord.id, { name: 'Clean Contacts Ltd' });
        await addWorkspaceMember(biz.id, landlord.id, 'OWNER');
        const tenantPersonal = await createPersonalWorkspace(tenant.id, 'Tenant Personal');
        const { units } = await seedPropertyAndUnits(biz.id, ['Unit M6']);

        // Landlord previously deleted a manual contact with tenant's email
        const deletedManual = await testPrisma.contact.create({
            data: {
                workspaceId: biz.id,
                name: 'Deleted Old Row',
                email: tenant.email,
                type: 'CUSTOMER',
                isActive: false,
            },
        });

        const tenancyRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[0].id,
                tenantName: 'Active Tenant',
                inviteEmail: tenant.email,
                startDate: '2026-01-01',
                monthlyRent: '700000',
                dueDay: 1,
            });
        expect(tenancyRes.status).toBe(200);
        const reqId = tenancyRes.body.data.pendingContactLinkRequestId as string;
        const tenancyId = tenancyRes.body.data.id as string;

        const acceptLink = await request(app)
            .post(`/api/v1/contact-links/requests/${reqId}/accept`)
            .set('Cookie', cookieFor(tenant))
            .send({ workspaceId: tenantPersonal.id });
        expect(acceptLink.status).toBe(200);
        expect(acceptLink.body.data.requesterContact.id).not.toBe(deletedManual.id);
        expect(acceptLink.body.data.requesterContact.isActive).toBe(true);

        const acceptTenancy = await request(app)
            .post(`/api/v1/housing/tenancies/${tenancyId}/accept`)
            .set('Cookie', cookieFor(tenant));
        expect(acceptTenancy.status).toBe(200);
    });

    it('handles concurrent accept+resend, concurrent dual-property invites, expired refresh, ordinary request preservation, move-out cleanup, decline trace, and platform rollback (Minors #7-#12)', async () => {
        const landlord = await createUser({ email: 'landlord-minors@test.local' });
        const biz = await createWorkspace(landlord.id, { name: 'Resilient Estates' });
        await addWorkspaceMember(biz.id, landlord.id, 'OWNER');
        const { units } = await seedPropertyAndUnits(biz.id, [
            'Unit 7A',
            'Unit 7B',
            'Unit 8A',
            'Unit 8B',
            'Unit 9A',
            'Unit 10A',
            'Unit 10B',
            'Unit 12A',
        ]);

        // Minor #7: concurrent email invites to the same brand-new email share one request with zero 500s
        const [c1, c2] = await Promise.all([
            request(app)
                .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
                .set('Cookie', cookieFor(landlord))
                .set('Idempotency-Key', randomUUID())
                .send({
                    unitId: units[0].id,
                    tenantName: 'Race Tenant',
                    inviteEmail: 'race.dual@test.local',
                    startDate: '2026-01-01',
                    monthlyRent: '400000',
                    dueDay: 1,
                }),
            request(app)
                .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
                .set('Cookie', cookieFor(landlord))
                .set('Idempotency-Key', randomUUID())
                .send({
                    unitId: units[1].id,
                    tenantName: 'Race Tenant',
                    inviteEmail: 'race.dual@test.local',
                    startDate: '2026-01-01',
                    monthlyRent: '450000',
                    dueDay: 1,
                }),
        ]);
        expect(c1.status).toBe(200);
        expect(c2.status).toBe(200);
        expect(c1.body.data.pendingContactLinkRequestId).toBe(
            c2.body.data.pendingContactLinkRequestId,
        );

        // Minor #7: concurrent accept + resend never 500s / deadlocks
        const raceUser = await createUser({ email: 'race.dual@test.local' });
        const racePersonal = await createPersonalWorkspace(raceUser.id, 'Race Personal');
        await testPrisma.$transaction((tx) =>
            claimPendingContactInvites(tx, raceUser.id, raceUser.email),
        );
        const [accRes, resRes] = await Promise.all([
            request(app)
                .post(
                    `/api/v1/contact-links/requests/${c1.body.data.pendingContactLinkRequestId}/accept`,
                )
                .set('Cookie', cookieFor(raceUser))
                .send({ workspaceId: racePersonal.id }),
            request(app)
                .post(
                    `/api/v1/workspaces/${biz.id}/housing/tenancies/${c1.body.data.id}/invite/resend`,
                )
                .set('Cookie', cookieFor(landlord))
                .send({ expectedVersion: 1 }),
        ]);
        expect(accRes.status).toBe(200);
        expect([200, 409]).toContain(resRes.status);

        // Minor #8: expired invite refreshed in place when assigning a second unit (first unit stays linked)
        const u8a = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[2].id,
                tenantName: 'Expired Duo',
                inviteEmail: 'expired.duo@test.local',
                startDate: '2026-01-01',
                monthlyRent: '400000',
                dueDay: 1,
            });
        const u8ReqId = u8a.body.data.pendingContactLinkRequestId as string;
        await testPrisma.contactLinkRequest.update({
            where: { id: u8ReqId },
            data: { expiresAt: new Date(Date.now() - 60_000) },
        });
        const u8b = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[3].id,
                tenantName: 'Expired Duo',
                inviteEmail: 'expired.duo@test.local',
                startDate: '2026-01-01',
                monthlyRent: '400000',
                dueDay: 1,
            });
        expect(u8b.status).toBe(200);
        expect(u8b.body.data.pendingContactLinkRequestId).toBe(u8ReqId);

        // Minor #9: reusing an ordinary 30-day contact request never shortens expiry and cancel leaves it alive
        const ordUser = await createUser({ email: 'ordinary30@test.local' });
        const ordReq = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/contact-links/requests`)
            .set('Cookie', cookieFor(landlord))
            .send({ email: ordUser.email, requestedType: 'CUSTOMER' });
        const originalExpiry = new Date(ordReq.body.data.expiresAt).getTime();

        const u9 = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[4].id,
                tenantName: 'Ordinary Contact',
                inviteEmail: ordUser.email,
                startDate: '2026-01-01',
                monthlyRent: '400000',
                dueDay: 1,
            });
        expect(u9.body.data.pendingContactLinkRequestId).toBe(ordReq.body.data.id);

        await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${u9.body.data.id}/invite/resend`)
            .set('Cookie', cookieFor(landlord))
            .send({ expectedVersion: 1 });
        const afterResendReq = await testPrisma.contactLinkRequest.findUniqueOrThrow({
            where: { id: ordReq.body.data.id },
        });
        expect(afterResendReq.expiresAt.getTime()).toBeGreaterThanOrEqual(originalExpiry - 1000);

        await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${u9.body.data.id}/invite/cancel`)
            .set('Cookie', cookieFor(landlord))
            .send({ expectedVersion: 2 });
        const afterCancelReq = await testPrisma.contactLinkRequest.findUniqueOrThrow({
            where: { id: ordReq.body.data.id },
        });
        expect(afterCancelReq.status).toBe('PENDING');

        // Minor #10: move-out cancels orphaned Housing request; decline leaves trace + audit
        const moveOutUser = await createUser({ email: 'moveout10@test.local' });
        const u10a = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[5].id,
                tenantName: 'Move Out',
                inviteEmail: moveOutUser.email,
                startDate: '2026-01-01',
                monthlyRent: '400000',
                dueDay: 1,
            });
        const moveOutReqId = u10a.body.data.pendingContactLinkRequestId as string;
        await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${u10a.body.data.id}/end`)
            .set('Cookie', cookieFor(landlord))
            .send({
                endDate: '2026-01-01',
                reason: 'Cancelled before move-in',
                expectedVersion: 1,
            });
        const afterEndReq = await testPrisma.contactLinkRequest.findUniqueOrThrow({
            where: { id: moveOutReqId },
        });
        expect(afterEndReq.status).toBe('CANCELLED');

        const decliner = await createUser({ email: 'decliner10@test.local' });
        const u10b = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[6].id,
                tenantName: 'Decliner',
                inviteEmail: decliner.email,
                startDate: '2026-01-01',
                monthlyRent: '400000',
                dueDay: 1,
            });
        const decReqId = u10b.body.data.pendingContactLinkRequestId as string;
        await request(app)
            .post(`/api/v1/contact-links/requests/${decReqId}/decline`)
            .set('Cookie', cookieFor(decliner))
            .send({ reason: 'Wrong apartment' });

        const declinedDetail = await request(app)
            .get(`/api/v1/workspaces/${biz.id}/housing/tenancies/${u10b.body.data.id}`)
            .set('Cookie', cookieFor(landlord));
        expect(declinedDetail.status).toBe(200);
        expect(declinedDetail.body.data.declinedInvite).toMatchObject({
            email: decliner.email,
            reason: 'Wrong apartment',
        });
        const declineAudit = await testPrisma.auditLog.findFirst({
            where: {
                workspaceId: biz.id,
                resourceId: u10b.body.data.id,
                action: 'HOUSING_TENANT_INVITE_DECLINED',
            },
        });
        expect(declineAudit).not.toBeNull();

        // Minor #12: platform-wide HOUSING rollback holds tenancy notifications & linkedTenancies CTA
        const rolledUser = await createUser({ email: 'rollback12@test.local' });
        const rolledPersonal = await createPersonalWorkspace(rolledUser.id, 'Rolled Personal');
        const u12 = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[7].id,
                tenantName: 'Rollback Tenant',
                inviteEmail: rolledUser.email,
                startDate: '2026-01-01',
                monthlyRent: '400000',
                dueDay: 1,
            });
        const u12ReqId = u12.body.data.pendingContactLinkRequestId as string;
        await testPrisma.platformFeature.update({
            where: { key: 'HOUSING' },
            data: { lifecycle: 'ROLLED_BACK', statusMessage: 'Maintenance' },
        });
        container
            .resolve(FeatureResolverService)
            .invalidatePlatformFeatureCache({ broadcast: false });
        try {
            const rolledAccept = await request(app)
                .post(`/api/v1/contact-links/requests/${u12ReqId}/accept`)
                .set('Cookie', cookieFor(rolledUser))
                .send({ workspaceId: rolledPersonal.id });
            expect(rolledAccept.status).toBe(200);
            expect(rolledAccept.body.data.linkedTenancies).toEqual([]);
            const heldNotice = await testPrisma.notification.findFirst({
                where: { userId: rolledUser.id, type: 'HOUSING_INVITATION' },
            });
            expect(heldNotice).toBeNull();
            // Item #4: audit entry records invitationHeld and landlord gets resend guidance
            const heldAudit = await testPrisma.auditLog.findFirst({
                where: {
                    workspaceId: biz.id,
                    resourceId: u12.body.data.id,
                    action: 'HOUSING_TENANT_INVITED',
                },
            });
            expect((heldAudit?.details as { invitationHeld?: boolean })?.invitationHeld).toBe(true);
        } finally {
            await testPrisma.platformFeature.update({
                where: { key: 'HOUSING' },
                data: { lifecycle: 'PUBLISHED', statusMessage: null },
            });
            container
                .resolve(FeatureResolverService)
                .invalidatePlatformFeatureCache({ broadcast: false });
        }
    });

    it('renews expired contact requests, protects STAFF contacts, serializes simultaneous contact+housing invites, and blocks inviting ended tenancies (Items #2, #5, #6, #8)', async () => {
        const landlord = await createUser({ email: 'landlord-r2@test.local' });
        const biz = await createWorkspace(landlord.id, { name: 'Round Two Homes' });
        await addWorkspaceMember(biz.id, landlord.id, 'OWNER');
        const { units } = await seedPropertyAndUnits(biz.id, ['Unit R2A', 'Unit R2B', 'Unit R2C']);

        // Item #2: an expired ordinary contact request is renewed in place rather than returning 409
        const expTarget = await createUser({ email: 'expired-renew@test.local' });
        const firstReq = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/contact-links/requests`)
            .set('Cookie', cookieFor(landlord))
            .send({ email: expTarget.email, requestedType: 'CUSTOMER' });
        expect(firstReq.status).toBe(201);
        await testPrisma.contactLinkRequest.update({
            where: { id: firstReq.body.data.id },
            data: { expiresAt: new Date(Date.now() - 60_000) },
        });

        const renewedReq = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/contact-links/requests`)
            .set('Cookie', cookieFor(landlord))
            .send({ email: expTarget.email, requestedType: 'VENDOR', message: 'Renewed' });
        expect(renewedReq.status).toBe(201);
        expect(renewedReq.body.data.id).toBe(firstReq.body.data.id);
        expect(renewedReq.body.data.requestedType).toBe('VENDOR');
        expect(new Date(renewedReq.body.data.expiresAt).getTime()).toBeGreaterThan(Date.now());

        // Item #5: a STAFF member who is also a tenant keeps their STAFF contact untouched
        const staffTenant = await createUser({ email: 'staff-also-tenant@test.local' });
        const staffPersonal = await createPersonalWorkspace(staffTenant.id, 'Staff Personal');
        const staffContact = await testPrisma.contact.create({
            data: {
                workspaceId: biz.id,
                name: 'Staff Member',
                email: staffTenant.email,
                type: 'STAFF',
                userId: staffTenant.id,
            },
        });
        const staffTenancy = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[0].id,
                tenantName: 'Staff Member',
                inviteEmail: staffTenant.email,
                startDate: '2026-01-01',
                monthlyRent: '500000',
                dueDay: 1,
            });
        expect(staffTenancy.status).toBe(200);
        const staffAcc = await request(app)
            .post(
                `/api/v1/contact-links/requests/${staffTenancy.body.data.pendingContactLinkRequestId}/accept`,
            )
            .set('Cookie', cookieFor(staffTenant))
            .send({ workspaceId: staffPersonal.id });
        expect(staffAcc.status).toBe(200);
        expect(staffAcc.body.data.requesterContact.id).not.toBe(staffContact.id);
        const reloadedStaff = await testPrisma.contact.findUniqueOrThrow({
            where: { id: staffContact.id },
        });
        expect(reloadedStaff.type).toBe('STAFF');
        expect(reloadedStaff.contactLinkId).toBeNull();

        // Item #6: simultaneous ordinary contact request and housing invite to same address never 500s
        const [contactRace, housingRace] = await Promise.all([
            request(app)
                .post(`/api/v1/workspaces/${biz.id}/contact-links/requests`)
                .set('Cookie', cookieFor(landlord))
                .send({ email: 'simultaneous-race@test.local', requestedType: 'CUSTOMER' }),
            request(app)
                .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
                .set('Cookie', cookieFor(landlord))
                .set('Idempotency-Key', randomUUID())
                .send({
                    unitId: units[1].id,
                    tenantName: 'Simultaneous',
                    inviteEmail: 'simultaneous-race@test.local',
                    startDate: '2026-01-01',
                    monthlyRent: '500000',
                    dueDay: 1,
                }),
        ]);
        expect(contactRace.status).toBeLessThan(500);
        expect(housingRace.status).toBe(200);
        expect([201, 409]).toContain(contactRace.status);

        // Item #8: ended tenancy refuses tenant invitations on the server
        const endedTen = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies`)
            .set('Cookie', cookieFor(landlord))
            .set('Idempotency-Key', randomUUID())
            .send({
                unitId: units[2].id,
                tenantName: 'Ended Offline',
                startDate: '2026-01-01',
                monthlyRent: '500000',
                dueDay: 1,
            });
        expect(endedTen.status).toBe(200);
        const endRes = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${endedTen.body.data.id}/end`)
            .set('Cookie', cookieFor(landlord))
            .send({ endDate: '2026-01-01', reason: 'Cancelled', expectedVersion: 1 });
        expect(endRes.status).toBe(200);

        const inviteEnded = await request(app)
            .post(`/api/v1/workspaces/${biz.id}/housing/tenancies/${endedTen.body.data.id}/invite`)
            .set('Cookie', cookieFor(landlord))
            .send({ inviteEmail: 'late@test.local', expectedVersion: 2 });
        expect(inviteEnded.status).toBe(409);
    });
});
