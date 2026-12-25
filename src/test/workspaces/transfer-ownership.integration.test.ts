/**
 * Handing a business to another member — against real Postgres.
 *
 * What is protected: only the owner can do it, both roles change or neither
 * does, and the recipient takes the business into their own account, so their
 * plan's limit and their own business names still hold.
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { addWorkspaceMember, createCashbook, createUser, createWorkspace } from '../factories';
import { config } from '../../config';

let app: import('express').Express;
type User = Awaited<ReturnType<typeof createUser>>;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

const enforced = config.PLAN_LIMITS_ENFORCED;
const setEnforced = (on: boolean) => {
    (config as { PLAN_LIMITS_ENFORCED: boolean }).PLAN_LIMITS_ENFORCED = on;
};

beforeEach(async () => {
    await resetDatabase();
    setEnforced(false);
});
afterEach(() => setEnforced(enforced));

const cookieFor = (user: User) =>
    `accessToken=${jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    )}`;

const transfer = (as: User, workspaceId: string, body: object) =>
    request(app)
        .post(`/api/v1/workspaces/${workspaceId}/transfer-ownership`)
        .set('Cookie', cookieFor(as))
        .send(body);

/** A business with an owner, an admin and a plain member. */
async function business(name = 'Acme Ltd') {
    const owner = await createUser();
    const admin = await createUser();
    const member = await createUser();
    const workspace = await createWorkspace(owner.id, { name });
    await addWorkspaceMember(workspace.id, owner.id, 'OWNER');
    await addWorkspaceMember(workspace.id, admin.id, 'ADMIN');
    await addWorkspaceMember(workspace.id, member.id, 'MEMBER');
    return { owner, admin, member, workspace };
}

const roles = async (workspaceId: string) =>
    Object.fromEntries(
        (await testPrisma.workspaceMember.findMany({ where: { workspaceId } })).map((m) => [m.userId, m.role]),
    );

const transfersLogged = () =>
    testPrisma.auditLog.count({ where: { action: 'WORKSPACE_OWNERSHIP_TRANSFERRED' } });

/** Nothing moved: same owner, same roles, nothing in the audit log. */
async function expectUnchanged(b: Awaited<ReturnType<typeof business>>) {
    const row = await testPrisma.workspace.findUniqueOrThrow({ where: { id: b.workspace.id } });
    expect(row.ownerId).toBe(b.owner.id);
    expect(await roles(b.workspace.id)).toMatchObject({
        [b.owner.id]: 'OWNER',
        [b.admin.id]: 'ADMIN',
        [b.member.id]: 'MEMBER',
    });
    expect(await transfersLogged()).toBe(0);
}

describe('a transfer by the owner', () => {
    it('swaps the owner and both roles, and records it', async () => {
        const { owner, admin, member, workspace } = await business();

        const res = await transfer(owner, workspace.id, { newOwnerId: member.id });

        expect(res.status).toBe(200);
        expect(res.body.data).toMatchObject({
            id: workspace.id,
            ownerId: member.id,
            owner: { id: member.id, email: member.email },
            memberRole: 'ADMIN',
            logoUrl: null,
        });
        expect(res.body.data).toHaveProperty('accentColor');
        expect(res.body.data.resolvedFeatures.PROJECTS_TASKS.enabled).toBe(true);
        expect(res.body.data.owner).not.toHaveProperty('passwordHash');

        const row = await testPrisma.workspace.findUniqueOrThrow({ where: { id: workspace.id } });
        expect(row.ownerId).toBe(member.id);
        expect(await roles(workspace.id)).toEqual({
            [owner.id]: 'ADMIN',
            [admin.id]: 'ADMIN',
            [member.id]: 'OWNER',
        });

        const log = await testPrisma.auditLog.findMany({
            where: { action: 'WORKSPACE_OWNERSHIP_TRANSFERRED' },
        });
        expect(log).toHaveLength(1);
        expect(log[0]).toMatchObject({
            userId: owner.id,
            workspaceId: workspace.id,
            resource: 'workspace',
            resourceId: workspace.id,
            details: { fromOwnerId: owner.id, toOwnerId: member.id, workspaceName: 'Acme Ltd' },
        });
    });

    it('moves the business between the two lists, with the old owner an admin', async () => {
        const { owner, member, workspace } = await business();
        await transfer(owner, workspace.id, { newOwnerId: member.id });
        const list = async (user: User) =>
            (await request(app).get('/api/v1/workspaces').set('Cookie', cookieFor(user))).body.data;

        expect((await list(member)).owned.map((w: { id: string }) => w.id)).toEqual([workspace.id]);
        const old = await list(owner);
        expect(old.owned).toEqual([]);
        expect(old.member).toMatchObject([{ id: workspace.id, memberRole: 'ADMIN' }]);
    });

    it('keeps an owner who never had a membership row on as an admin', async () => {
        const owner = await createUser();
        const member = await createUser();
        const workspace = await createWorkspace(owner.id);
        await addWorkspaceMember(workspace.id, member.id);

        expect((await transfer(owner, workspace.id, { newOwnerId: member.id })).status).toBe(200);
        expect(await roles(workspace.id)).toEqual({ [owner.id]: 'ADMIN', [member.id]: 'OWNER' });
    });

    it('gives the new owner full access to a book they could only view', async () => {
        const { owner, member, workspace } = await business();
        const book = await createCashbook(workspace.id, owner.id);
        await testPrisma.cashbookMember.create({
            data: { cashbookId: book.id, userId: member.id, role: 'VIEWER' },
        });
        const rename = () =>
            request(app)
                .patch(`/api/v1/cashbooks/${book.id}`)
                .set('Cookie', cookieFor(member))
                .send({ name: 'Renamed' });
        expect((await rename()).status).toBe(403);

        await transfer(owner, workspace.id, { newOwnerId: member.id });

        expect((await rename()).status).toBe(200);
    });

    it('can be handed back, and only by the new owner', async () => {
        const { owner, member, workspace } = await business();
        await transfer(owner, workspace.id, { newOwnerId: member.id });

        expect((await transfer(owner, workspace.id, { newOwnerId: owner.id })).status).toBe(403);
        expect((await transfer(member, workspace.id, { newOwnerId: owner.id })).status).toBe(200);
        expect(await roles(workspace.id)).toMatchObject({ [owner.id]: 'OWNER', [member.id]: 'ADMIN' });
    });
});

describe('who and what it refuses', () => {
    it('refuses an admin, a member and an outsider with 403', async () => {
        const b = await business();
        for (const caller of [b.admin, b.member, await createUser()]) {
            const res = await transfer(caller, b.workspace.id, { newOwnerId: b.admin.id });
            expect(res.status).toBe(403);
            expect(res.body.message).toBe('Only the workspace owner can transfer ownership');
        }
        await expectUnchanged(b);
    });

    it('refuses a personal workspace', async () => {
        const owner = await createUser();
        const member = await createUser();
        const personal = await testPrisma.workspace.create({
            data: { name: 'Mine', type: 'PERSONAL', ownerId: owner.id, defaultCurrency: 'UGX' },
        });
        await addWorkspaceMember(personal.id, member.id);

        const res = await transfer(owner, personal.id, { newOwnerId: member.id });
        expect(res.status).toBe(400);
        expect(res.body.code).toBe('INVALID_OPERATION');
    });

    it('refuses the current owner and someone who is not a member', async () => {
        const b = await business();
        for (const newOwnerId of [b.owner.id, (await createUser()).id, randomUUID()]) {
            const res = await transfer(b.owner, b.workspace.id, { newOwnerId });
            expect(res.status).toBe(400);
            expect(res.body.code).toBe('INVALID_OPERATION');
        }
        await expectUnchanged(b);
    });

    it.each([
        ['suspended', { isActive: false }],
        ['deleted', { deletedAt: new Date() }],
    ])('refuses a member whose account is %s', async (_, data) => {
        const b = await business();
        await testPrisma.user.update({ where: { id: b.member.id }, data });
        const res = await transfer(b.owner, b.workspace.id, { newOwnerId: b.member.id });
        expect(res.status).toBe(400);
        await expectUnchanged(b);
    });

    it('answers 404 for a workspace that is deleted or does not exist', async () => {
        const { owner, member, workspace } = await business();
        await testPrisma.workspace.update({ where: { id: workspace.id }, data: { isActive: false } });
        for (const id of [workspace.id, randomUUID()]) {
            expect((await transfer(owner, id, { newOwnerId: member.id })).status).toBe(404);
        }
    });

    it('checks what it is sent, and needs a signed-in caller', async () => {
        const b = await business();
        const bad = [{}, { newOwnerId: 'nope' }, { newOwnerId: b.member.id, role: 'OWNER' }];
        for (const body of bad) {
            expect((await transfer(b.owner, b.workspace.id, body)).status).toBe(400);
        }
        const anonymous = await request(app)
            .post(`/api/v1/workspaces/${b.workspace.id}/transfer-ownership`)
            .send({ newOwnerId: b.member.id });
        expect(anonymous.status).toBe(401);
        await expectUnchanged(b);
    });
});

describe('the new owner’s own business names', () => {
    it('refuses a name they already use, whatever its case or spacing', async () => {
        const b = await business('Acme Ltd');
        await createWorkspace(b.member.id, { name: ' acme   LTD ' });

        const res = await transfer(b.owner, b.workspace.id, { newOwnerId: b.member.id });
        expect(res.status).toBe(409);
        expect(res.body).toMatchObject({
            code: 'DUPLICATE_WORKSPACE_NAME',
            message:
                'The selected member already owns a business workspace named "Acme Ltd". '
                + 'Rename this workspace before transferring ownership.',
        });
        await expectUnchanged(b);
    });

    it('allows it when their namesake is personal or deleted', async () => {
        const { owner, member, workspace } = await business();
        await testPrisma.workspace.createMany({
            data: [
                { name: 'Acme Ltd', type: 'PERSONAL', ownerId: member.id, defaultCurrency: 'UGX' },
                { name: 'Acme Ltd', type: 'BUSINESS', ownerId: member.id, defaultCurrency: 'UGX', isActive: false },
            ],
        });
        expect((await transfer(owner, workspace.id, { newOwnerId: member.id })).status).toBe(200);
    });

    it('gives one of two namesakes arriving at once a clean 409', async () => {
        const one = await business();
        const two = await business();
        await addWorkspaceMember(two.workspace.id, one.member.id);

        const results = await Promise.all([
            transfer(one.owner, one.workspace.id, { newOwnerId: one.member.id }),
            transfer(two.owner, two.workspace.id, { newOwnerId: one.member.id }),
        ]);
        expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
        expect(results.find((r) => r.status === 409)!.body).toMatchObject({
            code: 'DUPLICATE_WORKSPACE_NAME',
            message: expect.stringMatching(/^The selected member already owns/),
        });
    });
});

describe('the new owner’s plan', () => {
    it('refuses a member already at their limit, and only while limits are enforced', async () => {
        const b = await business();
        // The free plan allows one business.
        await createWorkspace(b.member.id, { name: 'Their own' });
        setEnforced(true);

        const refused = await transfer(b.owner, b.workspace.id, { newOwnerId: b.member.id });
        expect(refused.status).toBe(403);
        expect(refused.body).toMatchObject({
            code: 'PLAN_WORKSPACE_LIMIT',
            message: "The selected member has reached their plan's business workspace limit.",
        });
        await expectUnchanged(b);

        const toAdmin = await transfer(b.owner, b.workspace.id, { newOwnerId: b.admin.id });
        expect(toAdmin.status).toBe(200);

        setEnforced(false);
        const unlimited = await transfer(b.admin, b.workspace.id, { newOwnerId: b.member.id });
        expect(unlimited.status).toBe(200);
    });

    it('lets one of two transfers racing for the last place through', async () => {
        const one = await business('One');
        const two = await business('Two');
        await addWorkspaceMember(two.workspace.id, one.member.id);
        setEnforced(true);

        const results = await Promise.all([
            transfer(one.owner, one.workspace.id, { newOwnerId: one.member.id }),
            transfer(two.owner, two.workspace.id, { newOwnerId: one.member.id }),
        ]);
        expect(results.map((r) => r.status).sort()).toEqual([200, 403]);
        expect(await testPrisma.workspace.count({ where: { ownerId: one.member.id } })).toBe(1);
    });
});

describe('at the same time', () => {
    it('lets only one of two transfers of the same business win', async () => {
        const { owner, admin, member, workspace } = await business();
        const results = await Promise.all([
            transfer(owner, workspace.id, { newOwnerId: admin.id }),
            transfer(owner, workspace.id, { newOwnerId: member.id }),
        ]);
        expect(results.map((r) => r.status).sort()).toEqual([200, 403]);

        const now = await roles(workspace.id);
        const { ownerId } = await testPrisma.workspace.findUniqueOrThrow({ where: { id: workspace.id } });
        expect(Object.entries(now).filter(([, role]) => role === 'OWNER')).toEqual([[ownerId, 'OWNER']]);
        expect(await transfersLogged()).toBe(1);
    });
});
