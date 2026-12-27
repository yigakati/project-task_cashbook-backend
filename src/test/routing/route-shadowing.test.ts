/**
 * Literal paths must not be shadowed by parameterised ones.
 *
 * Express matches routes in declaration order. A `/:taskId` declared before
 * `/assignment-requests` binds taskId to the literal string
 * "assignment-requests"; the uuid guard then rejects it and the endpoint
 * answers 400 to every caller, forever, with a validation error that names a
 * field the client never sent.
 *
 * Both cases below shipped that way. Neither threw, neither was caught by a
 * type, and the routes file carried a comment claiming the order was already
 * correct — so the only thing that can hold this is a request.
 */
import { randomUUID } from 'node:crypto';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { WorkspaceRole } from '@prisma/client';
import { resetDatabase, testPrisma } from '../setup';
import { createCashbook, createUser, createWorkspace } from '../factories';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

async function cookieFor(userId: string, email: string) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId, email, isSuperAdmin: false, jti: `test-${userId}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

let workspaceId: string;
let cashbookId: string;
let cookie: string;

beforeEach(async () => {
    await resetDatabase();
    const owner = await createUser();
    const workspace = await createWorkspace(owner.id);
    workspaceId = workspace.id;
    await testPrisma.workspaceMember.create({
        data: { workspaceId, userId: owner.id, role: WorkspaceRole.OWNER },
    });
    cashbookId = (await createCashbook(workspaceId, owner.id)).id;
    cookie = await cookieFor(owner.id, owner.email);
});

describe('task assignment requests', () => {
    it('reaches its own handler rather than GET /:taskId', async () => {
        const res = await request(app)
            .get(`/api/v1/workspaces/${workspaceId}/tasks/assignment-requests`)
            .set('Cookie', cookie);

        expect(res.status).toBe(200);
        expect(Array.isArray(res.body.data)).toBe(true);
    });

    it('accepts a taskId filter — the exact call that was 400ing', async () => {
        const taskId = '34c2ee28-9ca8-4e04-a0f7-91f407c55202';
        const res = await request(app)
            .get(`/api/v1/workspaces/${workspaceId}/tasks/assignment-requests`)
            .query({ taskId })
            .set('Cookie', cookie);

        expect(res.status).toBe(200);
    });

    it('still rejects a genuinely malformed task id', async () => {
        // The uuid guard must keep working on the route that actually has one.
        const res = await request(app)
            .get(`/api/v1/workspaces/${workspaceId}/tasks/not-a-uuid`)
            .set('Cookie', cookie);

        expect(res.status).toBe(400);
    });
});

describe('entry delete requests', () => {
    it('reaches its own handler rather than GET /:entryId/cashbook/:cashbookId', async () => {
        // Same shape, three segments deep, and with no uuid guard on the
        // shadowing route it went to Prisma with entryId = "delete-requests".
        const res = await request(app)
            .get(`/api/v1/entries/delete-requests/cashbook/${cashbookId}`)
            .set('Cookie', cookie);

        expect(res.status).toBe(200);
        expect(Array.isArray(res.body.data)).toBe(true);
    });
});

describe('invoice routes', () => {
    it('keep the literal report and settings paths ahead of /:invoiceId', async () => {
        for (const path of ['reports/summary', 'reports/overdue', 'settings/current']) {
            const res = await request(app)
                .get(`/api/v1/workspaces/${workspaceId}/invoices/${path}`)
                .set('Cookie', cookie);
            expect(res.status, path).toBe(200);
        }
    });

    it('answer 400 naming invoiceId, not a Prisma 500, when the id is not a uuid', async () => {
        // "new" is what a client sends when it opens /invoices/new as if it were an id.
        const base = `/api/v1/workspaces/${workspaceId}/invoices`;
        const calls: Array<['get' | 'patch' | 'delete' | 'post', string]> = [
            ['get', `${base}/new`],
            ['get', `${base}/not-a-uuid/document`],
            ['get', `${base}/not-a-uuid/pdf`],
            ['patch', `${base}/not-a-uuid`],
            ['delete', `${base}/not-a-uuid`],
            ['post', `${base}/not-a-uuid/send`],
            ['post', `${base}/not-a-uuid/void`],
        ];
        for (const [method, path] of calls) {
            const res = await request(app)[method](path).set('Cookie', cookie).send({});
            expect(res.status, `${method.toUpperCase()} ${path}`).toBe(400);
            expect(res.body.code).toBe('VALIDATION_ERROR');
            expect(Object.keys(res.body.errors ?? {})).toContain('invoiceId');
        }
    });

    it('still looks up a well-formed invoice id', async () => {
        const res = await request(app)
            .get(`/api/v1/workspaces/${workspaceId}/invoices/${randomUUID()}`)
            .set('Cookie', cookie);

        expect(res.status).toBe(404);
    });
});

describe('workspace ownership transfer', () => {
    const transfer = (id: string, body: object) =>
        request(app)
            .post(`/api/v1/workspaces/${id}/transfer-ownership`)
            .set('Cookie', cookie)
            .send(body);

    it('reaches its own handler, past every router mounted under /:workspaceId', async () => {
        const res = await transfer(workspaceId, { newOwnerId: randomUUID() });
        expect(res.status).toBe(400);
        expect(res.body.message).toBe('The new owner must be a member of this workspace');
    });

    it('answers 400 naming workspaceId when that is not a uuid', async () => {
        const res = await transfer('not-a-uuid', { newOwnerId: randomUUID() });
        expect(res.status).toBe(400);
        expect(Object.keys(res.body.errors ?? {})).toContain('workspaceId');
    });
});
