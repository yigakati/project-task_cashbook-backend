import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { WorkspaceRole } from '@prisma/client';
import { resetDatabase, testPrisma } from '../setup';
import {
    addWorkspaceMember,
    createCashbook,
    createOpenWorkSession,
    createUser,
    createWorkspace,
} from '../factories';
import { StorageService } from '../../modules/files/storage.service';
import { MembersService } from '../../modules/members/members.service';
import { resolveService } from '../container';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

beforeEach(resetDatabase);
afterEach(() => vi.restoreAllMocks());

async function cookieFor(user: { id: string; email: string }) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${user.id}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

describe('member removal respects management boundaries', () => {
    it.each([
        [WorkspaceRole.HR, WorkspaceRole.ADMIN],
        [WorkspaceRole.HR, WorkspaceRole.ACCOUNTANT],
        [WorkspaceRole.ACCOUNTANT, WorkspaceRole.ADMIN],
        [WorkspaceRole.GENERAL_MANAGER, WorkspaceRole.ACCOUNTANT],
        [WorkspaceRole.ADMIN, WorkspaceRole.ADMIN],
        [WorkspaceRole.MEMBER, WorkspaceRole.MEMBER],
    ])(
        'refuses %s removing %s without changing access or attendance',
        async (actorRole, targetRole) => {
            const owner = await createUser();
            const actor = await createUser();
            const target = await createUser();
            const workspace = await createWorkspace(owner.id);
            await addWorkspaceMember(workspace.id, actor.id, actorRole);
            const membership = await addWorkspaceMember(workspace.id, target.id, targetRole);
            const book = await createCashbook(workspace.id, owner.id);
            await testPrisma.cashbookMember.create({
                data: { cashbookId: book.id, userId: target.id, role: 'DATA_OPERATOR' },
            });
            const session = await createOpenWorkSession(workspace.id, target.id);

            const response = await request(app)
                .delete(`/api/v1/workspaces/${workspace.id}/members/${target.id}`)
                .set('Cookie', await cookieFor(actor));

            expect(response.status).toBe(403);
            expect(
                await testPrisma.workspaceMember.findUnique({ where: { id: membership.id } }),
            ).not.toBeNull();
            expect(await testPrisma.cashbookMember.count({ where: { userId: target.id } })).toBe(1);
            expect(
                (await testPrisma.workSession.findUniqueOrThrow({ where: { id: session.id } }))
                    .clockOut,
            ).toBeNull();
            expect(await testPrisma.auditLog.count({ where: { action: 'MEMBER_REMOVED' } })).toBe(
                0,
            );
        },
    );

    it.each([
        [WorkspaceRole.HR, WorkspaceRole.MEMBER],
        [WorkspaceRole.ACCOUNTANT, WorkspaceRole.SUB_ACCOUNTANT],
        [WorkspaceRole.ADMIN, WorkspaceRole.HR],
    ])('allows %s to remove %s', async (actorRole, targetRole) => {
        const owner = await createUser();
        const actor = await createUser();
        const target = await createUser();
        const workspace = await createWorkspace(owner.id);
        await addWorkspaceMember(workspace.id, actor.id, actorRole);
        const membership = await addWorkspaceMember(workspace.id, target.id, targetRole);

        const response = await request(app)
            .delete(`/api/v1/workspaces/${workspace.id}/members/${target.id}`)
            .set('Cookie', await cookieFor(actor));

        expect(response.status).toBe(200);
        expect(
            await testPrisma.workspaceMember.findUnique({ where: { id: membership.id } }),
        ).toBeNull();
    });

    it('protects the workspace owner even if their membership has an inconsistent role', async () => {
        const owner = await createUser();
        const admin = await createUser();
        const workspace = await createWorkspace(owner.id);
        await addWorkspaceMember(workspace.id, owner.id, WorkspaceRole.MEMBER);
        await addWorkspaceMember(workspace.id, admin.id, WorkspaceRole.ADMIN);

        const response = await request(app)
            .delete(`/api/v1/workspaces/${workspace.id}/members/${owner.id}`)
            .set('Cookie', await cookieFor(admin));

        expect(response.status).toBe(400);
        expect(response.body.message).toBe('Cannot remove workspace owner');
        expect(await testPrisma.workspaceMember.count({ where: { userId: owner.id } })).toBe(1);
    });

    it('records one removal when two requests reach the same membership', async () => {
        const owner = await createUser();
        const target = await createUser();
        const workspace = await createWorkspace(owner.id);
        await addWorkspaceMember(workspace.id, target.id);
        const cookie = await cookieFor(owner);
        const path = `/api/v1/workspaces/${workspace.id}/members/${target.id}`;

        const responses = await Promise.all([
            request(app).delete(path).set('Cookie', cookie),
            request(app).delete(path).set('Cookie', cookie),
        ]);

        expect(responses.map((response) => response.status).sort()).toEqual([200, 404]);
        expect(await testPrisma.auditLog.count({ where: { action: 'MEMBER_REMOVED' } })).toBe(1);
    });

    it('rechecks the target role after a concurrent promotion commits', async () => {
        const owner = await createUser();
        const hr = await createUser();
        const target = await createUser();
        const workspace = await createWorkspace(owner.id);
        await addWorkspaceMember(workspace.id, hr.id, WorkspaceRole.HR);
        const membership = await addWorkspaceMember(workspace.id, target.id);
        let signalLocked!: () => void;
        let releasePromotion!: () => void;
        const locked = new Promise<void>((resolve) => {
            signalLocked = resolve;
        });
        const release = new Promise<void>((resolve) => {
            releasePromotion = resolve;
        });

        const promotion = testPrisma.$transaction(async (tx) => {
            await tx.workspaceMember.update({
                where: { id: membership.id },
                data: { role: WorkspaceRole.ADMIN },
            });
            signalLocked();
            await release;
        });

        await Promise.race([locked, promotion]);
        const removal = resolveService(MembersService).removeMember(workspace.id, target.id, hr.id);
        const rejected = expect(removal).rejects.toMatchObject({ statusCode: 403 });
        releasePromotion();
        await promotion;
        await rejected;

        expect(
            (await testPrisma.workspaceMember.findUniqueOrThrow({ where: { id: membership.id } }))
                .role,
        ).toBe(WorkspaceRole.ADMIN);
        expect(await testPrisma.auditLog.count({ where: { action: 'MEMBER_REMOVED' } })).toBe(0);
    });
});

describe('cashbook attachment routes bind files to the authorized cashbook', () => {
    async function fixture() {
        const owner = await createUser();
        const workspace = await createWorkspace(owner.id);
        const book = await createCashbook(workspace.id, owner.id);
        const attachment = await testPrisma.attachment.create({
            data: {
                cashbookId: book.id,
                workspaceId: workspace.id,
                fileName: 'private-document.pdf',
                fileSize: 128,
                mimeType: 'application/pdf',
                s3Key: `private/${book.id}/document.pdf`,
                uploadedById: owner.id,
            },
        });
        const signUrl = vi
            .spyOn(StorageService.prototype, 'generatePresignedUrl')
            .mockResolvedValue('https://storage.test.local/authorized-document');
        return { owner, workspace, book, attachment, signUrl, cookie: await cookieFor(owner) };
    }

    it.each(['same workspace', 'foreign workspace'])(
        'rejects a file from a different book: %s',
        async (scope) => {
            const { owner, workspace, attachment, cookie, signUrl } = await fixture();
            const caller = scope === 'same workspace' ? owner : await createUser();
            const otherWorkspace =
                scope === 'same workspace' ? workspace : await createWorkspace(caller.id);
            const otherBook = await createCashbook(otherWorkspace.id, caller.id);
            const callerCookie = scope === 'same workspace' ? cookie : await cookieFor(caller);

            const read = await request(app)
                .get(`/api/v1/files/${attachment.id}/url/cashbooks/${otherBook.id}`)
                .set('Cookie', callerCookie);
            const remove = await request(app)
                .delete(`/api/v1/files/${attachment.id}/cashbooks/${otherBook.id}`)
                .set('Cookie', callerCookie);

            expect(read.status).toBe(404);
            expect(remove.status).toBe(404);
            expect(signUrl).not.toHaveBeenCalled();
            expect(
                (await testPrisma.attachment.findUniqueOrThrow({ where: { id: attachment.id } }))
                    .isDeleted,
            ).toBe(false);
        },
    );

    it('cannot download or delete a task document through a cashbook route', async () => {
        const { owner, workspace, book, cookie, signUrl } = await fixture();
        const task = await testPrisma.task.create({
            data: { workspaceId: workspace.id, title: 'Private work', createdById: owner.id },
        });
        const attachment = await testPrisma.attachment.create({
            data: {
                taskId: task.id,
                workspaceId: workspace.id,
                fileName: 'task-evidence.pdf',
                fileSize: 128,
                mimeType: 'application/pdf',
                s3Key: `private/${task.id}/evidence.pdf`,
                uploadedById: owner.id,
            },
        });

        const read = await request(app)
            .get(`/api/v1/files/${attachment.id}/url/cashbooks/${book.id}`)
            .set('Cookie', cookie);
        const remove = await request(app)
            .delete(`/api/v1/files/${attachment.id}/cashbooks/${book.id}`)
            .set('Cookie', cookie);

        expect(read.status).toBe(404);
        expect(remove.status).toBe(404);
        expect(signUrl).not.toHaveBeenCalled();
        expect(
            (await testPrisma.attachment.findUniqueOrThrow({ where: { id: attachment.id } }))
                .isDeleted,
        ).toBe(false);
    });

    it('downloads and soft-deletes an authorized attachment while retaining the stored object', async () => {
        const { book, attachment, cookie, signUrl } = await fixture();
        const deleteObject = vi.spyOn(StorageService.prototype, 'deleteObject').mockResolvedValue();
        const read = await request(app)
            .get(`/api/v1/files/${attachment.id}/url/cashbooks/${book.id}`)
            .set('Cookie', cookie);

        expect(read.status).toBe(200);
        expect(read.body.data.fileName).toBe('private-document.pdf');
        expect(signUrl).toHaveBeenCalledWith(attachment.s3Key, 900);

        const remove = await request(app)
            .delete(`/api/v1/files/${attachment.id}/cashbooks/${book.id}`)
            .set('Cookie', cookie);
        expect(remove.status).toBe(200);
        const stored = await testPrisma.attachment.findUniqueOrThrow({
            where: { id: attachment.id },
        });
        expect(stored.isDeleted).toBe(true);
        expect(stored.deletedAt).not.toBeNull();
        expect(stored.s3Key).toBe(attachment.s3Key);
        expect(deleteObject).not.toHaveBeenCalled();

        const readDeleted = await request(app)
            .get(`/api/v1/files/${attachment.id}/url/cashbooks/${book.id}`)
            .set('Cookie', cookie);
        expect(readDeleted.status).toBe(404);
        expect(signUrl).toHaveBeenCalledTimes(1);
    });

    it('refuses users without cashbook access even when the attachment belongs to the book', async () => {
        const { workspace, book, attachment, signUrl } = await fixture();
        const member = await createUser();
        await addWorkspaceMember(workspace.id, member.id);
        const cookie = await cookieFor(member);

        const read = await request(app)
            .get(`/api/v1/files/${attachment.id}/url/cashbooks/${book.id}`)
            .set('Cookie', cookie);
        const remove = await request(app)
            .delete(`/api/v1/files/${attachment.id}/cashbooks/${book.id}`)
            .set('Cookie', cookie);

        expect(read.status).toBe(403);
        expect(remove.status).toBe(403);
        expect(signUrl).not.toHaveBeenCalled();
    });
});
