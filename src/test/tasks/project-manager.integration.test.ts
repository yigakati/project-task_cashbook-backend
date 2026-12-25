/**
 * A project manager who is otherwise a plain workspace member.
 *
 * PROJECT_MANAGER hands one project to someone without making them a workspace
 * manager. Two halves to protect: it works on every task operation in that
 * project, and it stops at that project's edge — even in another project where
 * the same person is a contributor and can see the tasks.
 */
import { randomUUID } from 'node:crypto';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import { TasksService } from '../../modules/tasks/tasks.service';
import {
    addProjectMember,
    addWorkspaceMember,
    assignTask,
    createProject,
    createTask,
    createUser,
    createWorkspace,
    getTask,
} from '../factories';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});
beforeEach(() => resetDatabase());

const service = () => resolveService(TasksService);
const FORBIDDEN = { statusCode: 403 };

/**
 * `manager` runs `managed` and only contributes to `other`. `worker` belongs to
 * both. The owner made both tasks, so nobody passes for being the creator.
 */
async function fixture() {
    const owner = await createUser();
    const manager = await createUser();
    const worker = await createUser();
    const workspace = await createWorkspace(owner.id);
    await addWorkspaceMember(workspace.id, manager.id, 'MEMBER');
    await addWorkspaceMember(workspace.id, worker.id, 'MEMBER');

    const managed = await createProject(workspace.id, owner.id, { name: 'Managed' });
    const other = await createProject(workspace.id, owner.id, { name: 'Other' });
    await addProjectMember(managed.id, manager.id, 'PROJECT_MANAGER');
    await addProjectMember(other.id, manager.id, 'CONTRIBUTOR');
    await addProjectMember(managed.id, worker.id, 'CONTRIBUTOR');
    await addProjectMember(other.id, worker.id, 'CONTRIBUTOR');

    const mine = await createTask(workspace.id, owner.id, { projectId: managed.id, title: 'Mine' });
    const theirs = await createTask(workspace.id, owner.id, { projectId: other.id, title: 'Theirs' });
    return { owner, manager, worker, workspace, managed, other, mine, theirs };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;

const cookieFor = async (user: { id: string; email: string }) => {
    const { config } = await import('../../config');
    return `accessToken=${jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    )}`;
};

async function get(user: { id: string; email: string }, path: string) {
    const res = await request(app).get(`/api/v1/workspaces/${path}`).set('Cookie', await cookieFor(user));
    expect(res.status, path).toBe(200);
    return res.body;
}

/** `worker` finishes `taskId` and reports on it, leaving it in review. */
async function report(f: Fixture, taskId: string) {
    await assignTask(taskId, f.worker.id, f.owner.id);
    return service().submitReport(taskId, f.workspace.id, f.worker.id, { summary: 'Finished' });
}

describe('in the project they manage', () => {
    it('edits, assigns, unassigns and closes a task', async () => {
        const { manager, worker, workspace, mine } = await fixture();
        const s = service();

        await s.updateTask(mine.id, workspace.id, manager.id, { title: 'Renamed' });
        await s.assignUsers(mine.id, workspace.id, manager.id, { userIds: [worker.id] });
        expect((await getTask(mine.id)).title).toBe('Renamed');
        expect(await testPrisma.taskAssignment.count({ where: { taskId: mine.id } })).toBe(1);

        await s.unassignUser(mine.id, workspace.id, manager.id, worker.id);
        expect(await testPrisma.taskAssignment.count({ where: { taskId: mine.id } })).toBe(0);

        await s.changeStatus(mine.id, workspace.id, manager.id, { status: 'DONE' });
        expect((await getTask(mine.id)).status).toBe('DONE');
    });

    it('creates a task, and deletes one', async () => {
        const { manager, workspace, managed, mine } = await fixture();
        const created = await service().createTask(workspace.id, manager.id, {
            title: 'New',
            projectId: managed.id,
        });
        expect(created).toMatchObject({ projectId: managed.id });

        await service().deleteTask(mine.id, workspace.id, manager.id);
        expect(await testPrisma.task.count({ where: { id: mine.id } })).toBe(0);
    });

    it.each([
        [true, 'APPROVED', 'DONE'],
        [false, 'REJECTED', 'IN_PROGRESS'],
    ])('decides an end-of-task report (approve: %s)', async (approve, reportStatus, taskStatus) => {
        const f = await fixture();
        const submitted = await report(f, f.mine.id);

        await service().reviewReport(submitted.id, f.workspace.id, f.manager.id, {
            approve,
            reviewNote: 'Seen',
        });

        const row = await testPrisma.taskReport.findUniqueOrThrow({ where: { id: submitted.id } });
        expect(row.status).toBe(reportStatus);
        expect((await getTask(f.mine.id)).status).toBe(taskStatus);
    });

    it.each([
        [true, 1],
        [false, 0],
    ])('decides a request to work on a task (approve: %s)', async (approve, assigned) => {
        const { manager, worker, workspace, mine } = await fixture();
        const asked = await service().requestAssignment(mine.id, workspace.id, worker.id, {});

        await service().reviewAssignmentRequest(asked.id, workspace.id, manager.id, { approve });

        expect(await testPrisma.taskAssignment.count({ where: { taskId: mine.id } })).toBe(assigned);
    });

    it('removes a comment someone else wrote', async () => {
        const { manager, worker, workspace, mine } = await fixture();
        const comment = await service().addComment(mine.id, workspace.id, worker.id, { body: 'Hello' });
        await service().deleteComment(mine.id, comment.id, workspace.id, manager.id);
        expect(await testPrisma.taskComment.count({ where: { taskId: mine.id } })).toBe(0);
    });
});

describe('in a project they do not manage', () => {
    it('is refused every one of the same operations', async () => {
        const f = await fixture();
        const { manager, worker, workspace, theirs } = f;
        const s = service();
        const comment = await s.addComment(theirs.id, workspace.id, worker.id, { body: 'Hello' });
        const asked = await s.requestAssignment(theirs.id, workspace.id, worker.id, {});

        const refused: Array<() => Promise<unknown>> = [
            () => s.updateTask(theirs.id, workspace.id, manager.id, { title: 'No' }),
            () => s.assignUsers(theirs.id, workspace.id, manager.id, { userIds: [worker.id] }),
            () => s.unassignUser(theirs.id, workspace.id, manager.id, worker.id),
            () => s.changeStatus(theirs.id, workspace.id, manager.id, { status: 'DONE' }),
            () => s.deleteTask(theirs.id, workspace.id, manager.id),
            () => s.deleteComment(theirs.id, comment.id, workspace.id, manager.id),
            () => s.reviewAssignmentRequest(asked.id, workspace.id, manager.id, { approve: true }),
        ];
        for (const attempt of refused) await expect(attempt()).rejects.toMatchObject(FORBIDDEN);

        const submitted = await report(f, theirs.id);
        for (const approve of [true, false]) {
            await expect(
                s.reviewReport(submitted.id, workspace.id, manager.id, { approve, reviewNote: 'No' }),
            ).rejects.toMatchObject(FORBIDDEN);
        }
        expect(await getTask(theirs.id)).toMatchObject({ title: 'Theirs', status: 'IN_REVIEW' });
    });

    it('is refused a task that belongs to no project', async () => {
        const { owner, manager, workspace } = await fixture();
        const loose = await createTask(workspace.id, owner.id);
        await expect(
            service().updateTask(loose.id, workspace.id, manager.id, { title: 'No' }),
        ).rejects.toMatchObject(FORBIDDEN);
    });

    it('cannot move a task into a project they only view, but can save one that stays put', async () => {
        const { manager, workspace, managed, other, mine } = await fixture();
        await testPrisma.projectMember.updateMany({
            where: { projectId: other.id, userId: manager.id },
            data: { role: 'VIEWER' },
        });
        const save = (projectId: string) =>
            service().updateTask(mine.id, workspace.id, manager.id, { title: 'Saved', projectId });
        await expect(save(other.id)).rejects.toMatchObject(FORBIDDEN);

        // The form sends the project it already has; an archived one takes no
        // new tasks, but those in it can still be corrected.
        await testPrisma.project.update({ where: { id: managed.id }, data: { status: 'ARCHIVED' } });
        await save(managed.id);
        expect((await getTask(mine.id)).title).toBe('Saved');
    });

    it('cannot move a task out of their project into one they are not on', async () => {
        const { owner, manager, workspace, mine } = await fixture();
        const closed = await createProject(workspace.id, owner.id);
        await expect(
            service().updateTask(mine.id, workspace.id, manager.id, { projectId: closed.id }),
        ).rejects.toMatchObject(FORBIDDEN);
    });
});

describe('the requests they can see', () => {
    it('are their own and their project’s, not the whole workspace’s', async () => {
        const { owner, manager, worker, workspace, mine, theirs } = await fixture();
        const s = service();
        const onMine = await s.requestAssignment(mine.id, workspace.id, worker.id, {});
        const onTheirs = await s.requestAssignment(theirs.id, workspace.id, worker.id, {});
        const own = await s.requestAssignment(theirs.id, workspace.id, manager.id, {});
        const seen = async (user: { id: string }, query: { mine?: boolean } = {}) =>
            (await s.listAssignmentRequests(workspace.id, user.id, query)).map((r) => r.id).sort();

        expect(await seen(manager)).toEqual([onMine.id, own.id].sort());
        expect(await seen(manager, { mine: true })).toEqual([own.id]);
        expect(await seen(worker)).toEqual([onMine.id, onTheirs.id].sort());
        expect(await seen(owner)).toHaveLength(3);
    });

    it('reads mine=false as false', async () => {
        const { owner, worker, workspace, mine } = await fixture();
        await service().requestAssignment(mine.id, workspace.id, worker.id, {});
        const path = `${workspace.id}/tasks/assignment-requests`;
        expect((await get(owner, `${path}?mine=false`)).data).toHaveLength(1);
        expect((await get(owner, `${path}?mine=true`)).data).toHaveLength(0);
    });
});

describe('what a client is told', () => {
    it('gives the caller’s own role with each task and project', async () => {
        const { owner, manager, workspace, managed, other, mine } = await fixture();
        await createTask(workspace.id, manager.id, { title: 'Loose' });
        const byName = (rows: Array<{ title?: string; name?: string }>, pick: (row: any) => unknown) =>
            Object.fromEntries(rows.map((row) => [row.title ?? row.name, pick(row)]));

        const tasks = (await get(manager, `${workspace.id}/tasks`)).data.data;
        expect(byName(tasks, (t) => t.project && t.project.myRole)).toEqual({
            Mine: 'PROJECT_MANAGER',
            Theirs: 'CONTRIBUTOR',
            Loose: null,
        });
        const projects = (await get(manager, `${workspace.id}/projects`)).data.data;
        expect(byName(projects, (p) => p.myRole)).toEqual({ Managed: 'PROJECT_MANAGER', Other: 'CONTRIBUTOR' });
        // The list says what I am, not who else is there.
        for (const project of projects) expect(project).not.toHaveProperty('members');

        expect((await get(manager, `${workspace.id}/tasks/${mine.id}`)).data.project.myRole).toBe('PROJECT_MANAGER');
        expect((await get(manager, `${workspace.id}/projects/${other.id}`)).data.myRole).toBe('CONTRIBUTOR');
        // An owner on no project team has no role in it, and does not need one.
        expect((await get(owner, `${workspace.id}/projects/${managed.id}`)).data.myRole).toBeNull();
    });

    it('costs the same number of queries for one task or many', async () => {
        const { manager, workspace, managed, owner } = await fixture();
        const { TasksRepository } = await import('../../modules/tasks/tasks.repository');
        let queries = 0;
        const counting = testPrisma.$extends({
            query: {
                $allOperations: ({ args, query }) => {
                    queries++;
                    return query(args);
                },
            },
        });
        const repo = new TasksRepository(counting as never);
        const cost = async () => {
            const { tasks } = await repo.findByWorkspaceId(workspace.id, {
                page: 1, limit: 100, sortBy: 'createdAt', sortOrder: 'desc',
            } as never);
            queries = 0;
            await repo.withMyProjectRole(tasks, manager.id);
            return { queries, tasks: tasks.length };
        };

        const few = await cost();
        for (let i = 0; i < 10; i++) {
            const project = i % 2 ? managed : await createProject(workspace.id, owner.id);
            await createTask(workspace.id, owner.id, { projectId: project.id });
        }
        const many = await cost();
        expect(many.tasks).toBe(few.tasks + 10);
        expect([few.queries, many.queries]).toEqual([1, 1]);
    });
});

describe('a task’s creator who manages nothing', () => {
    it('can edit it but not close it, or change it while it is being reviewed', async () => {
        const f = await fixture();
        const { worker, workspace, managed } = f;
        const task = await createTask(workspace.id, worker.id, { projectId: managed.id });
        const update = (dto: object) => service().updateTask(task.id, workspace.id, worker.id, dto);

        await update({ title: 'Better title' });
        await update({ status: 'IN_PROGRESS' });
        await expect(update({ status: 'DONE' })).rejects.toMatchObject(FORBIDDEN);
        await expect(update({ status: 'IN_REVIEW' })).rejects.toMatchObject({ code: 'USE_TASK_REPORT' });

        await report(f, task.id);
        await expect(update({ status: 'TODO' })).rejects.toMatchObject(FORBIDDEN);
        // Sending back the status it already has changes nothing, so it is fine.
        await update({ status: 'IN_REVIEW', title: 'Still editable' });
        expect(await getTask(task.id)).toMatchObject({ status: 'IN_REVIEW', title: 'Still editable' });
    });
});
