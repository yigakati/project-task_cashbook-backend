/**
 * Overdue and due soon, against real rows: the list filter and the reminder scan.
 *
 * Both judge a task by today's date where its workspace is, so the workspaces
 * here sit either side of the date line from each other at the chosen moment.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import { TasksRepository } from '../../modules/tasks/tasks.repository';
import { taskQuerySchema } from '../../modules/tasks/tasks.dto';
import { notificationsQueue } from '../../config/queues';
import { scanDueSoon, scanOverdue } from '../../jobs/deadlineScheduler';
import { assignTask, createTask, createUser, createWorkspace } from '../factories';

// 25 December in Kampala (09:00) and in New York (01:00).
const MORNING = new Date('2026-12-25T06:00:00Z');
// Already the 26th in Kampala, still the 25th in New York.
const LATE = new Date('2026-12-25T22:00:00Z');

/** An assigned task due on `day`. */
async function dueTask(
    workspace: { id: string; ownerId: string },
    title: string,
    day: string | null,
    status: 'TODO' | 'DONE' | 'IN_PROGRESS' = 'TODO',
) {
    const task = await createTask(workspace.id, workspace.ownerId, { title, status });
    await assignTask(task.id, workspace.ownerId, workspace.ownerId);
    return testPrisma.task.update({
        where: { id: task.id },
        data: { dueDate: day && new Date(`${day}T00:00:00.000Z`) },
    });
}

/** One task for each day around the 25th, plus the ones that must never count. */
async function calendar(timezone = 'Africa/Kampala') {
    const workspace = await createWorkspace((await createUser()).id, { timezone });
    await dueTask(workspace, 'yesterday', '2026-12-24');
    await dueTask(workspace, 'today', '2026-12-25');
    await dueTask(workspace, 'tomorrow', '2026-12-26');
    await dueTask(workspace, 'later', '2026-12-27');
    await dueTask(workspace, 'done yesterday', '2026-12-24', 'DONE');
    await dueTask(workspace, 'done today', '2026-12-25', 'DONE');
    await dueTask(workspace, 'undated', null);
    return workspace;
}

const add = vi.spyOn(notificationsQueue, 'add');
/** Titles the scan told people about, in alphabetical order. */
const sent = (type: string) =>
    add.mock.calls
        .filter(([name]) => name === type)
        .map(([, data]) => (data as { taskTitle: string }).taskTitle)
        .sort();

beforeEach(async () => {
    await resetDatabase();
    add.mockClear();
});
afterEach(() => vi.useRealTimers());

describe('the isOverdue filter', () => {
    const overdue = async (workspaceId: string, now: Date, query: object = {}) => {
        vi.useFakeTimers({ now, toFake: ['Date'] });
        const { tasks, total } = await resolveService(TasksRepository).findByWorkspaceId(
            workspaceId,
            taskQuerySchema.parse({ isOverdue: 'true', ...query }),
        );
        vi.useRealTimers();
        expect(total).toBe(tasks.length);
        return tasks.map((task) => task.title).sort();
    };

    it('leaves out a task due today, and any that is done', async () => {
        const { id } = await calendar();
        expect(await overdue(id, MORNING)).toEqual(['yesterday']);
    });

    it('turns over at midnight where the workspace is', async () => {
        const kampala = await calendar('Africa/Kampala');
        const newYork = await calendar('America/New_York');
        expect(await overdue(kampala.id, LATE)).toEqual(['today', 'yesterday']);
        expect(await overdue(newYork.id, LATE)).toEqual(['yesterday']);
    });

    it('combines with a status, and never finds a done task', async () => {
        const workspace = await calendar();
        await dueTask(workspace, 'started', '2026-12-20', 'IN_PROGRESS');
        expect(await overdue(workspace.id, MORNING, { status: 'IN_PROGRESS' })).toEqual(['started']);
        expect(await overdue(workspace.id, MORNING, { status: 'DONE' })).toEqual([]);
    });
});

describe('the reminder scan', () => {
    it('says a task due today is due, not overdue', async () => {
        await calendar();
        await Promise.all([scanDueSoon(MORNING), scanOverdue(MORNING)]);
        expect(sent('TASK_DUE_SOON')).toEqual(['today', 'tomorrow']);
        expect(sent('TASK_OVERDUE')).toEqual(['yesterday']);
    });

    it('says which day in the message', async () => {
        await calendar();
        await scanDueSoon(MORNING);
        const bodies = add.mock.calls.map(([, data]) => (data as { body: string }).body).sort();
        expect(bodies).toEqual(['"today" is due today', '"tomorrow" is due tomorrow']);
    });

    it('judges each workspace by its own date in one scan', async () => {
        const kampala = await createWorkspace((await createUser()).id, { timezone: 'Africa/Kampala' });
        const newYork = await createWorkspace((await createUser()).id, { timezone: 'America/New_York' });
        await dueTask(kampala, 'Kampala 25th', '2026-12-25');
        await dueTask(newYork, 'New York 25th', '2026-12-25');

        await Promise.all([scanDueSoon(LATE), scanOverdue(LATE)]);

        expect(sent('TASK_OVERDUE')).toEqual(['Kampala 25th']);
        expect(sent('TASK_DUE_SOON')).toEqual(['New York 25th']);
    });

    it('keeps going when a workspace has an unusable time zone, using the default there', async () => {
        const broken = await calendar();
        await testPrisma.workspace.update({ where: { id: broken.id }, data: { timezone: 'Not/AZone' } });
        await scanOverdue(MORNING);
        expect(sent('TASK_OVERDUE')).toEqual(['yesterday']);
    });

    it('stays quiet for a deleted workspace, one with tasks switched off, and an unassigned task', async () => {
        const deleted = await calendar();
        await testPrisma.workspace.update({ where: { id: deleted.id }, data: { isActive: false } });
        const off = await calendar();
        await testPrisma.workspaceFeature.updateMany({
            where: { workspaceId: off.id, featureKey: 'PROJECTS_TASKS' },
            data: { enabled: false },
        });
        const unassigned = await calendar();
        await testPrisma.taskAssignment.deleteMany({ where: { task: { workspaceId: unassigned.id } } });

        await Promise.all([scanDueSoon(MORNING), scanOverdue(MORNING)]);
        expect(add).not.toHaveBeenCalled();
    });

    it('does not repeat itself inside the quiet period', async () => {
        const workspace = await createWorkspace((await createUser()).id);
        const task = await dueTask(workspace, 'late', '2026-12-20');
        const hoursAgo = (hours: number) => new Date(MORNING.getTime() - hours * 3_600_000);
        const notification = await testPrisma.notification.create({
            data: {
                userId: workspace.ownerId,
                workspaceId: workspace.id,
                taskId: task.id,
                type: 'TASK_OVERDUE',
                title: 'Task Overdue',
                body: 'late',
                createdAt: hoursAgo(5),
            },
        });
        await scanOverdue(MORNING);
        expect(sent('TASK_OVERDUE')).toEqual([]);

        await testPrisma.notification.update({ where: { id: notification.id }, data: { createdAt: hoursAgo(7) } });
        await scanOverdue(MORNING);
        expect(sent('TASK_OVERDUE')).toEqual(['late']);
    });
});
