import { Prisma, PrismaClient } from '@prisma/client';
import { createHash, randomBytes } from 'node:crypto';
import { AuthorizationError, ConflictError, NotFoundError } from '../../core/errors/AppError';
import { resolveWorkspaceRole } from '../../core/authz/workspace-access';
import {
    hasWorkspacePermission,
    WorkspacePermission as P,
} from '../../core/types/workspace-permissions';
import { WorkspaceRole } from '../../core/types';
import { WorkspaceClock } from '../../core/time/workspace-clock';

type Db = PrismaClient | Prisma.TransactionClient;
export function canonical(value: unknown): unknown {
    if (value instanceof Date) return value.toISOString();
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === 'object')
        return Object.fromEntries(
            Object.entries(value)
                .filter(([, v]) => v !== undefined)
                .sort(([a], [b]) => a.localeCompare(b))
                .map(([k, v]) => [k, canonical(v)]),
        );
    return value;
}
export const digest = (v: unknown) =>
    createHash('sha256')
        .update(JSON.stringify(canonical(v)))
        .digest('hex');
export const tokenHash = (v: string) => createHash('sha256').update(v).digest('hex');
export const newToken = () => randomBytes(32).toString('hex');
export const json = (v: unknown) => JSON.parse(JSON.stringify(v)) as Prisma.InputJsonValue;
export const day = (v: Date) => v.toISOString().slice(0, 10);
export const today = () => day(new Date());
export async function workforceToday(db: Db, workspaceId: string, at = new Date()) {
    const workspace = await db.workspace.findUniqueOrThrow({
        where: { id: workspaceId },
        select: { timezone: true },
    });
    return new WorkspaceClock({ timezone: workspace.timezone, dayBoundaryMinutes: 0 }).localDate(
        at,
    );
}
export function checkVersion(actual: number, expected: number) {
    if (actual !== expected)
        throw new ConflictError(
            'This record changed. Reload it and review your changes before saving.',
        );
}
export async function authorize(
    db: Db,
    workspaceId: string,
    userId: string,
    permission = P.VIEW_WORKER_RECORDS,
    lock = false,
) {
    if (lock) {
        await db.$queryRaw`SELECT id FROM workspaces WHERE id = ${workspaceId}::uuid FOR UPDATE`;
        await db.$queryRaw`SELECT id FROM workspace_members WHERE workspace_id = ${workspaceId}::uuid AND user_id = ${userId}::uuid FOR SHARE`;
        await db.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${`workforce:${workspaceId}`}, 0))`;
    }
    const user = await db.user.findUnique({
        where: { id: userId },
        select: { isActive: true, deletedAt: true },
    });
    if (!user?.isActive || user.deletedAt) throw new AuthorizationError('Account access ended.');
    const role = await resolveWorkspaceRole(db, workspaceId, userId);
    if (!hasWorkspacePermission(role, permission))
        throw new AuthorizationError(
            'You do not have permission to access these workforce records.',
        );
    return role!;
}
export async function workerAccess(
    db: Db,
    workspaceId: string,
    userId: string,
    workerId: string,
    permission = P.VIEW_WORKER_RECORDS,
    lock = false,
) {
    const role = await authorize(db, workspaceId, userId, permission, lock);
    const worker = await db.workerProfile.findFirst({ where: { id: workerId, workspaceId } });
    if (!worker) throw new NotFoundError('Worker');
    // HR's scope matches the roles it can manage, including offline workers.
    if (role === WorkspaceRole.HR && worker.userId) {
        const targetRole = await resolveWorkspaceRole(db, workspaceId, worker.userId);
        if (targetRole && targetRole !== WorkspaceRole.MEMBER)
            throw new AuthorizationError(
                'An owner or administrator must manage this worker record.',
            );
    }
    return worker;
}
export async function engagementAccess(
    db: Db,
    workspaceId: string,
    userId: string,
    engagementId: string,
    permission = P.VIEW_WORKER_RECORDS,
    lock = false,
) {
    const engagement = await db.workerEngagement.findFirst({
        where: { id: engagementId, workspaceId },
        include: { positions: { orderBy: { effectiveFrom: 'asc' } } },
    });
    if (!engagement) throw new NotFoundError('Engagement');
    const worker = await workerAccess(
        db,
        workspaceId,
        userId,
        engagement.workerId,
        permission,
        lock,
    );
    // Reload after the workspace lock, so versions cannot be read before a concurrent write.
    const current = lock
        ? await db.workerEngagement.findUniqueOrThrow({
              where: { id: engagementId },
              include: { positions: { orderBy: { effectiveFrom: 'asc' } } },
          })
        : engagement;
    return { ...current, worker };
}
export async function audit(
    db: Db,
    workspaceId: string,
    userId: string,
    resourceId: string,
    action: string,
    details?: unknown,
) {
    await db.auditLog.create({
        data: {
            workspaceId,
            userId,
            resource: 'workforce',
            resourceId,
            action: `WORKFORCE_${action}`,
            ...(details === undefined ? {} : { details: json(details) }),
        },
    });
}
export async function notify(
    db: Db,
    workspaceId: string,
    userId: string | null,
    entityId: string,
    key: string,
    body: string,
) {
    if (!userId) return;
    await db.notification.upsert({
        where: { userId_type_groupKey: { userId, type: 'WORKFORCE_UPDATED', groupKey: key } },
        create: {
            workspaceId,
            userId,
            type: 'WORKFORCE_UPDATED',
            title: 'Work documents',
            body,
            entityType: 'WORKFORCE',
            entityId,
            groupKey: key,
        },
        update: {},
    });
}

/** Called after the workspace lock; the result ID and request key commit together. */
export async function replayOperation(
    db: Db,
    workspaceId: string,
    actorId: string,
    requestId: string | undefined,
    kind: string,
    payload: unknown,
): Promise<string | null> {
    if (!requestId) return null;
    const operation = await db.workforceOperation.findUnique({
        where: { workspaceId_requestId: { workspaceId, requestId } },
    });
    if (!operation) return null;
    if (
        operation.actorId !== actorId ||
        operation.kind !== kind ||
        operation.payloadHash !== digest(payload)
    )
        throw new ConflictError(
            'This request ID was already used with different details. Retry the original submission or deliberately start a new one.',
        );
    const result = operation.result as { id?: string; deleted?: boolean };
    if (!result.id || result.deleted)
        throw new ConflictError(
            'This operation refers to a record removed after retention review.',
        );
    return result.id;
}
export async function recordOperation(
    db: Db,
    workspaceId: string,
    actorId: string,
    requestId: string | undefined,
    kind: string,
    payload: unknown,
    id: string,
    workerId: string,
) {
    if (requestId)
        await db.workforceOperation.create({
            data: {
                workspaceId,
                actorId,
                requestId,
                kind,
                payloadHash: digest(payload),
                result: { id, workerId },
            },
        });
}
