import { Prisma } from '@prisma/client';
import { AuthorizationError, NotFoundError } from '../../core/errors/AppError';
import {
    WorkspacePermission,
    hasWorkspacePermission,
} from '../../core/types/workspace-permissions';
import { CashbookPermission, hasPermission } from '../../core/types/permissions';
import { CashbookRole, WorkspaceRole } from '../../core/types';

/**
 * Which landlord-side module a rental surface belongs to. Housing tenancies are
 * governed by the housing permissions; item rentals (InventoryRental) stay on
 * the inventory pair — rental-issues serves both and must not cross them.
 */
export type RentalModule = 'HOUSING' | 'INVENTORY';

const RENTAL_PERMISSIONS: Record<
    RentalModule,
    { read: WorkspacePermission; write: WorkspacePermission }
> = {
    HOUSING: { read: WorkspacePermission.VIEW_HOUSING, write: WorkspacePermission.MANAGE_HOUSING },
    INVENTORY: {
        read: WorkspacePermission.VIEW_INVENTORY,
        write: WorkspacePermission.MANAGE_INVENTORY,
    },
};

export async function housingWorkspace(
    tx: Prisma.TransactionClient,
    workspaceId: string,
    userId: string,
    write = false,
    module: RentalModule = 'HOUSING',
) {
    if (!(await tx.user.findFirst({ where: { id: userId, isActive: true, deletedAt: null } })))
        throw new NotFoundError('User');
    const workspace = await tx.workspace.findUnique({
        where: { id: workspaceId },
        include: { members: { where: { userId } } },
    });
    if (!workspace?.isActive) throw new NotFoundError('Workspace');
    const role =
        workspace.ownerId === userId
            ? WorkspaceRole.OWNER
            : workspace.type === 'PERSONAL'
              ? null
              : (workspace.members[0]?.role as WorkspaceRole | undefined);
    if (
        !hasWorkspacePermission(
            role,
            write ? RENTAL_PERMISSIONS[module].write : RENTAL_PERMISSIONS[module].read,
        )
    ) {
        throw new AuthorizationError('You cannot manage rentals in this workspace');
    }
    return workspace;
}
export async function rentBook(
    tx: Prisma.TransactionClient,
    id: string,
    workspaceId: string,
    userId: string,
    currency: string,
) {
    const workspace = await housingWorkspace(tx, workspaceId, userId, true);
    const book = await tx.cashbook.findFirst({
        where: { id, workspaceId, isActive: true, archivedAt: null, currency },
        include: { members: { where: { userId } } },
    });
    if (!book) throw new NotFoundError('Active cashbook in the tenancy currency');
    const role =
        workspace.ownerId === userId
            ? WorkspaceRole.OWNER
            : (workspace.members[0]?.role as WorkspaceRole);
    const explicit = book.members[0]?.role as CashbookRole | undefined;
    if (
        workspace.type !== 'PERSONAL' &&
        !(explicit
            ? hasPermission(explicit, CashbookPermission.CREATE_ENTRY)
            : hasWorkspacePermission(role, WorkspacePermission.ACCESS_ALL_CASHBOOKS))
    ) {
        throw new AuthorizationError('You cannot record entries in this book');
    }
    return book;
}
/**
 * Resolve a workspace the recipient can actually open for person-scoped
 * notifications (their Personal workspace by default, falling back to their
 * earliest active owned workspace). The sender's/landlord's workspace must
 * never be used as a recipient's notification inbox.
 */
export async function resolveRecipientNotificationWorkspaceId(
    tx: Prisma.TransactionClient,
    userId: string | null,
    preferredWorkspaceId?: string,
): Promise<string | null> {
    if (
        !userId ||
        !(await tx.user.findFirst({
            where: { id: userId, isActive: true, deletedAt: null },
            select: { id: true },
        }))
    )
        return null;
    const workspace = preferredWorkspaceId
        ? await tx.workspace.findFirst({
              where: {
                  id: preferredWorkspaceId,
                  isActive: true,
                  OR: [{ ownerId: userId }, { type: 'BUSINESS', members: { some: { userId } } }],
              },
              select: { id: true },
          })
        : ((await tx.workspace.findFirst({
              where: { ownerId: userId, type: 'PERSONAL', isActive: true },
              select: { id: true },
          })) ??
          (await tx.workspace.findFirst({
              where: { ownerId: userId, isActive: true },
              orderBy: { createdAt: 'asc' },
              select: { id: true },
          })));
    return workspace?.id ?? null;
}

/** Tenant notifications belong to a workspace the tenant can actually open.
 * The landlord's workspace must never be used as their notification inbox. */
export async function rentalNotify(
    tx: Prisma.TransactionClient,
    userId: string | null,
    data: {
        type: 'HOUSING_INVITATION' | 'HOUSING_UPDATED' | 'RENT_DUE' | 'RENTAL_ISSUE_UPDATED';
        entityType?: 'HOUSING_TENANCY' | 'RENTAL_ISSUE' | null;
        entityId?: string | null;
        title: string;
        body: string;
        groupKey: string;
    },
    preferredWorkspaceId?: string,
) {
    if (!userId) return;
    const workspaceId = await resolveRecipientNotificationWorkspaceId(
        tx,
        userId,
        preferredWorkspaceId,
    );
    if (!workspaceId) return;
    await tx.notification.upsert({
        where: { userId_type_groupKey: { userId, type: data.type, groupKey: data.groupKey } },
        create: { userId, workspaceId, ...data },
        update: {},
    });
}
