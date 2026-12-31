import { Prisma, PrismaClient } from '@prisma/client';

export interface AlertRecipient {
    id: string;
    email: string;
    firstName: string;
}

/**
 * The people an alert about a target or a goal concerns. One person's own:
 * them, and with `includeSetter` also whoever set it. The business's: whoever
 * set it and the workspace owner. Only people still in the workspace.
 */
export async function alertRecipients(
    prisma: PrismaClient | Prisma.TransactionClient,
    about: { workspaceId: string; assigneeId: string | null; createdById: string },
    includeSetter: boolean,
): Promise<AlertRecipient[]> {
    const workspace = await prisma.workspace.findUniqueOrThrow({
        where: { id: about.workspaceId },
        select: { ownerId: true },
    });
    const ids = new Set<string>();
    if (about.assigneeId) {
        ids.add(about.assigneeId);
        if (includeSetter) ids.add(about.createdById);
    } else {
        ids.add(about.createdById);
        ids.add(workspace.ownerId);
    }

    return prisma.user.findMany({
        where: {
            id: { in: [...ids] },
            isActive: true,
            deletedAt: null,
            OR: [
                { id: workspace.ownerId },
                { workspaceMemberships: { some: { workspaceId: about.workspaceId } } },
            ],
        },
        select: { id: true, email: true, firstName: true },
    });
}
