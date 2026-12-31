import { Prisma, PrismaClient, WorkspaceType } from '@prisma/client';
import { AppError } from '../../core/errors/AppError';

/** Refuse a person who can't be given a target or a goal here. Nobody (null) is always fine. */
export async function assertAssignable(
    prisma: PrismaClient | Prisma.TransactionClient,
    workspace: { id: string; type: WorkspaceType; ownerId: string },
    assigneeId: string | null,
    what: 'target' | 'goal',
): Promise<void> {
    if (!assigneeId) return;
    if (workspace.type === WorkspaceType.PERSONAL) {
        throw new AppError(`A personal workspace has only one person; leave the ${what} unassigned.`, 400, 'INVALID_ASSIGNEE');
    }
    if (assigneeId === workspace.ownerId) return;
    const member = await prisma.workspaceMember.findUnique({
        where: { workspaceId_userId: { workspaceId: workspace.id, userId: assigneeId } },
        select: { userId: true },
    });
    if (!member) throw new AppError('That person is not a member of this workspace.', 400, 'INVALID_ASSIGNEE');
}
