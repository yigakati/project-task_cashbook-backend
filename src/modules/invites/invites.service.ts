import { injectable, inject } from 'tsyringe';
import { Prisma, PrismaClient, WorkspaceRole } from '@prisma/client';
import crypto from 'crypto';
import { logger } from '../../utils/logger';
import { NotFoundError, AppError } from '../../core/errors/AppError';
import { AuditAction } from '../../core/types';
import { withFinancialTransaction } from '../../core/db/transaction';

export const WORKSPACE_INVITE_EXPIRY_DAYS = 7;
export const WORKSPACE_INVITE_EXPIRY_MS = WORKSPACE_INVITE_EXPIRY_DAYS * 24 * 60 * 60 * 1000;

export interface PendingInviteData {
    email: string;
    workspaceId: string;
    role?: WorkspaceRole;
    invitedById: string;
}

/**
 * Shared transaction-scoped advisory lock for all mutations touching a
 * `(workspaceId, email)` pending invitation (create/re-invite, accept,
 * decline, cancel). Serializes concurrent re-invite + accept cleanly so a
 * recipient never joins under a stale role or triggers a 500 error.
 */
export async function lockWorkspaceInviteEmail(
    tx: Prisma.TransactionClient,
    workspaceId: string,
    email: string,
): Promise<void> {
    const normalizedEmail = email.trim().toLowerCase();
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`pending_invite:${workspaceId}:${normalizedEmail}`}, 0))`;
}

/**
 * Manages invite flows for users.
 *
 * When a member is invited to a workspace, we store a PendingInvite with a unique token and expiry.
 * The user can explicitly accept or decline it from their dashboard.
 */
@injectable()
export class InvitesService {
    constructor(@inject('PrismaClient') private prisma: PrismaClient) {}

    /**
     * Upsert a pending invite inside an existing transaction (caller must hold
     * `lockWorkspaceInviteEmail(tx, workspaceId, email)`).
     */
    async upsertPendingInviteInTx(tx: Prisma.TransactionClient, data: PendingInviteData) {
        const normalizedEmail = data.email.trim().toLowerCase();
        const nextRole = data.role ?? WorkspaceRole.MEMBER;
        const expiresAt = new Date(Date.now() + WORKSPACE_INVITE_EXPIRY_MS);
        const token = crypto.randomBytes(32).toString('hex');

        const existingRows = await tx.pendingInvite.findMany({
            where: {
                workspaceId: data.workspaceId,
                email: { equals: normalizedEmail, mode: 'insensitive' },
            },
            orderBy: [{ createdAt: 'desc' }, { id: 'asc' }],
        });

        if (existingRows.length > 0) {
            // Prefer a row already stored in canonical lowercase to avoid
            // colliding on @@unique([workspaceId, email]) while merging duplicates.
            const canonical =
                existingRows.find((row) => row.email === normalizedEmail) ?? existingRows[0];
            const duplicates = existingRows.filter((row) => row.id !== canonical.id);
            if (duplicates.length > 0) {
                await tx.pendingInvite.deleteMany({
                    where: { id: { in: duplicates.map((row) => row.id) } },
                });
            }

            return tx.pendingInvite.update({
                where: { id: canonical.id },
                data: {
                    email: normalizedEmail,
                    role: nextRole,
                    invitedById: data.invitedById,
                    token,
                    expiresAt,
                },
            });
        }

        return tx.pendingInvite.create({
            data: {
                email: normalizedEmail,
                workspaceId: data.workspaceId,
                role: nextRole,
                invitedById: data.invitedById,
                token,
                expiresAt,
            },
        });
    }

    /**
     * Cancel a workspace's pending invitation inside an existing transaction
     * (caller must hold `lockWorkspaceInviteEmail`).
     */
    async cancelWorkspaceInviteInTx(
        tx: Prisma.TransactionClient,
        workspaceId: string,
        inviteId: string,
        cancelledByUserId: string,
    ) {
        const invite = await tx.pendingInvite.findFirst({
            where: { id: inviteId, workspaceId },
        });
        if (!invite) {
            throw new NotFoundError('Invitation');
        }

        const deleted = await tx.pendingInvite.deleteMany({
            where: { id: invite.id, workspaceId },
        });
        if (deleted.count === 0) {
            throw new NotFoundError('Invitation');
        }

        await tx.auditLog.create({
            data: {
                userId: cancelledByUserId,
                workspaceId,
                action: AuditAction.INVITE_CANCELLED,
                resource: 'pending_invite',
                resourceId: invite.id,
                details: {
                    cancelledEmail: invite.email.toLowerCase(),
                    role: invite.role,
                } as any,
            },
        });

        return { id: invite.id, cancelled: true as const };
    }

    /**
     * Explicitly accept an invitation to join a workspace.
     *
     * Serialized under `lockWorkspaceInviteEmail` with re-invite/cancel/decline
     * so concurrent role updates and double-accepts never race or 500.
     */
    async acceptInvite(inviteId: string, userId: string, email: string) {
        const normalizedEmail = email.trim().toLowerCase();
        const preview = await this.prisma.pendingInvite.findUnique({
            where: { id: inviteId },
            include: { workspace: { select: { id: true, isActive: true, type: true } } },
        });

        if (!preview || preview.email.toLowerCase() !== normalizedEmail) {
            throw new NotFoundError('Invitation');
        }

        if (!preview.workspace.isActive || preview.workspace.type === 'PERSONAL') {
            await this.prisma.pendingInvite.deleteMany({
                where: {
                    id: preview.id,
                    workspace: { OR: [{ isActive: false }, { type: 'PERSONAL' }] },
                },
            });
            throw new AppError(
                'This workspace is no longer accepting invitations',
                400,
                'INVALID_OPERATION',
            );
        }

        if (preview.expiresAt < new Date()) {
            // Only delete if still expired so a concurrent re-invite renewal is never wiped.
            await this.prisma.pendingInvite.deleteMany({
                where: { id: preview.id, expiresAt: { lt: new Date() } },
            });
            throw new AppError('Invitation has expired', 400, 'INVITE_EXPIRED');
        }

        const member = await withFinancialTransaction(
            this.prisma,
            async (tx) => {
                // Acquire the shared (workspace, email) lock BEFORE reading or claiming.
                await lockWorkspaceInviteEmail(tx, preview.workspaceId, normalizedEmail);
                await tx.$queryRaw`SELECT id FROM pending_invites WHERE id = ${inviteId}::uuid FOR UPDATE`;
                const invite = await tx.pendingInvite.findUnique({
                    where: { id: inviteId },
                    include: { workspace: { select: { id: true, isActive: true, type: true } } },
                });

                if (!invite || invite.email.toLowerCase() !== normalizedEmail) {
                    throw new NotFoundError('Invitation');
                }
                if (!invite.workspace.isActive || invite.workspace.type === 'PERSONAL') {
                    throw new AppError(
                        'This workspace is no longer accepting invitations',
                        400,
                        'INVALID_OPERATION',
                    );
                }
                if (invite.expiresAt < new Date()) {
                    throw new AppError('Invitation has expired', 400, 'INVITE_EXPIRED');
                }

                // Atomically claim the invite (and clear any legacy mixed-case duplicates for this workspace/email).
                const claimed = await tx.pendingInvite.deleteMany({
                    where: { id: invite.id },
                });
                if (claimed.count === 0) {
                    throw new NotFoundError('Invitation');
                }

                await tx.pendingInvite.deleteMany({
                    where: {
                        workspaceId: invite.workspaceId,
                        email: { equals: normalizedEmail, mode: 'insensitive' },
                    },
                });

                // Check if user is already a member
                const existingMember = await tx.workspaceMember.findUnique({
                    where: {
                        workspaceId_userId: {
                            workspaceId: invite.workspaceId,
                            userId,
                        },
                    },
                });

                let newMember;
                if (!existingMember) {
                    newMember = await tx.workspaceMember.create({
                        data: {
                            workspaceId: invite.workspaceId,
                            userId,
                            role: invite.role,
                        },
                    });

                    await tx.auditLog.create({
                        data: {
                            userId,
                            workspaceId: invite.workspaceId,
                            action: AuditAction.MEMBER_INVITED,
                            resource: 'workspace_member',
                            resourceId: newMember.id,
                            details: { acceptedInviteId: invite.id, role: invite.role } as any,
                        },
                    });
                }

                return existingMember || newMember;
            },
            { label: 'pending-invite-accept' },
        );

        logger.info(`User ${userId} accepted invite ${inviteId}`);
        return member;
    }

    /**
     * Explicitly decline an invitation.
     */
    async declineInvite(inviteId: string, email: string) {
        const normalizedEmail = email.trim().toLowerCase();
        const preview = await this.prisma.pendingInvite.findUnique({
            where: { id: inviteId },
            select: { workspaceId: true, email: true },
        });
        if (!preview || preview.email.toLowerCase() !== normalizedEmail) {
            throw new NotFoundError('Invitation');
        }

        await withFinancialTransaction(
            this.prisma,
            async (tx) => {
                await lockWorkspaceInviteEmail(tx, preview.workspaceId, normalizedEmail);
                const invite = await tx.pendingInvite.findUnique({
                    where: { id: inviteId },
                });

                if (!invite || invite.email.toLowerCase() !== normalizedEmail) {
                    throw new NotFoundError('Invitation');
                }

                const deleted = await tx.pendingInvite.deleteMany({
                    where: { id: invite.id },
                });
                if (deleted.count === 0) {
                    throw new NotFoundError('Invitation');
                }

                await tx.auditLog.create({
                    data: {
                        userId: null,
                        workspaceId: invite.workspaceId,
                        action: 'INVITE_DECLINED',
                        resource: 'pending_invite',
                        resourceId: invite.id,
                        details: { declinedByEmail: normalizedEmail } as any,
                    },
                });
            },
            { label: 'pending-invite-decline' },
        );

        logger.info(`Email ${normalizedEmail} declined invite ${inviteId}`);
        return { success: true };
    }

    /**
     * Get all pending invites for an email address.
     */
    async getPendingInvites(email: string) {
        return this.prisma.pendingInvite.findMany({
            where: {
                email: { equals: email.trim(), mode: 'insensitive' },
                expiresAt: { gte: new Date() },
                workspace: { isActive: true, type: 'BUSINESS' },
            },
            include: {
                workspace: { select: { id: true, name: true } },
                invitedBy: { select: { id: true, firstName: true, lastName: true, email: true } },
            },
            orderBy: { createdAt: 'desc' },
        });
    }

    /**
     * Get all pending invites for a specific workspace.
     */
    async getWorkspacePendingInvites(workspaceId: string) {
        return this.prisma.pendingInvite.findMany({
            where: {
                workspaceId,
                // Include both valid and expired (or just valid)
                // Assuming admins might want to see all until they are deleted or resolved.
                // Let's filter out trivially expired ones or show them?
                // Let's just show active ones:
                expiresAt: { gte: new Date() },
            },
            include: {
                invitedBy: { select: { id: true, firstName: true, lastName: true, email: true } },
            },
            orderBy: { createdAt: 'desc' },
        });
    }
}
