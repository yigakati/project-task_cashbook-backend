import { injectable, inject } from 'tsyringe';
import { assertWorkspaceFeature } from '../../core/features/feature-access';
import { Prisma, PrismaClient, WorkSessionStatus } from '@prisma/client';
import { withFinancialTransaction } from '../../core/db/transaction';
import { MembersRepository } from './members.repository';
import {
    NotFoundError,
    ConflictError,
    AuthorizationError,
    AppError,
} from '../../core/errors/AppError';
import { AuditAction, WorkspaceRole } from '../../core/types';
import {
    assignableRoles,
    WorkspacePermission,
    hasWorkspacePermission,
} from '../../core/types/workspace-permissions';
import { workspaceUserCan } from '../../core/authz/workspace-access';
import { InviteMemberDto, UpdateMemberRoleDto, ImportMembersDto } from './members.dto';
import { InvitesService, lockWorkspaceInviteEmail } from '../invites/invites.service';
import { sendEmail } from '../../config/email';
import {
    workspaceInviteEmailTemplate,
    workspaceInviteSignupEmailTemplate,
} from '../../utils/emailTemplates';
import { config } from '../../config';
import { logger } from '../../utils/logger';

@injectable()
export class MembersService {
    constructor(
        private membersRepository: MembersRepository,
        private invitesService: InvitesService,
        @inject('PrismaClient') private prisma: PrismaClient,
    ) {}

    async getWorkspaceMembers(workspaceId: string) {
        return this.membersRepository.findByWorkspaceId(workspaceId);
    }

    async getPendingInvites(workspaceId: string) {
        const workspace = await this.prisma.workspace.findUnique({
            where: { id: workspaceId },
            select: { type: true },
        });
        if (!workspace || workspace.type === 'PERSONAL') {
            return [];
        }
        return this.invitesService.getWorkspacePendingInvites(workspaceId);
    }

    /**
     * Decide whether `actor` may put someone in `targetRole`.
     *
     * Two grants reach this: MANAGE_MEMBERS (owner, admin, HR) and the narrower
     * MANAGE_SUB_ACCOUNTANTS (accountant). Holding one is not enough on its own
     * — assignableRoles() then caps what the actor may hand out:
     *
     *   ACCOUNTANT -> SUB_ACCOUNTANT, MEMBER
     *   HR         -> MEMBER
     *
     * so neither can promote anyone to their own level or above. The
     * currentTargetRole check below is the other half: without it an HR could
     * "assign MEMBER" to an existing admin and demote them.
     */
    private async assertCanAssignRole(
        workspaceId: string,
        actorUserId: string,
        targetRole: WorkspaceRole,
        currentTargetRole?: WorkspaceRole,
        db: Prisma.TransactionClient | PrismaClient = this.prisma,
    ): Promise<void> {
        const workspace = await db.workspace.findUnique({
            where: { id: workspaceId },
            select: { ownerId: true },
        });

        const actorRole: WorkspaceRole =
            workspace?.ownerId === actorUserId
                ? WorkspaceRole.OWNER
                : ((
                      await db.workspaceMember.findUnique({
                          where: { workspaceId_userId: { workspaceId, userId: actorUserId } },
                          select: { role: true },
                      })
                  )?.role as WorkspaceRole);

        if (!actorRole) {
            throw new AuthorizationError('You are not a member of this workspace');
        }

        const canManageAnyone = hasWorkspacePermission(
            actorRole,
            WorkspacePermission.MANAGE_MEMBERS,
        );
        const canManageSubAccountants = hasWorkspacePermission(
            actorRole,
            WorkspacePermission.MANAGE_SUB_ACCOUNTANTS,
        );

        if (!canManageAnyone && !canManageSubAccountants) {
            throw new AuthorizationError('You cannot manage members in this workspace');
        }

        const allowed = assignableRoles(actorRole);
        if (!allowed.includes(targetRole)) {
            throw new AuthorizationError(
                `Your role (${actorRole}) can only assign: ${allowed.join(', ')}`,
            );
        }

        // Changing someone's role also requires authority over the role they
        // currently hold, so an accountant cannot demote an admin.
        if (currentTargetRole && !allowed.includes(currentTargetRole)) {
            throw new AuthorizationError(
                `Your role (${actorRole}) cannot modify a member who is ${currentTargetRole}`,
            );
        }
    }

    /**
     * Decide whether `actor` may put (or remove) a staff tag on someone.
     *
     * Tags are ordinarily just labels — "this person works the bar" — and ride
     * on MANAGE_MEMBERS along with everything else about a membership.
     *
     * TICKETING is the exception, and the reason this method is separate. That
     * tag admits its holder to the ticket desk, where confirming a sale posts a
     * cashbook entry and moves a wallet. HR holds MANAGE_MEMBERS and no
     * financial permission whatsoever; without this check, HR could grant the
     * ability to post money by "labelling" somebody, which is precisely the kind
     * of sideways escalation assignableRoles() exists to prevent on the role
     * axis. So setting or clearing TICKETING requires MANAGE_TICKETING.
     */
    private async assertCanAssignStaffTag(
        workspaceId: string,
        actorUserId: string,
        nextTag: string | null,
        currentTag: string | null,
    ): Promise<void> {
        const touchesTicketing = nextTag === 'TICKETING' || currentTag === 'TICKETING';
        if (!touchesTicketing) return;

        const canManageTicketing = await workspaceUserCan(
            this.prisma,
            workspaceId,
            actorUserId,
            WorkspacePermission.MANAGE_TICKETING,
        );

        if (!canManageTicketing) {
            throw new AuthorizationError(
                'Only someone who can manage ticketing may put a member on the ticket desk',
            );
        }

        // Putting someone ON the desk needs a desk. Reading an existing tag,
        // keeping it, or taking someone off stays possible with ticketing off,
        // so a workspace can always clean up after switching the module off.
        if (nextTag === 'TICKETING' && currentTag !== 'TICKETING') {
            await assertWorkspaceFeature(workspaceId, 'TICKETING', actorUserId, {
                db: this.prisma,
            });
        }
    }

    async inviteMember(workspaceId: string, invitedByUserId: string, dto: InviteMemberDto) {
        const normalizedEmail = dto.email.trim().toLowerCase();

        const { invite, workspace, inviterName, targetUser } = await withFinancialTransaction(
            this.prisma,
            async (tx) => {
                // Acquire the same (workspace, email) advisory lock used by accept/decline/cancel
                // so concurrent re-invites and acceptances serialize cleanly (zero 500s, zero stale-role joins).
                await lockWorkspaceInviteEmail(tx, workspaceId, normalizedEmail);

                const workspace = await tx.workspace.findUnique({
                    where: { id: workspaceId },
                    select: { name: true, type: true },
                });

                if (!workspace) {
                    throw new NotFoundError('Workspace');
                }

                if (workspace.type === 'PERSONAL') {
                    throw new AppError(
                        'Cannot invite members to a personal workspace. Only business workspaces support invitations.',
                        400,
                        'INVALID_OPERATION',
                    );
                }

                await this.assertCanAssignRole(
                    workspaceId,
                    invitedByUserId,
                    dto.role as WorkspaceRole,
                    undefined,
                    tx,
                );

                // Verify role authority over any existing unexpired pending invite INSIDE the lock.
                const existingInvites = await tx.pendingInvite.findMany({
                    where: {
                        workspaceId,
                        email: { equals: normalizedEmail, mode: 'insensitive' },
                        expiresAt: { gte: new Date() },
                    },
                    select: { id: true, role: true },
                });
                for (const existingInvite of existingInvites) {
                    await this.assertCanAssignRole(
                        workspaceId,
                        invitedByUserId,
                        dto.role as WorkspaceRole,
                        existingInvite.role as WorkspaceRole,
                        tx,
                    );
                }

                const inviter = await tx.user.findUnique({
                    where: { id: invitedByUserId },
                    select: { firstName: true, lastName: true },
                });
                const inviterName = inviter
                    ? `${inviter.firstName} ${inviter.lastName}`
                    : 'A team member';

                const targetUser = await tx.user.findFirst({
                    where: { email: { equals: normalizedEmail, mode: 'insensitive' } },
                });

                if (targetUser) {
                    if (!targetUser.isActive) {
                        throw new AppError(
                            'Cannot invite deactivated user',
                            400,
                            'INVALID_OPERATION',
                        );
                    }

                    // Check membership INSIDE the lock so an acceptance that just committed
                    // refuses the re-invite with 409 instead of minting a stale invite.
                    const existing = await tx.workspaceMember.findUnique({
                        where: {
                            workspaceId_userId: { workspaceId, userId: targetUser.id },
                        },
                    });
                    if (existing) {
                        throw new ConflictError('User is already a member of this workspace');
                    }
                }

                const invite = await this.invitesService.upsertPendingInviteInTx(tx, {
                    email: normalizedEmail,
                    workspaceId,
                    role: dto.role as any,
                    invitedById: invitedByUserId,
                });

                await tx.auditLog.create({
                    data: {
                        userId: invitedByUserId,
                        workspaceId,
                        action: AuditAction.MEMBER_INVITED,
                        resource: 'pending_invite',
                        resourceId: invite.id,
                        details: {
                            invitedEmail: normalizedEmail,
                            role: dto.role,
                            pending: true,
                        } as any,
                    },
                });

                return { invite, workspace, inviterName, targetUser };
            },
            { label: 'member-invite' },
        );

        if (targetUser) {
            // Send "you have a new invite" email
            sendEmail({
                to: normalizedEmail,
                subject: `You've been invited to ${workspace.name} on ${config.APP_NAME}`,
                html: workspaceInviteEmailTemplate(
                    targetUser.firstName,
                    workspace.name,
                    inviterName,
                    dto.role,
                    invite.expiresAt,
                ),
            }).catch((err) =>
                logger.error('Failed to send workspace invite email', {
                    email: normalizedEmail,
                    err,
                }),
            );
        } else {
            // Send "sign up to join" email
            sendEmail({
                to: normalizedEmail,
                subject: `${inviterName} invited you to join ${workspace.name} on ${config.APP_NAME}`,
                html: workspaceInviteSignupEmailTemplate(
                    normalizedEmail,
                    workspace.name,
                    inviterName,
                    dto.role,
                    invite.expiresAt,
                ),
            }).catch((err) =>
                logger.error('Failed to send workspace invite signup email', {
                    email: normalizedEmail,
                    err,
                }),
            );
        }

        return { invite, status: 'pending' as const };
    }

    async cancelPendingInvite(workspaceId: string, inviteId: string, actorUserId: string) {
        const preview = await this.prisma.pendingInvite.findFirst({
            where: { id: inviteId, workspaceId },
            select: { email: true },
        });
        if (!preview) {
            // Still verify workspace type for clearer 400 vs 404 on personal workspaces.
            const ws = await this.prisma.workspace.findUnique({
                where: { id: workspaceId },
                select: { type: true },
            });
            if (!ws) throw new NotFoundError('Workspace');
            if (ws.type === 'PERSONAL') {
                throw new AppError(
                    'Personal workspaces do not have team invitations.',
                    400,
                    'INVALID_OPERATION',
                );
            }
            throw new NotFoundError('Invitation');
        }

        return withFinancialTransaction(
            this.prisma,
            async (tx) => {
                await lockWorkspaceInviteEmail(tx, workspaceId, preview.email);

                const workspace = await tx.workspace.findUnique({
                    where: { id: workspaceId },
                    select: { type: true },
                });
                if (!workspace) {
                    throw new NotFoundError('Workspace');
                }
                if (workspace.type === 'PERSONAL') {
                    throw new AppError(
                        'Personal workspaces do not have team invitations.',
                        400,
                        'INVALID_OPERATION',
                    );
                }

                const invite = await tx.pendingInvite.findFirst({
                    where: { id: inviteId, workspaceId },
                    select: { id: true, role: true },
                });
                if (!invite) {
                    throw new NotFoundError('Invitation');
                }

                // Caller must hold authority over the invited role so HR/Accountant
                // cannot cancel an Owner or Admin's higher-privilege invitation.
                await this.assertCanAssignRole(
                    workspaceId,
                    actorUserId,
                    invite.role as WorkspaceRole,
                    invite.role as WorkspaceRole,
                    tx,
                );

                return this.invitesService.cancelWorkspaceInviteInTx(
                    tx,
                    workspaceId,
                    inviteId,
                    actorUserId,
                );
            },
            { label: 'member-cancel-invite' },
        );
    }

    async getImportableMembers(targetWorkspaceId: string, currentUserId: string) {
        const targetWorkspace = await this.prisma.workspace.findUnique({
            where: { id: targetWorkspaceId },
            select: { type: true },
        });
        if (!targetWorkspace || targetWorkspace.type === 'PERSONAL') {
            return [];
        }

        // 1. Get all members in the current workspace to filter them out
        const targetMembers = await this.prisma.workspaceMember.findMany({
            where: { workspaceId: targetWorkspaceId },
            select: { userId: true },
        });
        const targetUserIds = new Set(targetMembers.map((m) => m.userId));

        // 2. Find all other workspaces where current user is OWNER
        const otherWorkspaces = await this.prisma.workspaceMember.findMany({
            where: {
                userId: currentUserId,
                role: 'OWNER',
                workspaceId: { not: targetWorkspaceId },
            },
            include: {
                workspace: {
                    select: { id: true, name: true, type: true },
                },
            },
        });

        const otherWorkspaceIds = otherWorkspaces.map((m) => m.workspaceId);

        if (otherWorkspaceIds.length === 0) {
            return [];
        }

        // 3. Find members in these other workspaces
        const possibleMembers = await this.prisma.workspaceMember.findMany({
            where: {
                workspaceId: { in: otherWorkspaceIds },
            },
            include: {
                user: {
                    select: { id: true, firstName: true, lastName: true, email: true },
                },
            },
        });

        // 4. Group by workspace, filtering out those already in target
        const importableByWorkspace = otherWorkspaces.map((ow) => {
            const members = possibleMembers
                .filter(
                    (pm) =>
                        pm.workspaceId === ow.workspaceId &&
                        pm.userId !== currentUserId &&
                        !targetUserIds.has(pm.userId),
                )
                .map((pm) => ({
                    userId: pm.user.id,
                    firstName: pm.user.firstName,
                    lastName: pm.user.lastName,
                    email: pm.user.email,
                    roleInSource: pm.role,
                }));

            return {
                sourceWorkspaceId: ow.workspace.id,
                sourceWorkspaceName: ow.workspace.name,
                sourceWorkspaceType: ow.workspace.type,
                importableMembers: members,
            };
        });

        // Filter out workspaces that have 0 importable members
        return importableByWorkspace.filter((w) => w.importableMembers.length > 0);
    }

    async importMembers(targetWorkspaceId: string, importingUserId: string, dto: ImportMembersDto) {
        if (targetWorkspaceId === dto.sourceWorkspaceId) {
            throw new AppError(
                'Source and target workspaces must be different',
                400,
                'INVALID_OPERATION',
            );
        }

        const targetWorkspace = await this.prisma.workspace.findUnique({
            where: { id: targetWorkspaceId },
            select: { type: true },
        });
        if (!targetWorkspace) {
            throw new NotFoundError('Workspace');
        }
        if (targetWorkspace.type === 'PERSONAL') {
            throw new AppError(
                'Cannot import members into a personal workspace. Only business workspaces support team members.',
                400,
                'INVALID_OPERATION',
            );
        }

        const sourceMembership = await this.prisma.workspaceMember.findUnique({
            where: {
                workspaceId_userId: {
                    workspaceId: dto.sourceWorkspaceId,
                    userId: importingUserId,
                },
            },
        });

        if (!sourceMembership || sourceMembership.role !== 'OWNER') {
            throw new AuthorizationError(
                'You must be the OWNER of the source workspace to import its members',
            );
        }

        const targetMembership = await this.prisma.workspaceMember.findUnique({
            where: {
                workspaceId_userId: {
                    workspaceId: targetWorkspaceId,
                    userId: importingUserId,
                },
            },
        });

        if (!targetMembership || targetMembership.role !== 'OWNER') {
            throw new AuthorizationError(
                'You must be the OWNER of the target workspace to import members',
            );
        }

        const userIdsToImport = dto.members.map((m) => m.userId);

        const validSourceMembers = await this.prisma.workspaceMember.findMany({
            where: {
                workspaceId: dto.sourceWorkspaceId,
                userId: { in: userIdsToImport },
            },
        });

        const validSourceUserIds = new Set(validSourceMembers.map((m) => m.userId));

        const existingTargetMembers = await this.prisma.workspaceMember.findMany({
            where: {
                workspaceId: targetWorkspaceId,
                userId: { in: Array.from(validSourceUserIds) },
            },
        });

        const existingTargetUserIds = new Set(existingTargetMembers.map((m) => m.userId));

        const newMembersToImport = dto.members.filter(
            (m) => validSourceUserIds.has(m.userId) && !existingTargetUserIds.has(m.userId),
        );

        if (newMembersToImport.length === 0) {
            return { importedCount: 0, message: 'No new valid members found to import' };
        }

        const userEmails = await this.prisma.user.findMany({
            where: { id: { in: newMembersToImport.map((m) => m.userId) } },
            select: { id: true, email: true },
        });
        const emailByUserId = new Map(userEmails.map((u) => [u.id, u.email.trim().toLowerCase()]));

        // Sort deterministically by normalized email so advisory locks are always
        // acquired in one canonical order across concurrent imports and invites.
        const sortedMembersToImport = [...newMembersToImport].sort((a, b) =>
            (emailByUserId.get(a.userId) ?? '').localeCompare(emailByUserId.get(b.userId) ?? ''),
        );

        const importedMembers = await withFinancialTransaction(
            this.prisma,
            async (tx) => {
                for (const m of sortedMembersToImport) {
                    const email = emailByUserId.get(m.userId);
                    if (email) {
                        await lockWorkspaceInviteEmail(tx, targetWorkspaceId, email);
                    }
                }

                const added = [];
                for (const m of sortedMembersToImport) {
                    const already = await tx.workspaceMember.findUnique({
                        where: {
                            workspaceId_userId: {
                                workspaceId: targetWorkspaceId,
                                userId: m.userId,
                            },
                        },
                        select: { id: true },
                    });
                    if (already) continue;

                    const newMember = await tx.workspaceMember.create({
                        data: {
                            workspaceId: targetWorkspaceId,
                            userId: m.userId,
                            role: m.role,
                        },
                    });
                    added.push(newMember);

                    // Clear any open pending invitation for this imported user so a
                    // stale Admin invite cannot survive removal and re-grant access.
                    const email = emailByUserId.get(m.userId);
                    if (email) {
                        await tx.pendingInvite.deleteMany({
                            where: {
                                workspaceId: targetWorkspaceId,
                                email: { equals: email, mode: 'insensitive' },
                            },
                        });
                    }

                    await tx.auditLog.create({
                        data: {
                            userId: importingUserId,
                            workspaceId: targetWorkspaceId,
                            action: AuditAction.MEMBER_IMPORTED,
                            resource: 'workspace_member',
                            resourceId: newMember.id,
                            details: {
                                sourceWorkspaceId: dto.sourceWorkspaceId,
                                importedUserId: m.userId,
                                role: m.role,
                            } as any,
                        },
                    });
                }
                return added;
            },
            { label: 'member-import' },
        );

        return {
            importedCount: importedMembers.length,
            members: importedMembers,
            message: `Successfully imported ${importedMembers.length} member(s)`,
        };
    }

    async updateMemberRole(
        workspaceId: string,
        targetUserId: string,
        updatedByUserId: string,
        dto: UpdateMemberRoleDto,
    ) {
        const membership = await this.membersRepository.findByWorkspaceAndUser(
            workspaceId,
            targetUserId,
        );
        if (!membership) {
            throw new NotFoundError('Workspace member');
        }

        if (membership.role === 'OWNER') {
            throw new AppError(
                'Cannot change the role of workspace owner',
                400,
                'INVALID_OPERATION',
            );
        }

        const oldRole = membership.role as WorkspaceRole;
        const oldTag = (membership as { staffTag?: string | null }).staffTag ?? null;

        // Authority is checked per axis. Changing the role runs the
        // assignableRoles ceiling; changing the tag runs the ticket-desk check.
        // A request that changes only one must not be gated on the other.
        if (dto.role !== undefined) {
            await this.assertCanAssignRole(
                workspaceId,
                updatedByUserId,
                dto.role as WorkspaceRole,
                oldRole,
            );
        }

        if (dto.staffTag !== undefined) {
            // Retagging someone still requires authority over the role they
            // hold — otherwise HR could relabel an admin.
            await this.assertCanAssignRole(workspaceId, updatedByUserId, oldRole, oldRole);
            await this.assertCanAssignStaffTag(workspaceId, updatedByUserId, dto.staffTag, oldTag);
        }

        const updated = await this.membersRepository.updateMembership(workspaceId, targetUserId, {
            ...(dto.role !== undefined ? { role: dto.role } : {}),
            ...(dto.staffTag !== undefined ? { staffTag: dto.staffTag } : {}),
        });

        if (dto.role !== undefined && dto.role !== oldRole) {
            await this.prisma.auditLog.create({
                data: {
                    userId: updatedByUserId,
                    workspaceId,
                    action: AuditAction.MEMBER_ROLE_CHANGED,
                    resource: 'workspace_member',
                    resourceId: membership.id,
                    details: { oldRole, newRole: dto.role, targetUserId } as any,
                },
            });
        }

        if (dto.staffTag !== undefined && dto.staffTag !== oldTag) {
            await this.prisma.auditLog.create({
                data: {
                    userId: updatedByUserId,
                    workspaceId,
                    action: AuditAction.MEMBER_STAFF_TAG_CHANGED,
                    resource: 'workspace_member',
                    resourceId: membership.id,
                    details: {
                        oldStaffTag: oldTag,
                        newStaffTag: dto.staffTag,
                        targetUserId,
                    } as any,
                },
            });
        }

        return updated;
    }

    async removeMember(workspaceId: string, targetUserId: string, removedByUserId: string) {
        const membership = await this.membersRepository.findByWorkspaceAndUser(
            workspaceId,
            targetUserId,
        );
        if (!membership) {
            throw new NotFoundError('Workspace member');
        }

        if (membership.role === 'OWNER') {
            throw new AppError('Cannot remove workspace owner', 400, 'INVALID_OPERATION');
        }

        // Also remove from all cashbooks in this workspace
        await this.prisma.$transaction(async (tx) => {
            // Remove cashbook memberships in this workspace
            const cashbooks = await tx.cashbook.findMany({
                where: { workspaceId },
                select: { id: true },
            });

            if (cashbooks.length > 0) {
                await tx.cashbookMember.deleteMany({
                    where: {
                        userId: targetUserId,
                        cashbookId: { in: cashbooks.map((c) => c.id) },
                    },
                });
            }

            // Close any session they left running here. A member may only have
            // one open session across ALL workspaces, so leaving this one open
            // would lock them out of clocking in anywhere else — in a workspace
            // they can no longer even reach to close it.
            const openSession = await tx.workSession.findFirst({
                where: { workspaceId, userId: targetUserId, clockOut: null },
            });
            if (openSession) {
                const closedAt = new Date();
                await tx.workSessionPresence.updateMany({
                    where: { sessionId: openSession.id, endedAt: null },
                    data: { endedAt: closedAt },
                });
                await tx.workSession.update({
                    where: { id: openSession.id },
                    data: {
                        clockOut: closedAt,
                        totalMinutes: Math.max(
                            0,
                            Math.floor(
                                (closedAt.getTime() - openSession.clockIn.getTime()) / 60_000,
                            ),
                        ),
                        workedMinutes: Math.max(
                            0,
                            Math.floor(
                                (closedAt.getTime() - openSession.clockIn.getTime()) / 60_000,
                            ),
                        ),
                        status: WorkSessionStatus.ADMIN_CLOSED,
                        // Presence exists only while a session is open; the
                        // work_sessions_presence_matches_state CHECK enforces it.
                        presenceStatus: null,
                        closedById: removedByUserId,
                        closureReason: 'MEMBERSHIP_ENDED',
                    },
                });
            }

            await tx.workspaceMember.delete({
                where: { workspaceId_userId: { workspaceId, userId: targetUserId } },
            });

            await tx.auditLog.create({
                data: {
                    userId: removedByUserId,
                    workspaceId,
                    action: AuditAction.MEMBER_REMOVED,
                    resource: 'workspace_member',
                    details: {
                        targetUserId,
                        closedOpenSessionId: openSession?.id ?? null,
                    } as any,
                },
            });
        });
    }
}
