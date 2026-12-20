import { injectable, inject } from 'tsyringe';
import { PrismaClient } from '@prisma/client';
import { WorkspacesRepository } from './workspaces.repository';
import { NotFoundError, AuthorizationError, AppError } from '../../core/errors/AppError';
import { WorkspaceType, WorkspaceRole, AuditAction } from '../../core/types';
import { CreateWorkspaceDto, UpdateWorkspaceDto } from './workspaces.dto';
import { assertSupportedBaseCurrency } from '../../core/finance';
import { config } from '../../config';
import { businessWorkspaceLimit, ownedBusinessWorkspaces } from '../../core/billing/entitlements';
import {
    provisionWorkspaceAccounting,
    seedDefaultWalletAccounts,
    seedDefaultCashbook,
} from '../../core/ledger/coa.seed';
import { seedDefaultWorkspaceFeatures } from '../../core/features/workspace-feature-seed';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { toLegacyFeatureList } from '../../core/authz/workspace-features';

@injectable()
export class WorkspacesService {
    constructor(
        private workspacesRepository: WorkspacesRepository,
        @inject('PrismaClient') private prisma: PrismaClient,
        private featureResolver: FeatureResolverService,
    ) { }

    /**
     * Every workspace the user owns or belongs to, each with
     * `resolvedFeatures` (every catalog feature as THIS caller sees it) and
     * the legacy `features` list older clients still read.
     *
     * All workspaces are resolved together — one cached platform read and at
     * most one plan query — never once per workspace.
     */
    async getUserWorkspaces(userId: string, claimsSuperAdmin = false) {
        const [{ owned, member }, isSuperAdmin] = await Promise.all([
            this.workspacesRepository.findUserWorkspaces(userId),
            // The JWT claim can outlive a revoked grant, so elevation is
            // re-checked against the database; a non-admin claim costs nothing.
            claimsSuperAdmin
                ? this.prisma.user
                      .findUnique({ where: { id: userId }, select: { isSuperAdmin: true } })
                      .then((u) => u?.isSuperAdmin === true)
                : Promise.resolve(false),
        ]);

        // An owner is also an OWNER member, so a workspace can be in both
        // lists; resolve each one once.
        const unique = [...new Map([...owned, ...member].map((w) => [w.id, w])).values()];
        const resolved = await this.featureResolver.resolveForWorkspaces(unique, { userId, isSuperAdmin });
        const hydrate = <W extends (typeof owned)[number] | (typeof member)[number]>(w: W) => {
            const resolvedFeatures = resolved.get(w.id)!;
            return {
                ...w,
                // Legacy clients read this list: derive it from the same
                // resolution so the two can never disagree for this caller.
                features: toLegacyFeatureList(w.features, resolvedFeatures),
                resolvedFeatures,
            };
        };

        return { owned: owned.map(hydrate), member: member.map(hydrate) };
    }

    async getWorkspace(workspaceId: string, userId: string) {
        const workspace = await this.workspacesRepository.findById(workspaceId);
        if (!workspace || !workspace.isActive) {
            throw new NotFoundError('Workspace');
        }
        return workspace;
    }

    async createBusinessWorkspace(userId: string, dto: CreateWorkspaceDto) {
        const defaultCurrency = assertSupportedBaseCurrency(dto.defaultCurrency || 'UGX');
        const workspace = await this.prisma.$transaction(async (tx) => {
            if (config.PLAN_LIMITS_ENFORCED) {
                // One account's creations in a row, so two at once can't both
                // pass the count below.
                await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${`workspaces:${userId}`}, 0))`;
                const [limit, owned] = await Promise.all([
                    businessWorkspaceLimit(tx, userId),
                    ownedBusinessWorkspaces(tx, userId),
                ]);
                if (owned >= limit) {
                    throw new AppError(
                        `Your plan includes ${limit} business workspace${limit === 1 ? '' : 's'}, and you have ${owned}. `
                        + 'Upgrade your plan, or delete one you no longer use.',
                        403,
                        'PLAN_WORKSPACE_LIMIT',
                    );
                }
            }

            const ws = await tx.workspace.create({
                data: {
                    name: dto.name,
                    type: WorkspaceType.BUSINESS,
                    ownerId: userId,
                    defaultCurrency,
                },
                include: {
                    owner: {
                        select: { id: true, email: true, firstName: true, lastName: true },
                    },
                },
            });

            // Owner is automatically the first member
            await tx.workspaceMember.create({
                data: {
                    workspaceId: ws.id,
                    userId,
                    role: WorkspaceRole.OWNER,
                },
            });

            // Saved feature state from the platform defaults for a business.
            await seedDefaultWorkspaceFeatures(tx, ws.id, WorkspaceType.BUSINESS);

            // The workspace's own identity — who it is when it appears in
            // someone else's books, and the issuer half of its invoices.
            //
            // Seeded from the name and the owner's account email, which are
            // both already known and verified, so the workspace can be shared
            // as a contact immediately instead of stopping at a form. The
            // email is a starting point the org can change to a proper
            // billing address whenever it has one.
            await tx.workspaceProfile.create({
                data: {
                    workspaceId: ws.id,
                    displayName: dto.name,
                    email: ws.owner?.email ?? null,
                },
            });

            // Chart of accounts + default wallet types. Without this the
            // workspace cannot post a journal, and (before the ledger existed)
            // could not even create a wallet, since nothing seeded AccountType.
            await provisionWorkspaceAccounting(tx, ws.id, defaultCurrency);

            // The country's obvious wallets (by currency: M-Pesa, MTN MoMo,
            // PayPal, ...) plus the universal Bank and Cash on Hand, so the
            // workspace opens with something to attach entries to — and one
            // cashbook so the first entry has somewhere to live.
            await seedDefaultWalletAccounts(tx, ws.id, defaultCurrency, userId);
            await seedDefaultCashbook(tx, ws.id, defaultCurrency, userId);

            await tx.auditLog.create({
                data: {
                    userId,
                    workspaceId: ws.id,
                    action: AuditAction.WORKSPACE_CREATED,
                    resource: 'workspace',
                    resourceId: ws.id,
                    details: { name: dto.name, defaultCurrency } as any,
                },
            });

            return ws;
        });

        return workspace;
    }

    async updateWorkspace(workspaceId: string, userId: string, dto: UpdateWorkspaceDto) {
        const workspace = await this.workspacesRepository.findById(workspaceId);
        if (!workspace || !workspace.isActive) {
            throw new NotFoundError('Workspace');
        }

        if (workspace.ownerId !== userId) {
            // Check if user is an admin
            const membership = await this.prisma.workspaceMember.findUnique({
                where: { workspaceId_userId: { workspaceId, userId } },
            });
            if (!membership || (membership.role !== 'OWNER' && membership.role !== 'ADMIN')) {
                throw new AuthorizationError('Only workspace owner or admin can update workspace');
            }
        }

        if (dto.defaultCurrency !== undefined) {
            const nextCurrency = assertSupportedBaseCurrency(dto.defaultCurrency);
            if (nextCurrency !== workspace.defaultCurrency) {
                throw new AppError(
                    'Workspace base currency cannot be changed after creation',
                    400,
                    'BASE_CURRENCY_LOCKED',
                );
            }
        }

        const updated = await this.workspacesRepository.update(workspaceId, {
            ...(dto.name !== undefined && { name: dto.name }),
        });

        await this.prisma.auditLog.create({
            data: {
                userId,
                workspaceId,
                action: AuditAction.WORKSPACE_UPDATED,
                resource: 'workspace',
                resourceId: workspaceId,
                details: dto as any,
            },
        });

        return updated;
    }

    async deleteWorkspace(workspaceId: string, userId: string) {
        const workspace = await this.workspacesRepository.findById(workspaceId);
        if (!workspace || !workspace.isActive) {
            throw new NotFoundError('Workspace');
        }

        if (workspace.type === 'PERSONAL') {
            throw new AppError('Cannot delete personal workspace', 400, 'INVALID_OPERATION');
        }

        if (workspace.ownerId !== userId) {
            throw new AuthorizationError('Only the workspace owner can delete it');
        }

        await this.workspacesRepository.softDelete(workspaceId);

        await this.prisma.auditLog.create({
            data: {
                userId,
                workspaceId,
                action: AuditAction.WORKSPACE_DELETED,
                resource: 'workspace',
                resourceId: workspaceId,
            },
        });
    }
}
