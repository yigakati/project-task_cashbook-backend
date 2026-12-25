import { injectable, inject } from 'tsyringe';
import { Prisma, PrismaClient } from '@prisma/client';
import type { z } from 'zod';
import { WORKSPACE_LIST_INCLUDE, WorkspacesRepository } from './workspaces.repository';
import {
    NotFoundError,
    AuthorizationError,
    AppError,
    DetailedAppError,
} from '../../core/errors/AppError';
import { WorkspaceType, WorkspaceRole, CashbookRole, AuditAction } from '../../core/types';
import {
    CreateWorkspaceDto,
    UpdateWorkspaceDto,
    normalizeWorkspaceName,
    quickSetupSchema,
} from './workspaces.dto';
import { assertSupportedBaseCurrency } from '../../core/finance';
import { config } from '../../config';
import { businessWorkspaceLimit, ownedBusinessWorkspaces, planOf } from '../../core/billing/entitlements';
import { invoiceDesignAccess, invoiceTemplate } from '../invoicing/invoice-templates';
import {
    provisionWorkspaceAccounting,
    seedDefaultWalletAccounts,
    seedDefaultCashbook,
} from '../../core/ledger/coa.seed';
import { seedDefaultWorkspaceFeatures } from '../../core/features/workspace-feature-seed';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import type { FeatureActor, ResolvedFeatureMap } from '../../core/features/feature-resolution';
import type { FeatureKeyId } from '../../core/features/feature-catalog';
import { planSetupSelection } from '../../core/features/feature-toggle';
import { provisionTicketDeskWithin } from '../ticketing/ticketing-config.service';

type QuickSetupDto = z.infer<typeof quickSetupSchema>;

/** The feature each quick-setup card belongs to (branding is core). */
const QUICK_SETUP_FEATURES: Partial<Record<keyof QuickSetupDto, FeatureKeyId>> = {
    invoicing: 'INVOICING',
    ticketing: 'TICKETING',
    attendance: 'TIME_ATTENDANCE',
};
import { toLegacyFeatureList } from '../../core/authz/workspace-features';
import {
    assertBusinessNameAvailable,
    duplicateWorkspaceNameError,
    isBusinessNameConflict,
    isBusinessNameTaken,
    newOwnerHasWorkspaceNameError,
} from './workspace-name';
import { WORKSPACE_LOGO_INCLUDE, withWorkspaceLogo } from './workspace-logo';

type ListedWorkspace = Awaited<ReturnType<WorkspacesRepository['findUserWorkspaces']>>['owned'][number];

/** A workspace as the list returns it: its logo, and its features as this caller sees them. */
function hydrateListed<W extends ListedWorkspace>(workspace: W, resolvedFeatures: ResolvedFeatureMap) {
    return {
        ...withWorkspaceLogo(workspace),
        // Legacy clients read this list: derive it from the same resolution
        // so the two can never disagree for this caller.
        features: toLegacyFeatureList(workspace.features, resolvedFeatures),
        resolvedFeatures,
    };
}

@injectable()
export class WorkspacesService {
    constructor(
        private workspacesRepository: WorkspacesRepository,
        @inject('PrismaClient') private prisma: PrismaClient,
        private featureResolver: FeatureResolverService,
    ) { }

    /**
     * Every workspace the user owns or belongs to, each with
     * `resolvedFeatures` (every catalog feature as THIS caller sees it), the
     * legacy `features` list older clients still read, and the workspace's
     * `logoUrl` and `accentColor` for the workspace switchers.
     *
     * All workspaces are resolved together — one cached platform read and at
     * most one plan query — never once per workspace.
     */
    async getUserWorkspaces(userId: string, verifiedSuperAdmin = false) {
        // `verifiedSuperAdmin` must come from the database (isSuperAdmin &&
        // isActive), never the JWT claim — the controller passes the
        // per-request verified actor (middlewares/requireFeature.ts).
        const isSuperAdmin = verifiedSuperAdmin;
        const { owned, member } = await this.workspacesRepository.findUserWorkspaces(userId);

        // An owner is also an OWNER member, so a workspace can be in both
        // lists; resolve each one once.
        const unique = [...new Map([...owned, ...member].map((w) => [w.id, w])).values()];
        const resolved = await this.featureResolver.resolveForWorkspaces(unique, { userId, isSuperAdmin });
        const hydrate = <W extends ListedWorkspace>(w: W) => hydrateListed(w, resolved.get(w.id)!);

        return { owned: owned.map(hydrate), member: member.map(hydrate) };
    }

    async getWorkspace(workspaceId: string, userId: string) {
        const workspace = await this.workspacesRepository.findById(workspaceId);
        if (!workspace || !workspace.isActive) {
            throw new NotFoundError('Workspace');
        }
        return withWorkspaceLogo(workspace);
    }

    /**
     * Create a Business workspace — the minimal `{ name, type, defaultCurrency }`
     * exactly as before, or the Business Setup Wizard's full request (docs
     * §5.3): timezone, profile, the starting feature selection and the quick
     * setup cards, all in one transaction, so a refused card or an invalid
     * selection leaves nothing behind.
     *
     * `actor` is the caller with a DB-verified superadmin flag; only a
     * superadmin may select unpublished features (as explicit previews).
     */
    async createBusinessWorkspace(
        userId: string,
        dto: CreateWorkspaceDto,
        actor: FeatureActor = { userId, isSuperAdmin: false },
    ) {
        const defaultCurrency = assertSupportedBaseCurrency(dto.defaultCurrency || 'UGX');
        const workspace = await this.prisma.$transaction(async (tx) => {
            // A name already in use is the most common refusal: answer it
            // before the plan count, and before anything is written.
            await assertBusinessNameAvailable(tx, userId, dto.name);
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
                    ...(dto.timezone ? { timezone: dto.timezone } : {}),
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

            // Saved feature state: the wizard's selection when one is sent,
            // otherwise the platform defaults for a business (older clients).
            if (dto.selectedFeatures) {
                await this.seedSelectedFeatures(tx, ws.id, userId, actor, dto.selectedFeatures);
            } else {
                await seedDefaultWorkspaceFeatures(tx, ws.id, WorkspaceType.BUSINESS);
            }
            if (dto.quickSetup) {
                await this.assertQuickSetupSelected(tx, ws.id, actor, dto.quickSetup);
            }

            // The workspace's own identity — who it is when it appears in
            // someone else's books, and the issuer half of its invoices.
            //
            // Seeded from the name and the owner's account email, which are
            // both already known and verified, so the workspace can be shared
            // as a contact immediately instead of stopping at a form. The
            // email is a starting point the org can change to a proper
            // billing address whenever it has one.
            const profile = dto.profile ?? {};
            await tx.workspaceProfile.create({
                data: {
                    ...Object.fromEntries(
                        Object.entries(profile).map(([k, v]) => [k, v === '' ? null : v]),
                    ),
                    workspaceId: ws.id,
                    displayName: dto.name,
                    email: profile.email || (ws.owner?.email ?? null),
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

            if (dto.quickSetup) {
                await this.applyQuickSetup(tx, ws.id, defaultCurrency, userId, dto.quickSetup);
            }

            await tx.auditLog.create({
                data: {
                    userId,
                    workspaceId: ws.id,
                    action: AuditAction.WORKSPACE_CREATED,
                    resource: 'workspace',
                    resourceId: ws.id,
                    details: {
                        name: dto.name,
                        defaultCurrency,
                        ...(dto.selectedFeatures ? { selectedFeatures: dto.selectedFeatures } : {}),
                        ...(dto.quickSetup ? { quickSetup: Object.keys(dto.quickSetup) } : {}),
                    } as any,
                },
            });

            // Read back last: the quick-setup cards above may have set an accent.
            const branding = await tx.workspace.findUniqueOrThrow({
                where: { id: ws.id },
                select: WORKSPACE_LOGO_INCLUDE,
            });
            return { ...ws, ...branding };
        }).catch((error: unknown) => {
            // Two creates racing past the check: the unique index decides.
            if (isBusinessNameConflict(error)) throw duplicateWorkspaceNameError(dto.name);
            throw error;
        });

        const resolvedFeatures = await this.featureResolver.resolveWorkspaceFeatures(
            workspace.id,
            actor,
        );
        return { ...withWorkspaceLogo(workspace), resolvedFeatures };
    }

    /** The wizard's selection, validated by the pure planner, as saved rows. */
    private async seedSelectedFeatures(
        tx: Prisma.TransactionClient,
        workspaceId: string,
        userId: string,
        actor: FeatureActor,
        selected: string[],
    ) {
        const platform = await this.featureResolver.getPlatformFeatures(tx);
        const resolved = (
            await this.featureResolver.resolveForWorkspaces(
                [{ id: workspaceId, type: WorkspaceType.BUSINESS, ownerId: userId, features: [] }],
                actor,
                tx,
            )
        ).get(workspaceId)!;
        const writes = planSetupSelection(
            {
                workspaceType: 'BUSINESS',
                platform,
                rows: new Map(),
                resolved,
                isSuperAdmin: actor.isSuperAdmin,
            },
            selected,
        );
        const now = new Date();
        await tx.workspaceFeature.createMany({
            data: writes.map((w) => ({
                workspaceId,
                featureKey: w.key,
                enabled: w.enabled,
                source: w.source,
                enabledAt: now,
                enabledById: w.enabled ? userId : null,
                disabledAt: w.enabled ? null : now,
                updatedById: userId,
            })),
        });
    }

    /**
     * A quick-setup card is only for a feature the workspace now has on: a
     * card for one that is not selected is refused, never applied quietly.
     */
    private async assertQuickSetupSelected(
        tx: Prisma.TransactionClient,
        workspaceId: string,
        actor: FeatureActor,
        quickSetup: QuickSetupDto,
    ) {
        const features = await this.featureResolver.resolveWorkspaceFeatures(workspaceId, actor, tx);
        for (const [section, feature] of Object.entries(QUICK_SETUP_FEATURES)) {
            if (quickSetup[section as keyof QuickSetupDto] && !features[feature].enabled) {
                throw new DetailedAppError(
                    `Quick setup for ${section} needs ${feature} to be selected.`,
                    400,
                    'QUICK_SETUP_FEATURE_NOT_SELECTED',
                    { section, feature },
                );
            }
        }
    }

    private async applyQuickSetup(
        tx: Prisma.TransactionClient,
        workspaceId: string,
        defaultCurrency: string,
        userId: string,
        quickSetup: QuickSetupDto,
    ) {
        // A premium template takes the same entitlement as choosing it in
        // invoice settings (InvoicingService.assertDesignAccess): the wizard
        // is not a way around the plan. The owner is the creator.
        const template = quickSetup.invoicing?.template;
        if (template && invoiceTemplate(template).tier === 'premium') {
            const { plan } = await planOf(tx, userId);
            const access = invoiceDesignAccess(config.NODE_ENV, config.INVOICE_SUBSCRIPTIONS_ACTIVE, plan);
            if (!access.premiumTemplatesAllowed) {
                throw new AppError(
                    'A paid workspace-owner plan is required to select this premium template.',
                    403,
                    'PREMIUM_TEMPLATE_REQUIRED',
                );
            }
        }

        // Branding (core) and invoice defaults share InvoiceSettings.
        const invoiceSettings = {
            ...(quickSetup.branding?.accentColor ? { accentColor: quickSetup.branding.accentColor } : {}),
            ...(quickSetup.invoicing ?? {}),
        };
        if (Object.keys(invoiceSettings).length) {
            await tx.invoiceSettings.upsert({
                where: { workspaceId },
                create: { workspaceId, ...invoiceSettings },
                update: invoiceSettings,
            });
        }

        if (quickSetup.attendance && Object.keys(quickSetup.attendance).length) {
            await tx.attendanceSettings.upsert({
                where: { workspaceId },
                create: { workspaceId, ...quickSetup.attendance },
                update: quickSetup.attendance,
            });
        }

        if (quickSetup.ticketing?.provisionDefaultDesk) {
            await provisionTicketDeskWithin(tx, workspaceId, defaultCurrency, userId, {
                cashbookName: quickSetup.ticketing.gateCashbookName || 'Gate / Tickets',
                categoryName: quickSetup.ticketing.revenueCategoryName || 'Ticket Sales',
            });
        }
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

        if (dto.name !== undefined && workspace.type === WorkspaceType.BUSINESS) {
            // Scoped to the workspace's owner, whoever renames it.
            await assertBusinessNameAvailable(this.prisma, workspace.ownerId, dto.name, workspaceId);
        }

        const updated = await this.workspacesRepository
            .update(workspaceId, {
                ...(dto.name !== undefined && { name: dto.name }),
            })
            .catch((error: unknown) => {
                if (dto.name !== undefined && isBusinessNameConflict(error)) {
                    throw duplicateWorkspaceNameError(dto.name);
                }
                throw error;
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

        return withWorkspaceLogo(updated);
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

    /**
     * Hand a business to another member. The new owner becomes OWNER and the
     * old one stays on as ADMIN, in one transaction.
     *
     * Only the owner may do this; an ADMIN may not, whatever else they manage.
     * The recipient takes the business into their own account, so their plan's
     * limit and their own business names both apply.
     *
     * Returns the workspace as the caller now sees it in their list.
     */
    async transferOwnership(
        workspaceId: string,
        currentUserId: string,
        newOwnerId: string,
        actor: FeatureActor = { userId: currentUserId, isSuperAdmin: false },
    ) {
        let name = '';
        const workspace = await this.prisma.$transaction(async (tx) => {
            // Held to the end, so a second transfer, a rename or a deletion
            // waits and then sees the outcome of this one.
            await tx.$queryRaw`SELECT id FROM workspaces WHERE id = ${workspaceId}::uuid FOR NO KEY UPDATE`;
            const current = await tx.workspace.findUnique({
                where: { id: workspaceId },
                select: { name: true, type: true, ownerId: true, isActive: true },
            });
            if (!current || !current.isActive) throw new NotFoundError('Workspace');
            name = current.name;

            if (current.type !== WorkspaceType.BUSINESS) {
                throw new AppError('A personal workspace cannot be transferred', 400, 'INVALID_OPERATION');
            }
            if (current.ownerId !== currentUserId) {
                throw new AuthorizationError('Only the workspace owner can transfer ownership');
            }
            if (newOwnerId === currentUserId) {
                throw new AppError('You already own this workspace', 400, 'INVALID_OPERATION');
            }

            // Locked too, so nobody can remove them between here and the swap.
            await tx.$queryRaw`
                SELECT id FROM workspace_members
                WHERE workspace_id = ${workspaceId}::uuid AND user_id = ${newOwnerId}::uuid
                FOR NO KEY UPDATE`;
            const recipient = await tx.workspaceMember.findUnique({
                where: { workspaceId_userId: { workspaceId, userId: newOwnerId } },
                select: { user: { select: { isActive: true, deletedAt: true } } },
            });
            if (!recipient) {
                throw new AppError('The new owner must be a member of this workspace', 400, 'INVALID_OPERATION');
            }
            if (!recipient.user.isActive || recipient.user.deletedAt) {
                throw new AppError('The new owner must have an active account', 400, 'INVALID_OPERATION');
            }

            if (config.PLAN_LIMITS_ENFORCED) {
                // The lock createBusinessWorkspace takes, so a business the
                // recipient is creating right now is counted.
                await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${`workspaces:${newOwnerId}`}, 0))`;
                const limit = await businessWorkspaceLimit(tx, newOwnerId);
                if (await ownedBusinessWorkspaces(tx, newOwnerId) >= limit) {
                    throw new AppError(
                        "The selected member has reached their plan's business workspace limit.",
                        403,
                        'PLAN_WORKSPACE_LIMIT',
                    );
                }
            }
            if (await isBusinessNameTaken(tx, newOwnerId, normalizeWorkspaceName(name))) {
                throw newOwnerHasWorkspaceNameError(name);
            }

            await tx.workspace.update({ where: { id: workspaceId }, data: { ownerId: newOwnerId } });
            await tx.workspaceMember.update({
                where: { workspaceId_userId: { workspaceId, userId: newOwnerId } },
                data: { role: WorkspaceRole.OWNER },
            });
            // Older workspaces have no membership row for their owner.
            await tx.workspaceMember.upsert({
                where: { workspaceId_userId: { workspaceId, userId: currentUserId } },
                create: { workspaceId, userId: currentUserId, role: WorkspaceRole.ADMIN },
                update: { role: WorkspaceRole.ADMIN },
            });
            // A role given on one book overrides the workspace role there, so an
            // owner who had been a viewer of a book would stay locked out of it.
            await tx.cashbookMember.updateMany({
                where: {
                    userId: newOwnerId,
                    cashbook: { workspaceId },
                    role: { not: CashbookRole.PRIMARY_ADMIN },
                },
                data: { role: CashbookRole.PRIMARY_ADMIN },
            });

            await tx.auditLog.create({
                data: {
                    userId: currentUserId,
                    workspaceId,
                    action: AuditAction.WORKSPACE_OWNERSHIP_TRANSFERRED,
                    resource: 'workspace',
                    resourceId: workspaceId,
                    details: { fromOwnerId: currentUserId, toOwnerId: newOwnerId, workspaceName: name },
                },
            });

            return tx.workspace.findUniqueOrThrow({
                where: { id: workspaceId },
                include: WORKSPACE_LIST_INCLUDE,
            });
        }).catch((error: unknown) => {
            // The recipient named another business the same a moment ago: the
            // unique index decides.
            if (isBusinessNameConflict(error)) throw newOwnerHasWorkspaceNameError(name);
            throw error;
        });

        const resolved = await this.featureResolver.resolveForWorkspaces([workspace], actor);
        return hydrateListed({ ...workspace, memberRole: WorkspaceRole.ADMIN }, resolved.get(workspaceId)!);
    }
}
