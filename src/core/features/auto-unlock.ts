/**
 * Shared transaction-safe auto-unlock engine for cross-account accept/send
 * flows (docs/feature-control-architecture.md §6.3, §9 Phase 6).
 *
 * Delegates all guardrail evaluation to `auto-unlock.plan.ts` (pure & unit-
 * testable) and executes atomic `WorkspaceFeature` upserts + `AuditLog` writes
 * inside the caller's Prisma transaction.
 */
import { container } from 'tsyringe';
import {
    Prisma,
    PrismaClient,
    WorkspaceRole as PrismaWorkspaceRole,
    WorkspaceType,
} from '@prisma/client';
import { config } from '../../config';
import { isInForce } from '../billing/entitlements';
import { AppError, FeatureDisabledError, NotFoundError } from '../errors/AppError';
import { AuditAction, WorkspaceRole } from '../types';
import { WorkspacePermission, hasWorkspacePermission } from '../types/workspace-permissions';
import {
    type FeatureKeyId,
    type WorkspaceTypeId,
    getFeatureDefinition,
} from './feature-catalog';
import {
    type FeatureActor,
    type PlanId,
    type PlatformFeatureConfig,
    type ResolvedFeatureMap,
    anyPlanGated,
} from './feature-resolution';
import {
    FeatureResolverService,
    WORKSPACE_FEATURE_RESOLVE_SELECT,
} from './feature-resolver.service';
import {
    PROBE_HIDDEN_REASONS,
    featureBlockedError,
    isVerifiedSuperAdmin,
} from './feature-access';
import {
    type AutoUnlockPlan,
    type AutoUnlockPreview,
    type AutoUnlockReason,
    canManageWorkspaceFeaturesFromRecord,
    planAutoUnlock,
    toAutoUnlockPreview,
} from './auto-unlock.plan';

export {
    type AutoUnlockBlockReason,
    type AutoUnlockPlan,
    type AutoUnlockPreview,
    type AutoUnlockReason,
    type PlanAutoUnlockInput,
    canManageWorkspaceFeaturesFromRecord,
    planAutoUnlock,
    toAutoUnlockPreview,
} from './auto-unlock.plan';

type DbClient = PrismaClient | Prisma.TransactionClient;

export interface EnsureOrAutoUnlockInput {
    workspaceId: string;
    featureKey: FeatureKeyId;
    /** Verified FeatureActor or bare userId (DB-checked for superadmin). */
    actor: FeatureActor | string;
    reason: AutoUnlockReason;
    /**
     * Whether the caller is authorized to modify workspace features
     * (Personal owner or Business OWNER/ADMIN with UPDATE_WORKSPACE).
     * Computed directly from `tx` when omitted.
     */
    canManageWorkspaceFeatures?: boolean;
    triggerResource?: string;
    triggerResourceId?: string;
}

export interface EnsureOrAutoUnlockResult {
    unlockedKeys: FeatureKeyId[];
}

const label = (key: FeatureKeyId) => getFeatureDefinition(key).label;

function isSameOrAncestor(featureKey: FeatureKeyId, candidateKey: FeatureKeyId): boolean {
    let current: FeatureKeyId | null = featureKey;
    while (current) {
        if (current === candidateKey) return true;
        current = getFeatureDefinition(current).parentKey;
    }
    return false;
}

/** DB lookup of whether `userId` may modify workspace features on `workspaceId`. */
export async function loadCanManageWorkspaceFeatures(
    db: DbClient,
    workspaceId: string,
    userId: string,
): Promise<boolean> {
    const workspace = await db.workspace.findUnique({
        where: { id: workspaceId },
        select: { ownerId: true, type: true, isActive: true },
    });
    if (!workspace?.isActive) return false;
    if (workspace.ownerId === userId) return true;
    if (workspace.type === 'PERSONAL') return false;
    const member = await db.workspaceMember.findUnique({
        where: { workspaceId_userId: { workspaceId, userId } },
        select: { role: true },
    });
    if (!member) return false;
    return hasWorkspacePermission(
        member.role as unknown as WorkspaceRole,
        WorkspacePermission.UPDATE_WORKSPACE,
    );
}

async function resolveOwnerPlans(
    db: DbClient,
    ownerIds: string[],
    platform: ReadonlyMap<string, PlatformFeatureConfig>,
): Promise<Map<string, PlanId>> {
    const plans = new Map<string, PlanId>();
    if (!config.PLAN_LIMITS_ENFORCED || !anyPlanGated(platform.values()) || ownerIds.length === 0) {
        return plans;
    }
    const rows = await db.userSubscription.findMany({
        where: { userId: { in: [...new Set(ownerIds)] } },
        select: { userId: true, plan: true, status: true, currentPeriodEnd: true },
    });
    const now = new Date();
    for (const row of rows) {
        if (isInForce(row, now)) plans.set(row.userId, row.plan as PlanId);
    }
    return plans;
}

function buildBlockedError(
    plan: Extract<AutoUnlockPlan, { kind: 'BLOCKED' }>,
    featureKey: FeatureKeyId,
    resolved: ResolvedFeatureMap,
    actor: FeatureActor,
): AppError {
    if (plan.reason === 'WORKSPACE_ADMIN_REQUIRED') {
        return new FeatureDisabledError(plan.message, {
            feature: featureKey,
            reason: 'WORKSPACE_DISABLED',
            statusMessage: null,
        });
    }

    if (!actor.isSuperAdmin) {
        if (PROBE_HIDDEN_REASONS.has(plan.reason)) {
            return new NotFoundError(label(featureKey));
        }
        const keyForError = isSameOrAncestor(featureKey, plan.blockedKey)
            ? featureKey
            : plan.blockedKey;
        return featureBlockedError(resolved, keyForError, actor);
    }

    return new FeatureDisabledError(plan.message, {
        feature: featureKey,
        reason: plan.reason,
        statusMessage: plan.statusMessage,
    });
}

/**
 * Preview auto-unlock impact across multiple candidate destination workspaces
 * in bulk (O(1) DB queries) for destination/send-option pickers.
 */
export async function previewAutoUnlockForWorkspaces(
    db: DbClient,
    workspaces: ReadonlyArray<{
        id: string;
        type: WorkspaceType | WorkspaceTypeId;
        ownerId: string;
        isActive?: boolean;
        members?: ReadonlyArray<{ userId: string; role: PrismaWorkspaceRole | WorkspaceRole | string }>;
        features: Array<{
            featureKey: string;
            enabled: boolean;
            source: any;
            adminOverride: any;
        }>;
    }>,
    userId: string,
    featureKey: FeatureKeyId,
    roleByWorkspaceId?: ReadonlyMap<string, PrismaWorkspaceRole | WorkspaceRole | string>,
): Promise<Map<string, AutoUnlockPreview>> {
    const out = new Map<string, AutoUnlockPreview>();
    if (workspaces.length === 0) return out;

    const resolver = container.resolve(FeatureResolverService);
    const platform = await resolver.getPlatformFeatures(db);
    const isSuperAdmin = await isVerifiedSuperAdmin(db, userId);
    const actor: FeatureActor = { userId, isSuperAdmin };
    const [resolvedByWs, ownerPlans] = await Promise.all([
        resolver.resolveForWorkspaces(
            workspaces.map((w) => ({
                id: w.id,
                type: w.type,
                ownerId: w.ownerId,
                features: w.features,
            })),
            actor,
            db,
        ),
        resolveOwnerPlans(
            db,
            workspaces.map((w) => w.ownerId),
            platform,
        ),
    ]);

    for (const ws of workspaces) {
        const resolved = resolvedByWs.get(ws.id);
        if (!resolved) continue;
        const canManage = canManageWorkspaceFeaturesFromRecord(
            ws,
            userId,
            roleByWorkspaceId?.get(ws.id) ?? null,
        );
        const plan = planAutoUnlock({
            featureKey,
            workspaceType: ws.type as WorkspaceTypeId,
            platform,
            resolved,
            ownerPlan: ownerPlans.get(ws.ownerId) ?? 'FREE',
            planLimitsEnforced: config.PLAN_LIMITS_ENFORCED,
            canManageWorkspaceFeatures: canManage,
        });
        out.set(ws.id, toAutoUnlockPreview(plan));
    }

    return out;
}

/**
 * Ensure `featureKey` (and every parent/hard dependency it needs) is active in
 * `workspaceId`, atomically auto-unlocking disabled workspace toggles inside
 * `tx` when all platform, override, workspace-type, plan, and RBAC guardrails
 * allow it.
 *
 * Must be called INSIDE the caller's Prisma `$transaction` so any failure
 * downstream rolls back the auto-unlock and its `AuditLog` cleanly.
 */
export async function ensureOrAutoUnlockFeature(
    tx: Prisma.TransactionClient,
    input: EnsureOrAutoUnlockInput,
): Promise<EnsureOrAutoUnlockResult> {
    const {
        workspaceId,
        featureKey,
        reason,
        triggerResource,
        triggerResourceId,
    } = input;

    const resolver = container.resolve(FeatureResolverService);
    const workspace = await tx.workspace.findUnique({
        where: { id: workspaceId },
        select: {
            id: true,
            type: true,
            ownerId: true,
            isActive: true,
            features: { select: WORKSPACE_FEATURE_RESOLVE_SELECT },
        },
    });
    if (!workspace || !workspace.isActive) {
        throw new NotFoundError('Workspace');
    }

    let actor: FeatureActor;
    if (typeof input.actor === 'string') {
        const isSuperAdmin = await isVerifiedSuperAdmin(tx, input.actor);
        actor = { userId: input.actor, isSuperAdmin };
    } else {
        actor = input.actor;
    }

    const platform = await resolver.getPlatformFeatures(tx);
    const [resolvedByWs, ownerPlans] = await Promise.all([
        resolver.resolveForWorkspaces([workspace], actor, tx),
        resolveOwnerPlans(tx, [workspace.ownerId], platform),
    ]);
    const resolved = resolvedByWs.get(workspace.id)!;

    if (resolved[featureKey]?.enabled) {
        return { unlockedKeys: [] };
    }

    const canManage =
        input.canManageWorkspaceFeatures !== undefined
            ? input.canManageWorkspaceFeatures
            : actor.userId
              ? await loadCanManageWorkspaceFeatures(tx, workspaceId, actor.userId)
              : false;

    const plan = planAutoUnlock({
        featureKey,
        workspaceType: workspace.type as WorkspaceTypeId,
        platform,
        resolved,
        ownerPlan: ownerPlans.get(workspace.ownerId) ?? 'FREE',
        planLimitsEnforced: config.PLAN_LIMITS_ENFORCED,
        canManageWorkspaceFeatures: canManage,
    });

    if (plan.kind === 'ALREADY_ENABLED') {
        return { unlockedKeys: [] };
    }

    if (plan.kind === 'BLOCKED') {
        throw buildBlockedError(plan, featureKey, resolved, actor);
    }

    const now = new Date();
    for (const key of plan.unlockedKeys) {
        await tx.workspaceFeature.upsert({
            where: { workspaceId_featureKey: { workspaceId, featureKey: key } },
            create: {
                workspaceId,
                featureKey: key,
                enabled: true,
                source: 'AUTO_UNLOCK',
                adminOverride: 'NONE',
                autoUnlockedReason: reason,
                enabledAt: now,
                enabledById: actor.userId,
                disabledAt: null,
                updatedById: actor.userId,
            },
            update: {
                enabled: true,
                source: 'AUTO_UNLOCK',
                autoUnlockedReason: reason,
                enabledAt: now,
                enabledById: actor.userId,
                disabledAt: null,
                updatedById: actor.userId,
            },
        });
    }

    await tx.auditLog.create({
        data: {
            userId: actor.userId,
            workspaceId,
            action: AuditAction.WORKSPACE_FEATURE_AUTO_UNLOCKED,
            resource: triggerResource ?? 'workspace_feature',
            resourceId: triggerResourceId ?? workspaceId,
            details: {
                featureKey,
                unlockedKeys: plan.unlockedKeys,
                reason,
                autoUnlockedReason: reason,
                source: 'AUTO_UNLOCK',
                ...(triggerResourceId ? { triggerResourceId } : {}),
            } as Prisma.InputJsonValue,
        },
    });

    return { unlockedKeys: plan.unlockedKeys };
}
