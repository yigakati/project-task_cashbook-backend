/**
 * Pure planning logic for cross-account auto-unlocking
 * (docs/feature-control-architecture.md §6.3, §9 Phase 6).
 *
 * Deliberately Prisma-, config-, and DI-free so every guardrail is unit-tested
 * without a database, and shared between accept/send mutations and destination
 * preview endpoints.
 */
import { WorkspaceRole } from '../types';
import { WorkspacePermission, hasWorkspacePermission } from '../types/workspace-permissions';
import {
    type FeatureKeyId,
    type WorkspaceTypeId,
    getFeatureDefinition,
    getTransitiveDependencies,
    isEligibleForWorkspaceType,
} from './feature-catalog';
import {
    type FeatureBlockReason,
    type PlanId,
    type PlatformFeatureConfig,
    type ResolvedFeatureMap,
    catalogPlatformConfig,
    planMeetsMinimum,
} from './feature-resolution';

export type AutoUnlockReason =
    | 'PEER_LINK_ACCEPTED'
    | 'SHARED_ENTRY_ACCEPTED'
    | 'STOCK_TRANSFER_ACCEPTED';

export type AutoUnlockBlockReason = FeatureBlockReason | 'WORKSPACE_ADMIN_REQUIRED';

export interface PlanAutoUnlockInput {
    featureKey: FeatureKeyId;
    workspaceType: WorkspaceTypeId;
    platform: ReadonlyMap<string, PlatformFeatureConfig>;
    resolved: ResolvedFeatureMap;
    ownerPlan: PlanId;
    planLimitsEnforced: boolean;
    /** Personal owner, or Business member holding WorkspacePermission.UPDATE_WORKSPACE. */
    canManageWorkspaceFeatures: boolean;
}

export type AutoUnlockPlan =
    | { kind: 'ALREADY_ENABLED'; unlockedKeys: [] }
    | { kind: 'UNLOCK'; unlockedKeys: FeatureKeyId[] }
    | {
          kind: 'BLOCKED';
          reason: AutoUnlockBlockReason;
          blockedKey: FeatureKeyId;
          message: string;
          statusMessage: string | null;
      };

export interface AutoUnlockPreview {
    willAutoUnlockFeatures: FeatureKeyId[];
    autoUnlockBlockedReason?: AutoUnlockBlockReason;
    autoUnlockBlockedMessage?: string;
}

const label = (key: FeatureKeyId) => getFeatureDefinition(key).label;

const BLOCK_MESSAGES: Partial<Record<FeatureBlockReason, string>> = {
    WORKSPACE_TYPE_UNSUPPORTED: 'is not available for this type of workspace',
    ADMIN_FORCE_DISABLED: 'has been turned off for this workspace by InChange',
    PLATFORM_ROLLED_BACK: 'is temporarily unavailable',
    PLATFORM_HIDDEN: 'is not available',
    PLATFORM_COMING_SOON: 'is coming soon',
    PLATFORM_BETA_RESTRICTED: 'is not available yet',
    ADMIN_GRANT_REQUIRED: 'is switched on by InChange on request',
    PLAN_REQUIRED: "is not included in this workspace's plan",
};

function formatBlockedMessage(
    targetKey: FeatureKeyId,
    blockedKey: FeatureKeyId,
    reason: FeatureBlockReason,
): string {
    const what = BLOCK_MESSAGES[reason] ?? 'is not available';
    if (blockedKey === targetKey) {
        return `${label(targetKey)} ${what}.`;
    }
    return `${label(targetKey)} cannot be used because ${label(blockedKey)} ${what}.`;
}

/**
 * Pure decision function for auto-unlocking `featureKey` and all its
 * transitive parents/hard dependencies.
 *
 * Hard guardrails enforced unconditionally (even for superadmins):
 *   - WORKSPACE_TYPE_UNSUPPORTED
 *   - ADMIN_FORCE_DISABLED
 *   - PLATFORM_ROLLED_BACK
 *   - PLATFORM_HIDDEN
 *   - PLATFORM_COMING_SOON
 *   - PLATFORM_BETA_RESTRICTED (unless BETA + FORCE_ENABLE pilot)
 *   - ADMIN_GRANT_REQUIRED (unless PUBLISHED + FORCE_ENABLE)
 *   - PLAN_REQUIRED (when planLimitsEnforced and not FORCE_ENABLE)
 *   - RBAC: caller must hold UPDATE_WORKSPACE on Business (or own Personal)
 */
export function planAutoUnlock(input: PlanAutoUnlockInput): AutoUnlockPlan {
    const {
        featureKey,
        workspaceType,
        platform,
        resolved,
        ownerPlan,
        planLimitsEnforced,
        canManageWorkspaceFeatures,
    } = input;

    // Already effectively enabled for this caller (including a superadmin who
    // explicitly opted into a preview in Settings).
    if (resolved[featureKey]?.enabled) {
        return { kind: 'ALREADY_ENABLED', unlockedKeys: [] };
    }

    const chain: FeatureKeyId[] = [...getTransitiveDependencies(featureKey), featureKey];
    const keysToUnlock: FeatureKeyId[] = [];

    for (const key of chain) {
        const pf = platform.get(key) ?? catalogPlatformConfig(key);
        const ws = resolved[key];

        if (!isEligibleForWorkspaceType(pf, workspaceType)) {
            return {
                kind: 'BLOCKED',
                reason: 'WORKSPACE_TYPE_UNSUPPORTED',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'WORKSPACE_TYPE_UNSUPPORTED'),
                statusMessage: pf.statusMessage,
            };
        }

        if (pf.activationMode === 'CORE_LOCKED') {
            continue;
        }

        if (ws.adminOverride === 'FORCE_DISABLE') {
            return {
                kind: 'BLOCKED',
                reason: 'ADMIN_FORCE_DISABLED',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'ADMIN_FORCE_DISABLED'),
                statusMessage: pf.statusMessage,
            };
        }

        if (pf.lifecycle === 'ROLLED_BACK') {
            return {
                kind: 'BLOCKED',
                reason: 'PLATFORM_ROLLED_BACK',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'PLATFORM_ROLLED_BACK'),
                statusMessage: pf.statusMessage,
            };
        }

        if (pf.lifecycle === 'HIDDEN') {
            return {
                kind: 'BLOCKED',
                reason: 'PLATFORM_HIDDEN',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'PLATFORM_HIDDEN'),
                statusMessage: pf.statusMessage,
            };
        }

        if (pf.lifecycle === 'COMING_SOON') {
            return {
                kind: 'BLOCKED',
                reason: 'PLATFORM_COMING_SOON',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'PLATFORM_COMING_SOON'),
                statusMessage: pf.statusMessage,
            };
        }

        if (pf.lifecycle === 'BETA' && ws.adminOverride !== 'FORCE_ENABLE') {
            return {
                kind: 'BLOCKED',
                reason: 'PLATFORM_BETA_RESTRICTED',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'PLATFORM_BETA_RESTRICTED'),
                statusMessage: pf.statusMessage,
            };
        }

        if (
            pf.lifecycle === 'PUBLISHED' &&
            pf.activationMode === 'ADMIN_GRANT_ONLY' &&
            ws.adminOverride !== 'FORCE_ENABLE'
        ) {
            return {
                kind: 'BLOCKED',
                reason: 'ADMIN_GRANT_REQUIRED',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'ADMIN_GRANT_REQUIRED'),
                statusMessage: pf.statusMessage,
            };
        }

        if (
            planLimitsEnforced &&
            ws.adminOverride !== 'FORCE_ENABLE' &&
            !planMeetsMinimum(ownerPlan, pf.minPlan)
        ) {
            return {
                kind: 'BLOCKED',
                reason: 'PLAN_REQUIRED',
                blockedKey: key,
                message: formatBlockedMessage(featureKey, key, 'PLAN_REQUIRED'),
                statusMessage: pf.statusMessage,
            };
        }

        if (!ws.workspaceEnabled) {
            keysToUnlock.push(key);
        }
    }

    if (keysToUnlock.length === 0) {
        return { kind: 'ALREADY_ENABLED', unlockedKeys: [] };
    }

    if (!canManageWorkspaceFeatures) {
        return {
            kind: 'BLOCKED',
            reason: 'WORKSPACE_ADMIN_REQUIRED',
            blockedKey: featureKey,
            message: `Only a workspace owner or admin can enable ${label(featureKey)} for this business.`,
            statusMessage: null,
        };
    }

    return { kind: 'UNLOCK', unlockedKeys: keysToUnlock };
}

/** Convert an `AutoUnlockPlan` into the destination-picker preview metadata. */
export function toAutoUnlockPreview(plan: AutoUnlockPlan): AutoUnlockPreview {
    if (plan.kind === 'ALREADY_ENABLED') {
        return { willAutoUnlockFeatures: [] };
    }
    if (plan.kind === 'UNLOCK') {
        return { willAutoUnlockFeatures: plan.unlockedKeys };
    }
    return {
        willAutoUnlockFeatures: [],
        autoUnlockBlockedReason: plan.reason,
        autoUnlockBlockedMessage: plan.message,
    };
}

/** Whether `userId` can toggle features on an already-loaded workspace record. */
export function canManageWorkspaceFeaturesFromRecord(
    workspace: {
        type: WorkspaceTypeId | string;
        ownerId: string;
        isActive?: boolean;
        members?: ReadonlyArray<{ userId: string; role: WorkspaceRole | string }>;
    },
    userId: string,
    explicitRole?: WorkspaceRole | string | null,
): boolean {
    if (workspace.isActive === false) return false;
    if (workspace.ownerId === userId) return true;
    if (workspace.type === 'PERSONAL') return false;
    const role = explicitRole ?? workspace.members?.find((m) => m.userId === userId)?.role;
    if (!role) return false;
    return hasWorkspacePermission(role as WorkspaceRole, WorkspacePermission.UPDATE_WORKSPACE);
}
