import { describe, expect, it } from 'vitest';
import { WorkspaceRole } from '../types';
import {
    FEATURE_CATALOG,
    type FeatureKeyId,
    type WorkspaceTypeId,
} from './feature-catalog';
import {
    type FeatureActor,
    type PlanId,
    type PlatformFeatureConfig,
    type WorkspaceFeatureConfig,
    catalogPlatformConfig,
    resolveFeatureSet,
} from './feature-resolution';
import {
    canManageWorkspaceFeaturesFromRecord,
    planAutoUnlock,
    toAutoUnlockPreview,
} from './auto-unlock.plan';

function makePlatform(
    overrides: Partial<Record<FeatureKeyId, Partial<PlatformFeatureConfig>>> = {},
): Map<string, PlatformFeatureConfig> {
    const map = new Map<string, PlatformFeatureConfig>();
    for (const def of FEATURE_CATALOG) {
        map.set(def.key, {
            ...catalogPlatformConfig(def.key),
            ...overrides[def.key],
        });
    }
    return map;
}

function makeWorkspaceRows(
    overrides: Partial<Record<FeatureKeyId, Partial<WorkspaceFeatureConfig>>> = {},
): Map<string, WorkspaceFeatureConfig> {
    const map = new Map<string, WorkspaceFeatureConfig>();
    for (const [key, patch] of Object.entries(overrides) as Array<
        [FeatureKeyId, Partial<WorkspaceFeatureConfig>]
    >) {
        map.set(key, {
            featureKey: key,
            enabled: false,
            source: 'USER_TOGGLE',
            adminOverride: 'NONE',
            ...patch,
        });
    }
    return map;
}

function runPlan(opts: {
    featureKey: FeatureKeyId;
    workspaceType?: WorkspaceTypeId;
    platform?: Partial<Record<FeatureKeyId, Partial<PlatformFeatureConfig>>>;
    ws?: Partial<Record<FeatureKeyId, Partial<WorkspaceFeatureConfig>>>;
    ownerPlan?: PlanId;
    planLimitsEnforced?: boolean;
    canManageWorkspaceFeatures?: boolean;
    actor?: FeatureActor;
}) {
    const workspaceType = opts.workspaceType ?? 'PERSONAL';
    const platform = makePlatform(opts.platform);
    const workspaceFeatures = makeWorkspaceRows(opts.ws);
    const ownerPlan = opts.ownerPlan ?? 'FREE';
    const planLimitsEnforced = opts.planLimitsEnforced ?? false;
    const actor = opts.actor ?? { userId: 'u-1', isSuperAdmin: false };
    const resolved = resolveFeatureSet({
        workspaceType,
        platformFeatures: platform,
        workspaceFeatures,
        ownerPlan,
        planLimitsEnforced,
        actor,
    });
    return planAutoUnlock({
        featureKey: opts.featureKey,
        workspaceType,
        platform,
        resolved,
        ownerPlan,
        planLimitsEnforced,
        canManageWorkspaceFeatures: opts.canManageWorkspaceFeatures ?? true,
    });
}

describe('planAutoUnlock', () => {
    it('returns ALREADY_ENABLED when the feature is already active (even for non-admin staff)', () => {
        const plan = runPlan({
            featureKey: 'OBLIGATIONS.PEER_LINKS',
            workspaceType: 'BUSINESS',
            ws: {
                OBLIGATIONS: { enabled: true },
                'OBLIGATIONS.PEER_LINKS': { enabled: true },
            },
            canManageWorkspaceFeatures: false,
        });
        expect(plan).toEqual({ kind: 'ALREADY_ENABLED', unlockedKeys: [] });
        expect(toAutoUnlockPreview(plan)).toEqual({ willAutoUnlockFeatures: [] });
    });

    it('unlocks parent + child in catalog order for Peer Links and Stock Transfers, and skips CORE_LOCKED CASHBOOKS', () => {
        const peerPlan = runPlan({
            featureKey: 'OBLIGATIONS.PEER_LINKS',
            workspaceType: 'PERSONAL',
            ws: {
                OBLIGATIONS: { enabled: false },
                'OBLIGATIONS.PEER_LINKS': { enabled: false },
            },
        });
        expect(peerPlan).toEqual({
            kind: 'UNLOCK',
            unlockedKeys: ['OBLIGATIONS', 'OBLIGATIONS.PEER_LINKS'],
        });

        const sharedPlan = runPlan({
            featureKey: 'CASHBOOKS.SHARED_ENTRIES',
            workspaceType: 'PERSONAL',
            ws: { 'CASHBOOKS.SHARED_ENTRIES': { enabled: false } },
        });
        expect(sharedPlan).toEqual({
            kind: 'UNLOCK',
            unlockedKeys: ['CASHBOOKS.SHARED_ENTRIES'],
        });

        const stockPlan = runPlan({
            featureKey: 'INVENTORY.STOCK_TRANSFERS',
            workspaceType: 'BUSINESS',
            ws: {
                INVENTORY: { enabled: false },
                'INVENTORY.STOCK_TRANSFERS': { enabled: false },
            },
        });
        expect(stockPlan).toEqual({
            kind: 'UNLOCK',
            unlockedKeys: ['INVENTORY', 'INVENTORY.STOCK_TRANSFERS'],
        });

        // Multi-dependency sub-feature unlocks both parent and cross-module dependency.
        const claimsPlan = runPlan({
            featureKey: 'PROJECTS_TASKS.EXPENSE_CLAIMS',
            workspaceType: 'BUSINESS',
            ws: {
                OBLIGATIONS: { enabled: false },
                PROJECTS_TASKS: { enabled: false },
                'PROJECTS_TASKS.EXPENSE_CLAIMS': { enabled: false },
            },
        });
        expect(claimsPlan).toEqual({
            kind: 'UNLOCK',
            unlockedKeys: ['OBLIGATIONS', 'PROJECTS_TASKS', 'PROJECTS_TASKS.EXPENSE_CLAIMS'],
        });
    });

    it('blocks non-admin business members from auto-unlocking disabled features', () => {
        const plan = runPlan({
            featureKey: 'OBLIGATIONS.PEER_LINKS',
            workspaceType: 'BUSINESS',
            ws: {
                OBLIGATIONS: { enabled: false },
                'OBLIGATIONS.PEER_LINKS': { enabled: false },
            },
            canManageWorkspaceFeatures: false,
        });
        expect(plan).toMatchObject({
            kind: 'BLOCKED',
            reason: 'WORKSPACE_ADMIN_REQUIRED',
            blockedKey: 'OBLIGATIONS.PEER_LINKS',
        });
        expect(toAutoUnlockPreview(plan)).toMatchObject({
            willAutoUnlockFeatures: [],
            autoUnlockBlockedReason: 'WORKSPACE_ADMIN_REQUIRED',
        });
    });

    it('refuses WORKSPACE_TYPE_UNSUPPORTED on personal workspaces for business-only modules', () => {
        const plan = runPlan({
            featureKey: 'PROJECTS_TASKS.EXPENSE_CLAIMS',
            workspaceType: 'PERSONAL',
            ws: { PROJECTS_TASKS: { enabled: true }, OBLIGATIONS: { enabled: true } },
        });
        expect(plan).toMatchObject({
            kind: 'BLOCKED',
            reason: 'WORKSPACE_TYPE_UNSUPPORTED',
            blockedKey: 'PROJECTS_TASKS.EXPENSE_CLAIMS',
        });
    });

    it('refuses ADMIN_FORCE_DISABLED on target or parent', () => {
        const childBlocked = runPlan({
            featureKey: 'CASHBOOKS.SHARED_ENTRIES',
            ws: { 'CASHBOOKS.SHARED_ENTRIES': { enabled: true, adminOverride: 'FORCE_DISABLE' } },
        });
        expect(childBlocked).toMatchObject({
            kind: 'BLOCKED',
            reason: 'ADMIN_FORCE_DISABLED',
            blockedKey: 'CASHBOOKS.SHARED_ENTRIES',
        });

        const parentBlocked = runPlan({
            featureKey: 'INVENTORY.STOCK_TRANSFERS',
            workspaceType: 'BUSINESS',
            ws: {
                INVENTORY: { enabled: true, adminOverride: 'FORCE_DISABLE' },
                'INVENTORY.STOCK_TRANSFERS': { enabled: false },
            },
        });
        expect(parentBlocked).toMatchObject({
            kind: 'BLOCKED',
            reason: 'ADMIN_FORCE_DISABLED',
            blockedKey: 'INVENTORY',
        });
    });

    it('refuses PLATFORM_ROLLED_BACK, PLATFORM_HIDDEN, and PLATFORM_COMING_SOON even for superadmins who did not opt in', () => {
        const superAdmin: FeatureActor = { userId: 'sa-1', isSuperAdmin: true };
        for (const [lifecycle, expected] of [
            ['ROLLED_BACK', 'PLATFORM_ROLLED_BACK'],
            ['HIDDEN', 'PLATFORM_HIDDEN'],
            ['COMING_SOON', 'PLATFORM_COMING_SOON'],
        ] as const) {
            const plan = runPlan({
                featureKey: 'CASHBOOKS.SHARED_ENTRIES',
                platform: { 'CASHBOOKS.SHARED_ENTRIES': { lifecycle } },
                ws: { 'CASHBOOKS.SHARED_ENTRIES': { enabled: false } },
                actor: superAdmin,
            });
            expect(plan).toMatchObject({ kind: 'BLOCKED', reason: expected });
        }

        // If the superadmin ALREADY opted in via Settings, it is already enabled (no-op).
        const optedIn = runPlan({
            featureKey: 'CASHBOOKS.SHARED_ENTRIES',
            platform: { 'CASHBOOKS.SHARED_ENTRIES': { lifecycle: 'ROLLED_BACK' } },
            ws: { 'CASHBOOKS.SHARED_ENTRIES': { enabled: true, source: 'ADMIN_PREVIEW_TOGGLE' } },
            actor: superAdmin,
        });
        expect(optedIn).toEqual({ kind: 'ALREADY_ENABLED', unlockedKeys: [] });
    });

    it('blocks non-pilot BETA features and ADMIN_GRANT_ONLY features, while allowing BETA + FORCE_ENABLE pilots', () => {
        const blockedBeta = runPlan({
            featureKey: 'INVENTORY.STOCK_TRANSFERS',
            workspaceType: 'BUSINESS',
            platform: { 'INVENTORY.STOCK_TRANSFERS': { lifecycle: 'BETA' } },
            ws: { INVENTORY: { enabled: true }, 'INVENTORY.STOCK_TRANSFERS': { enabled: false } },
        });
        expect(blockedBeta).toMatchObject({ kind: 'BLOCKED', reason: 'PLATFORM_BETA_RESTRICTED' });

        const pilotBeta = runPlan({
            featureKey: 'INVENTORY.STOCK_TRANSFERS',
            workspaceType: 'BUSINESS',
            platform: { 'INVENTORY.STOCK_TRANSFERS': { lifecycle: 'BETA' } },
            ws: {
                INVENTORY: { enabled: true },
                'INVENTORY.STOCK_TRANSFERS': { enabled: false, adminOverride: 'FORCE_ENABLE' },
            },
        });
        expect(pilotBeta).toEqual({
            kind: 'UNLOCK',
            unlockedKeys: ['INVENTORY.STOCK_TRANSFERS'],
        });

        const adminGrant = runPlan({
            featureKey: 'INVENTORY.STOCK_TRANSFERS',
            workspaceType: 'BUSINESS',
            platform: {
                'INVENTORY.STOCK_TRANSFERS': {
                    lifecycle: 'PUBLISHED',
                    activationMode: 'ADMIN_GRANT_ONLY',
                },
            },
            ws: { INVENTORY: { enabled: true }, 'INVENTORY.STOCK_TRANSFERS': { enabled: false } },
        });
        expect(adminGrant).toMatchObject({ kind: 'BLOCKED', reason: 'ADMIN_GRANT_REQUIRED' });
    });

    it('enforces PLAN_REQUIRED when planLimitsEnforced is true (including on a child under a disabled parent)', () => {
        const planBlocked = runPlan({
            featureKey: 'INVENTORY.STOCK_TRANSFERS',
            workspaceType: 'BUSINESS',
            platform: { 'INVENTORY.STOCK_TRANSFERS': { minPlan: 'GROWTH' } },
            ws: { INVENTORY: { enabled: false }, 'INVENTORY.STOCK_TRANSFERS': { enabled: false } },
            ownerPlan: 'FREE',
            planLimitsEnforced: true,
        });
        expect(planBlocked).toMatchObject({
            kind: 'BLOCKED',
            reason: 'PLAN_REQUIRED',
            blockedKey: 'INVENTORY.STOCK_TRANSFERS',
        });

        const planAllowed = runPlan({
            featureKey: 'INVENTORY.STOCK_TRANSFERS',
            workspaceType: 'BUSINESS',
            platform: { 'INVENTORY.STOCK_TRANSFERS': { minPlan: 'GROWTH' } },
            ws: { INVENTORY: { enabled: false }, 'INVENTORY.STOCK_TRANSFERS': { enabled: false } },
            ownerPlan: 'GROWTH',
            planLimitsEnforced: true,
        });
        expect(planAllowed).toEqual({
            kind: 'UNLOCK',
            unlockedKeys: ['INVENTORY', 'INVENTORY.STOCK_TRANSFERS'],
        });
    });
});

describe('canManageWorkspaceFeaturesFromRecord', () => {
    it('allows personal owners and business OWNER/ADMIN, and denies business staff without UPDATE_WORKSPACE', () => {
        expect(
            canManageWorkspaceFeaturesFromRecord(
                { type: 'PERSONAL', ownerId: 'u-1', isActive: true },
                'u-1',
            ),
        ).toBe(true);
        expect(
            canManageWorkspaceFeaturesFromRecord(
                { type: 'PERSONAL', ownerId: 'u-1', isActive: true },
                'u-2',
            ),
        ).toBe(false);

        const biz = {
            type: 'BUSINESS' as const,
            ownerId: 'owner',
            isActive: true,
            members: [
                { userId: 'admin', role: WorkspaceRole.ADMIN },
                { userId: 'gm', role: WorkspaceRole.GENERAL_MANAGER },
                { userId: 'acct', role: WorkspaceRole.ACCOUNTANT },
                { userId: 'member', role: WorkspaceRole.MEMBER },
            ],
        };
        expect(canManageWorkspaceFeaturesFromRecord(biz, 'owner')).toBe(true);
        expect(canManageWorkspaceFeaturesFromRecord(biz, 'admin')).toBe(true);
        expect(canManageWorkspaceFeaturesFromRecord(biz, 'gm')).toBe(false);
        expect(canManageWorkspaceFeaturesFromRecord(biz, 'acct')).toBe(false);
        expect(canManageWorkspaceFeaturesFromRecord(biz, 'member')).toBe(false);
    });
});
