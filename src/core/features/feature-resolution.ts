/**
 * The deterministic 5-layer feature resolution of
 * docs/feature-control-architecture.md §4.2, as pure functions.
 *
 * Nothing here touches Prisma, Redis or config: FeatureResolverService loads
 * the inputs (platform rows, workspace rows, owner plan, actor) and hands them
 * to `resolveFeatureSet`, which makes the rules unit-testable layer by layer.
 */
import {
    FEATURE_CATALOG,
    type FeatureActivationModeId,
    type FeatureKeyId,
    type FeatureLifecycleId,
    type WorkspaceTypeId,
    defaultEnabledFor,
    isEligibleForWorkspaceType,
} from './feature-catalog';

export type FeatureAdminOverrideId = 'NONE' | 'FORCE_ENABLE' | 'FORCE_DISABLE';
export type WorkspaceFeatureSourceId =
    | 'DEFAULT'
    | 'SETUP_WIZARD'
    | 'USER_TOGGLE'
    | 'DEPENDENCY_AUTO'
    | 'AUTO_UNLOCK'
    | 'MIGRATION_DATA'
    | 'ADMIN_OVERRIDE'
    | 'ADMIN_PREVIEW_TOGGLE';
/** Mirrors the Prisma `SubscriptionPlan` enum. */
export type PlanId = 'FREE' | 'STARTER' | 'GROWTH' | 'ENTERPRISE';

export type FeatureBlockReason =
    | 'WORKSPACE_TYPE_UNSUPPORTED'
    | 'PLATFORM_HIDDEN'
    | 'PLATFORM_COMING_SOON'
    | 'PLATFORM_BETA_RESTRICTED'
    | 'PLATFORM_ROLLED_BACK'
    | 'ADMIN_FORCE_DISABLED'
    | 'ADMIN_GRANT_REQUIRED'
    | 'PLAN_REQUIRED'
    | 'PARENT_DISABLED'
    | 'DEPENDENCY_DISABLED'
    | 'WORKSPACE_DISABLED';

export interface ResolvedFeature {
    key: FeatureKeyId;
    parentKey: FeatureKeyId | null;
    /** Whether the feature is active for THIS caller in THIS workspace right now. */
    enabled: boolean;
    /** Whether the workspace's own saved toggle is on (before platform/superadmin gating). */
    workspaceEnabled: boolean;
    lifecycle: FeatureLifecycleId;
    /** Whether an Owner/Admin (or Superadmin in preview) can toggle this in Settings/Wizard. */
    canToggle: boolean;
    /** Whether the feature should appear in Settings/Wizard. */
    visibleInSettings: boolean;
    /** True ONLY when the caller is a superadmin using a non-live feature they opted into. */
    isAdminPreview: boolean;
    /** True if the caller is a superadmin who may opt into this non-live feature. */
    adminPreviewAvailable: boolean;
    adminOverride: FeatureAdminOverrideId;
    source: WorkspaceFeatureSourceId;
    /** Populated whenever enabled === false. */
    reason?: FeatureBlockReason;
    statusMessage?: string | null;
    requires: FeatureKeyId[];
}

export type ResolvedFeatureMap = Record<FeatureKeyId, ResolvedFeature>;

/** Who is asking. Background jobs resolve as SYSTEM_ACTOR, i.e. never as a superadmin. */
export interface FeatureActor {
    userId: string | null;
    isSuperAdmin: boolean;
}

export const SYSTEM_ACTOR: FeatureActor = Object.freeze({ userId: null, isSuperAdmin: false });

/** The parts of a `platform_features` row the resolver reads. */
export interface PlatformFeatureConfig {
    key: string;
    parentKey: string | null;
    lifecycle: FeatureLifecycleId;
    activationMode: FeatureActivationModeId;
    allowPersonal: boolean;
    allowBusiness: boolean;
    defaultPersonal: boolean;
    defaultBusiness: boolean;
    minPlan: PlanId;
    statusMessage: string | null;
}

/** The parts of a `workspace_features` row the resolver reads. */
export interface WorkspaceFeatureConfig {
    featureKey: string;
    enabled: boolean;
    source: WorkspaceFeatureSourceId;
    adminOverride: FeatureAdminOverrideId;
}

export interface FeatureResolutionInput {
    workspaceType: WorkspaceTypeId;
    platformFeatures: ReadonlyMap<string, PlatformFeatureConfig>;
    workspaceFeatures: ReadonlyMap<string, WorkspaceFeatureConfig>;
    /** The workspace owner's plan; only read when `planLimitsEnforced`. */
    ownerPlan: PlanId;
    planLimitsEnforced: boolean;
    actor: FeatureActor;
}

const PLAN_ORDER: Record<PlanId, number> = { FREE: 0, STARTER: 1, GROWTH: 2, ENTERPRISE: 3 };

export function planMeetsMinimum(plan: PlanId, minPlan: PlanId): boolean {
    return (PLAN_ORDER[plan] ?? 0) >= (PLAN_ORDER[minPlan] ?? 0);
}

/** Whether any platform row asks for more than Free — if none does, the owner's plan need not be loaded. */
export function anyPlanGated(platformFeatures: Iterable<PlatformFeatureConfig>): boolean {
    for (const pf of platformFeatures) if (pf.minPlan !== 'FREE') return true;
    return false;
}

/**
 * The catalog definition as a platform row, for a key that is in the catalog
 * but (briefly, before bootstrap) not yet in `platform_features`.
 */
export function catalogPlatformConfig(key: FeatureKeyId): PlatformFeatureConfig {
    const d = FEATURE_CATALOG.find((f) => f.key === key)!;
    return {
        key: d.key,
        parentKey: d.parentKey,
        lifecycle: d.initialLifecycle,
        activationMode: d.activationMode,
        allowPersonal: d.allowPersonal,
        allowBusiness: d.allowBusiness,
        defaultPersonal: d.defaultPersonal,
        defaultBusiness: d.defaultBusiness,
        minPlan: 'FREE',
        statusMessage: null,
    };
}

/**
 * A workspace with no saved row for a feature (one added to the catalog after
 * the workspace was created and backfilled) gets the platform default for its
 * type, exactly as a newly created workspace would.
 */
function workspaceConfigFor(
    key: FeatureKeyId,
    pf: PlatformFeatureConfig,
    input: FeatureResolutionInput,
): WorkspaceFeatureConfig {
    return (
        input.workspaceFeatures.get(key) ?? {
            featureKey: key,
            enabled: defaultEnabledFor(pf, input.workspaceType),
            source: 'DEFAULT',
            adminOverride: 'NONE',
        }
    );
}

type Evaluated = Omit<
    ResolvedFeature,
    'key' | 'parentKey' | 'lifecycle' | 'adminOverride' | 'source' | 'requires' | 'workspaceEnabled'
>;

const blocked = (
    reason: FeatureBlockReason,
    visibleInSettings: boolean,
    statusMessage?: string | null,
): Evaluated => ({
    enabled: false,
    canToggle: false,
    visibleInSettings,
    isAdminPreview: false,
    adminPreviewAvailable: false,
    reason,
    ...(statusMessage !== undefined ? { statusMessage } : {}),
});

/**
 * A superadmin's explicit opt-in preview of a feature regular users cannot
 * use (cases B–E). Never switched on for them: `enabled` is the saved toggle,
 * so the preview exists only after they turn it on. `adminPreviewAvailable`
 * says the opt-in is on offer (true before and after opting in);
 * `isAdminPreview` says it is in use.
 */
function superadminPreview(ws: WorkspaceFeatureConfig, pf: PlatformFeatureConfig): Evaluated {
    return {
        enabled: ws.enabled,
        canToggle: true,
        visibleInSettings: true,
        isAdminPreview: ws.enabled,
        adminPreviewAvailable: true,
        ...(ws.enabled ? {} : { reason: 'WORKSPACE_DISABLED' as const }),
        statusMessage: pf.statusMessage,
    };
}

/**
 * Layers 4 and 5 for one feature, ignoring the parent (layer 3 is applied by
 * the caller on top, so Settings can still show what a sub-feature would be).
 */
function evaluatePlatformAndWorkspace(
    pf: PlatformFeatureConfig,
    ws: WorkspaceFeatureConfig,
    input: FeatureResolutionInput,
): Evaluated {
    const admin = input.actor.isSuperAdmin;

    // Layer 4 — a platform admin's per-workspace FORCE_DISABLE binds everyone,
    // superadmins included, so they can verify the workspace really has it off.
    if (ws.adminOverride === 'FORCE_DISABLE') {
        return blocked('ADMIN_FORCE_DISABLED', admin);
    }

    // Layer 5 — platform lifecycle, activation mode, plan, and the saved toggle.
    switch (pf.lifecycle) {
        case 'PUBLISHED': {
            if (pf.activationMode === 'ADMIN_GRANT_ONLY' && ws.adminOverride !== 'FORCE_ENABLE') {
                if (!admin) return blocked('ADMIN_GRANT_REQUIRED', false);
                return superadminPreview(ws, pf);
            }
            if (
                input.planLimitsEnforced &&
                ws.adminOverride !== 'FORCE_ENABLE' &&
                !planMeetsMinimum(input.ownerPlan, pf.minPlan)
            ) {
                return blocked('PLAN_REQUIRED', true);
            }
            const effective = ws.enabled || ws.adminOverride === 'FORCE_ENABLE';
            return {
                enabled: effective,
                canToggle: ws.adminOverride !== 'FORCE_ENABLE',
                visibleInSettings: true,
                isAdminPreview: false,
                adminPreviewAvailable: false,
                ...(effective ? {} : { reason: 'WORKSPACE_DISABLED' as const }),
                statusMessage: pf.statusMessage,
            };
        }
        case 'ROLLED_BACK':
            // The emergency kill-switch: off for every regular user, FORCE_ENABLE
            // pilots and background jobs included.
            if (!admin) return blocked('PLATFORM_ROLLED_BACK', false, pf.statusMessage);
            return superadminPreview(ws, pf);
        case 'BETA':
            // A FORCE_ENABLE pilot runs the beta live, for everyone in it —
            // superadmins included, for whom it is then not a preview.
            if (ws.adminOverride === 'FORCE_ENABLE') {
                return {
                    enabled: ws.enabled,
                    canToggle: true,
                    visibleInSettings: true,
                    isAdminPreview: false,
                    adminPreviewAvailable: false,
                    ...(ws.enabled ? {} : { reason: 'WORKSPACE_DISABLED' as const }),
                    statusMessage: pf.statusMessage,
                };
            }
            if (!admin) return blocked('PLATFORM_BETA_RESTRICTED', false);
            return superadminPreview(ws, pf);
        case 'COMING_SOON':
            if (!admin) return blocked('PLATFORM_COMING_SOON', true, pf.statusMessage);
            return superadminPreview(ws, pf);
        case 'HIDDEN':
        default:
            if (!admin) return blocked('PLATFORM_HIDDEN', false);
            return superadminPreview(ws, pf);
    }
}

/**
 * Resolve every catalog feature for one workspace and one caller.
 *
 * Catalog order puts parents before children, so each parent is resolved by
 * the time its sub-features need it.
 */
export function resolveFeatureSet(input: FeatureResolutionInput): ResolvedFeatureMap {
    const out = {} as ResolvedFeatureMap;
    for (const def of FEATURE_CATALOG) {
        const pf = input.platformFeatures.get(def.key) ?? catalogPlatformConfig(def.key);
        const ws = workspaceConfigFor(def.key, pf, input);
        const common = {
            key: def.key,
            parentKey: def.parentKey,
            lifecycle: pf.lifecycle,
            adminOverride: ws.adminOverride,
            source: ws.source,
            requires: [...def.requires],
            workspaceEnabled: ws.enabled,
        };

        // Layer 1 — workspace-type eligibility binds everyone, superadmins included.
        if (!isEligibleForWorkspaceType(pf, input.workspaceType)) {
            out[def.key] = { ...common, ...blocked('WORKSPACE_TYPE_UNSUPPORTED', false) };
            continue;
        }

        // Layer 2 — the core spine is always on and never toggleable.
        if (pf.activationMode === 'CORE_LOCKED') {
            out[def.key] = {
                ...common,
                workspaceEnabled: true,
                enabled: true,
                canToggle: false,
                visibleInSettings: true,
                isAdminPreview: false,
                adminPreviewAvailable: false,
                statusMessage: pf.statusMessage,
            };
            continue;
        }

        const evaluated = evaluatePlatformAndWorkspace(pf, ws, input);

        // Layer 3 — a sub-feature is never active while its parent is not.
        const parentEnabled = def.parentKey ? out[def.parentKey]?.enabled === true : true;
        if (!parentEnabled) {
            out[def.key] = {
                ...common,
                ...evaluated,
                enabled: false,
                isAdminPreview: false,
                reason: 'PARENT_DISABLED',
            };
            continue;
        }

        // Layer 3b — a feature is never active while any hard dependency is not
        // (e.g. INVOICING or EXPENSE_CLAIMS when OBLIGATIONS is force-disabled or
        // rolled back). Catalog order guarantees every `requires` key is resolved
        // before its dependents (enforced by feature-catalog.test.ts).
        const blockedDep = def.requires.find(
            (req) => req !== def.parentKey && out[req]?.enabled !== true,
        );
        if (blockedDep) {
            const depToggleable = out[blockedDep]?.canToggle !== false;
            if (evaluated.enabled) {
                out[def.key] = {
                    ...common,
                    ...evaluated,
                    enabled: false,
                    canToggle: depToggleable ? evaluated.canToggle : false,
                    isAdminPreview: false,
                    reason: 'DEPENDENCY_DISABLED',
                };
                continue;
            }
            if (!depToggleable && evaluated.canToggle) {
                out[def.key] = {
                    ...common,
                    ...evaluated,
                    canToggle: false,
                };
                continue;
            }
        }

        out[def.key] = { ...common, ...evaluated };
    }
    return out;
}

/**
 * A small TTL cache with an injectable clock, so the 30-second platform cache
 * can be tested without waiting 30 seconds.
 */
export class TtlCache<T> {
    private value: T | undefined;
    private expiresAt = 0;
    private generation = 0;

    constructor(
        private readonly ttlMs: number,
        private readonly now: () => number = Date.now,
    ) {}

    get(): T | undefined {
        return this.now() < this.expiresAt ? this.value : undefined;
    }

    /** The generation a loader should pass back to `set`, so a stale load cannot overwrite a fresher invalidation. */
    currentGeneration(): number {
        return this.generation;
    }

    set(value: T, generation = this.generation): void {
        if (generation !== this.generation) return;
        this.value = value;
        this.expiresAt = this.now() + this.ttlMs;
    }

    invalidate(): void {
        this.generation += 1;
        this.value = undefined;
        this.expiresAt = 0;
    }
}
