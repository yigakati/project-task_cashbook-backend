/**
 * Deciding a workspace's own feature changes (docs §2.3, §5.2, §5.3), as
 * pure functions so every rule is unit-testable without a database.
 *
 *   planFeatureToggle   — Settings: PATCH /workspaces/:id/features
 *   planSetupSelection  — the Business Setup Wizard: POST /workspaces
 *
 * Both answer with the rows to write, or throw a DetailedAppError carrying
 * the documented code. Neither ever touches `adminOverride`: overrides belong
 * to platform admins alone.
 *
 * Three rules shape every plan:
 *   - workspaces switch top-level modules only; sub-features are InChange's
 *     (platform lifecycle, defaults and overrides) — 403 SUB_FEATURE_ADMIN_ONLY;
 *   - a module included by default for the workspace type is locked ON —
 *     403 FEATURE_DEFAULT_LOCKED;
 *   - turning a parent off never rewrites its sub-features: they go dormant
 *     (PARENT_DISABLED) and come back exactly as they were with the parent.
 */
import { StatusCodes } from 'http-status-codes';
import { DetailedAppError } from '../errors/AppError';
import {
    FEATURE_CATALOG,
    type FeatureKeyId,
    type WorkspaceTypeId,
    defaultEnabledFor,
    getFeatureDefinition,
    getTransitiveDependencies,
    isEligibleForWorkspaceType,
    isSubFeature,
    isValidFeatureKey,
} from './feature-catalog';
import {
    type FeatureBlockReason,
    type PlatformFeatureConfig,
    type ResolvedFeatureMap,
    type WorkspaceFeatureConfig,
    type WorkspaceFeatureSourceId,
    catalogPlatformConfig,
    featureBlockPhrase,
    isDefaultLocked,
} from './feature-resolution';

export interface FeatureChange {
    featureKey: string;
    enabled: boolean;
}

export interface PlannedFeatureWrite {
    key: FeatureKeyId;
    enabled: boolean;
    source: WorkspaceFeatureSourceId;
    /** Turned off only because something it depends on was (cascadeDependents). */
    cascaded: boolean;
}

export interface FeatureToggleContext {
    workspaceType: WorkspaceTypeId;
    platform: ReadonlyMap<string, PlatformFeatureConfig>;
    /** The workspace's saved rows; a key without one uses the platform default. */
    rows: ReadonlyMap<string, WorkspaceFeatureConfig>;
    /** The workspace resolved for the caller (read for plan gating). */
    resolved: ResolvedFeatureMap;
    /** DB-verified. */
    isSuperAdmin: boolean;
}

const label = (key: FeatureKeyId) => getFeatureDefinition(key).label;

function fail(
    status: number,
    code: string,
    message: string,
    details: Record<string, unknown>,
): never {
    throw new DetailedAppError(message, status, code, details);
}

function platformOf(ctx: Pick<FeatureToggleContext, 'platform'>, key: FeatureKeyId) {
    return ctx.platform.get(key) ?? catalogPlatformConfig(key);
}

/**
 * The checks every switch-ON shares, Settings and wizard alike: the key
 * exists, is not the core spine, suits this workspace type, is not
 * force-disabled, is live (or the caller is a superadmin opting into a
 * preview), and the owner's plan covers it. Returns the source to save.
 */
function checkCanEnable(
    ctx: FeatureToggleContext,
    key: FeatureKeyId,
    liveSource: WorkspaceFeatureSourceId,
): WorkspaceFeatureSourceId {
    const pf = platformOf(ctx, key);
    const row = ctx.rows.get(key);

    if (row?.adminOverride === 'FORCE_DISABLE') {
        fail(StatusCodes.FORBIDDEN, 'FEATURE_ADMIN_DISABLED',
            `${label(key)} has been turned off for this workspace by InChange.`,
            { feature: key });
    }

    const pilot = pf.lifecycle === 'BETA' && row?.adminOverride === 'FORCE_ENABLE';
    if (pf.lifecycle !== 'PUBLISHED' && !pilot) {
        if (!ctx.isSuperAdmin) {
            fail(StatusCodes.FORBIDDEN, 'FEATURE_NOT_PUBLISHED',
                `${label(key)} is not available yet.`,
                { feature: key, lifecycle: pf.lifecycle });
        }
        return 'ADMIN_PREVIEW_TOGGLE';
    }

    if (
        pf.lifecycle === 'PUBLISHED'
        && pf.activationMode === 'ADMIN_GRANT_ONLY'
        && row?.adminOverride !== 'FORCE_ENABLE'
    ) {
        if (!ctx.isSuperAdmin) {
            fail(StatusCodes.FORBIDDEN, 'FEATURE_ADMIN_GRANT_REQUIRED',
                `${label(key)} is switched on by InChange on request.`,
                { feature: key });
        }
        return 'ADMIN_PREVIEW_TOGGLE';
    }

    if (ctx.resolved[key]?.reason === 'PLAN_REQUIRED') {
        fail(StatusCodes.FORBIDDEN, 'PLAN_REQUIRED',
            `${label(key)} is not included in this workspace's plan.`,
            { feature: key, minPlan: pf.minPlan });
    }

    return liveSource;
}

/** Shared structural checks: known key, not core, eligible for the type. */
function checkToggleable(ctx: Pick<FeatureToggleContext, 'platform' | 'workspaceType'>, raw: string): FeatureKeyId {
    if (!isValidFeatureKey(raw)) {
        fail(StatusCodes.BAD_REQUEST, 'UNKNOWN_FEATURE', `Unknown feature "${raw}".`, { feature: raw });
    }
    const key = raw as FeatureKeyId;
    const pf = platformOf(ctx, key);
    if (pf.activationMode === 'CORE_LOCKED') {
        fail(StatusCodes.BAD_REQUEST, 'FEATURE_CORE_LOCKED',
            `${label(key)} is always included and cannot be switched.`, { feature: key });
    }
    if (!isEligibleForWorkspaceType(pf, ctx.workspaceType)) {
        if (ctx.workspaceType === 'PERSONAL') {
            fail(StatusCodes.BAD_REQUEST, 'PERSONAL_WORKSPACE_UNSUPPORTED',
                `${label(key)} is available for business workspaces only.`, { feature: key });
        }
        fail(StatusCodes.BAD_REQUEST, 'WORKSPACE_TYPE_UNSUPPORTED',
            `${label(key)} is not available for this type of workspace.`, { feature: key });
    }
    return key;
}

/**
 * Which features count as ON for dependency purposes: the saved toggle, with
 * platform overrides applied on top, and the core spine always on.
 */
function onState(
    ctx: Pick<FeatureToggleContext, 'platform' | 'workspaceType' | 'rows'>,
    saved: ReadonlyMap<FeatureKeyId, boolean>,
): Map<FeatureKeyId, boolean> {
    const on = new Map<FeatureKeyId, boolean>();
    for (const d of FEATURE_CATALOG) {
        const pf = platformOf(ctx, d.key);
        if (!isEligibleForWorkspaceType(pf, ctx.workspaceType)) {
            on.set(d.key, false);
            continue;
        }
        if (pf.activationMode === 'CORE_LOCKED') {
            on.set(d.key, true);
            continue;
        }
        const override = ctx.rows.get(d.key)?.adminOverride;
        // As the resolver: FORCE_ENABLE holds a PUBLISHED feature on; a BETA
        // pilot runs on the saved toggle (the workspace may opt out), and in
        // any other lifecycle the override is inert.
        const forcedOn = override === 'FORCE_ENABLE' && pf.lifecycle === 'PUBLISHED';
        // A module included by default for the type is on whatever is saved.
        const lockedOn = isDefaultLocked(d, pf, ctx.workspaceType);
        on.set(
            d.key,
            override === 'FORCE_DISABLE'
                ? false
                : forcedOn || lockedOn ? true : saved.get(d.key) ?? false,
        );
    }
    return on;
}

/**
 * A feature InChange switched on for this workspace and the workspace may
 * not switch off: FORCE_ENABLE on a PUBLISHED feature. A BETA pilot is the
 * workspace's to leave.
 */
function adminLocksOn(ctx: Pick<FeatureToggleContext, 'platform' | 'rows'>, key: FeatureKeyId): boolean {
    return ctx.rows.get(key)?.adminOverride === 'FORCE_ENABLE'
        && platformOf(ctx, key).lifecycle === 'PUBLISHED';
}

/**
 * The features that are ACTIVE: on, with everything they require active too
 * (catalog order puts parents first; cross-feature requirements are settled
 * by iterating to a fixpoint). A sub-feature saved ON under a parent that is
 * OFF is dormant, not active — it wakes when the parent comes back.
 */
export function activeFeatures(on: ReadonlyMap<FeatureKeyId, boolean>): Set<FeatureKeyId> {
    const active = new Set<FeatureKeyId>([...on].filter(([, v]) => v).map(([k]) => k));
    let changed = true;
    while (changed) {
        changed = false;
        for (const key of [...active]) {
            if (getFeatureDefinition(key).requires.some((dep) => !active.has(dep))) {
                active.delete(key);
                changed = true;
            }
        }
    }
    return active;
}

const workspaceTypeLabel = (type: WorkspaceTypeId) => (type === 'PERSONAL' ? 'personal' : 'business');

/** A module the workspace cannot switch off because it is included by default. */
function defaultLocksOn(ctx: Pick<FeatureToggleContext, 'resolved'>, key: FeatureKeyId): boolean {
    return ctx.resolved[key]?.defaultLocked === true;
}

/** Blocks that only InChange (or a plan change) can lift, never the workspace. */
const PLATFORM_ONLY_BLOCKS: ReadonlySet<FeatureBlockReason> = new Set<FeatureBlockReason>([
    'ADMIN_FORCE_DISABLED',
    'PLATFORM_ROLLED_BACK',
    'PLATFORM_HIDDEN',
    'PLATFORM_COMING_SOON',
    'PLATFORM_BETA_RESTRICTED',
    'ADMIN_GRANT_REQUIRED',
    'PLAN_REQUIRED',
    'WORKSPACE_TYPE_UNSUPPORTED',
]);

/**
 * A missing requirement the workspace cannot switch on itself, with why: the
 * feature, or the first of its own requirements, is blocked by InChange.
 */
function unavailableRequirement(
    ctx: Pick<FeatureToggleContext, 'resolved'>,
    missing: readonly FeatureKeyId[],
): { key: FeatureKeyId; reason: FeatureBlockReason } | null {
    for (const dep of missing) {
        const reason = ctx.resolved[dep]?.reason;
        if (reason && PLATFORM_ONLY_BLOCKS.has(reason)) return { key: dep, reason };
    }
    return null;
}

/** The saved toggle of every catalog key (row, else the platform default). */
export function savedToggles(
    ctx: Pick<FeatureToggleContext, 'platform' | 'workspaceType' | 'rows'>,
): Map<FeatureKeyId, boolean> {
    const saved = new Map<FeatureKeyId, boolean>();
    for (const d of FEATURE_CATALOG) {
        const row = ctx.rows.get(d.key);
        saved.set(d.key, row ? row.enabled : defaultEnabledFor(platformOf(ctx, d.key), ctx.workspaceType));
    }
    return saved;
}

/**
 * Settings: apply a batch of switch changes atomically (docs §5.2).
 *
 *   - every switch-ON must have its hard requirements active afterwards
 *     (enable them in the same batch), else 400 FEATURE_DEPENDENCY_VIOLATION;
 *   - a switch-OFF that would leave active features without something they
 *     require is refused with 400 FEATURE_HAS_ACTIVE_DEPENDENTS, unless
 *     `cascadeDependents`, which switches those off too;
 *   - a feature an admin FORCE_ENABLEd (outside a beta pilot) cannot be
 *     switched off by the workspace: 403 FEATURE_ADMIN_ENABLED.
 */
export function planFeatureToggle(
    ctx: FeatureToggleContext,
    changes: readonly FeatureChange[],
    options: { cascadeDependents?: boolean } = {},
): PlannedFeatureWrite[] {
    const seen = new Set<string>();
    const requested = new Map<FeatureKeyId, { enabled: boolean; source: WorkspaceFeatureSourceId }>();

    for (const change of changes) {
        if (seen.has(change.featureKey)) {
            fail(StatusCodes.BAD_REQUEST, 'DUPLICATE_FEATURE_CHANGE',
                `"${change.featureKey}" appears more than once in this request.`,
                { feature: change.featureKey });
        }
        seen.add(change.featureKey);
        const key = checkToggleable(ctx, change.featureKey);
        const pf = platformOf(ctx, key);

        if (isSubFeature(key)) {
            fail(StatusCodes.FORBIDDEN, 'SUB_FEATURE_ADMIN_ONLY',
                'Sub-features are managed by InChange platform administration.',
                { feature: key, parentKey: getFeatureDefinition(key).parentKey });
        }

        if (change.enabled) {
            requested.set(key, { enabled: true, source: checkCanEnable(ctx, key, 'USER_TOGGLE') });
            continue;
        }
        if (defaultLocksOn(ctx, key)) {
            fail(StatusCodes.FORBIDDEN, 'FEATURE_DEFAULT_LOCKED',
                `${label(key)} is included by default for ${workspaceTypeLabel(ctx.workspaceType)} `
                + 'workspaces and cannot be turned off.',
                { feature: key, workspaceType: ctx.workspaceType });
        }
        if (adminLocksOn(ctx, key)) {
            fail(StatusCodes.FORBIDDEN, 'FEATURE_ADMIN_ENABLED',
                `${label(key)} has been switched on for this workspace by InChange.`,
                { feature: key });
        }
        // Switching off is always allowed (a preview included); it is saved as
        // the caller's own toggle.
        requested.set(key, {
            enabled: false,
            source: pf.lifecycle !== 'PUBLISHED' && ctx.isSuperAdmin ? 'ADMIN_PREVIEW_TOGGLE' : 'USER_TOGGLE',
        });
    }

    const before = savedToggles(ctx);
    const after = new Map(before);
    for (const [key, r] of requested) after.set(key, r.enabled);

    const activeBefore = activeFeatures(onState(ctx, before));
    const onAfter = onState(ctx, after);
    let activeAfter = activeFeatures(onAfter);

    // Active features that would silently stop working because something
    // they require is switched off in this batch. Read from the on-state, not
    // the saved toggle, so an admin-forced feature saved OFF still counts.
    const affected = [...activeBefore].filter(
        (key) => !activeAfter.has(key) && !requested.has(key) && onAfter.get(key) === true,
    );
    // A feature InChange holds on cannot be cascaded off, and must not be
    // left on without what it requires: refuse the whole change, with or
    // without cascadeDependents (cascading could not help). That includes an
    // admin-locked sub-feature, and a module included by default.
    const locked = affected.filter((key) => adminLocksOn(ctx, key));
    if (locked.length) {
        fail(StatusCodes.FORBIDDEN, 'FEATURE_ADMIN_ENABLED',
            `This cannot be turned off while ${locked.map(label).join('; ')}, switched on for this `
            + 'workspace by InChange, requires it. Contact support to change that.',
            { dependents: locked });
    }
    const defaultLocked = affected.filter((key) => defaultLocksOn(ctx, key));
    if (defaultLocked.length) {
        fail(StatusCodes.FORBIDDEN, 'FEATURE_DEFAULT_LOCKED',
            `This cannot be turned off while ${defaultLocked.map(label).join('; ')}, included by default `
            + `for ${workspaceTypeLabel(ctx.workspaceType)} workspaces, requires it.`,
            { dependents: defaultLocked });
    }
    // Sub-features under a parent going off are not dependents to confirm or
    // rewrite: their rows stay as they are and they rest dormant
    // (PARENT_DISABLED) until the parent is back. Only modules that require
    // what is turned off need the cascade.
    const stranded = affected.filter((key) => {
        const parent = getFeatureDefinition(key).parentKey;
        return !(parent && !activeAfter.has(parent));
    });
    const cascaded = new Set<FeatureKeyId>();
    if (stranded.length) {
        if (!options.cascadeDependents) {
            fail(StatusCodes.BAD_REQUEST, 'FEATURE_HAS_ACTIVE_DEPENDENTS',
                `Turning this off would also turn off ${stranded.map(label).join('; ')}. `
                + 'Send cascadeDependents: true to turn them off together. Your records are kept.',
                { dependents: stranded });
        }
        for (const key of stranded) {
            // BETA pilots included: opting out of the parent opts out of them.
            after.set(key, false);
            cascaded.add(key);
        }
        activeAfter = activeFeatures(onState(ctx, after));
    }

    for (const [key, r] of requested) {
        if (!r.enabled || activeAfter.has(key)) continue;
        const missing = getTransitiveDependencies(key).filter((dep) => !activeAfter.has(dep));
        const blocked = unavailableRequirement(ctx, missing);
        if (blocked) {
            // The workspace cannot fix this by turning more on.
            fail(StatusCodes.FORBIDDEN, 'FEATURE_DEPENDENCY_UNAVAILABLE',
                `${label(key)} cannot be turned on because ${label(blocked.key)} `
                + `${featureBlockPhrase(blocked.reason)}.`,
                { feature: key, dependency: blocked.key, reason: blocked.reason, missing });
        }
        fail(StatusCodes.BAD_REQUEST, 'FEATURE_DEPENDENCY_VIOLATION',
            `${label(key)} needs ${missing.map(label).join('; ')}. Turn ${missing.length > 1 ? 'them' : 'it'} on in the same change.`,
            { feature: key, missing });
    }

    const writes: PlannedFeatureWrite[] = [];
    for (const [key, r] of requested) writes.push({ key, enabled: r.enabled, source: r.source, cascaded: false });
    for (const key of cascaded) writes.push({ key, enabled: false, source: 'USER_TOGGLE', cascaded: true });
    return writes;
}

/**
 * The wizard: `selected` is the set of top-level modules to start with (the
 * core spine is implied). Every eligible feature gets a saved row:
 *   - modules included by default for business workspaces are always on
 *     (naming or leaving them out changes nothing);
 *   - the other top-level modules are on exactly when selected;
 *   - sub-features start from their platform default (on, unless InChange
 *     changed it) whether or not their parent is selected — under an
 *     unselected parent they rest dormant and wake with it later. Naming a
 *     sub-feature is accepted for older clients and ignored.
 */
export function planSetupSelection(
    ctx: FeatureToggleContext,
    selected: readonly string[],
): PlannedFeatureWrite[] {
    const chosen = new Map<FeatureKeyId, WorkspaceFeatureSourceId>();
    for (const raw of new Set(selected)) {
        if (!isValidFeatureKey(raw)) {
            fail(StatusCodes.BAD_REQUEST, 'UNKNOWN_FEATURE', `Unknown feature "${raw}".`, { feature: raw });
        }
        // Naming the core spine is harmless: it is always on.
        if (platformOf(ctx, raw).activationMode === 'CORE_LOCKED') continue;
        const key = checkToggleable(ctx, raw);
        if (isSubFeature(key)) continue;
        chosen.set(key, checkCanEnable(ctx, key, 'SETUP_WIZARD'));
    }

    const on = new Map<FeatureKeyId, boolean>();
    for (const d of FEATURE_CATALOG) {
        on.set(
            d.key,
            isSubFeature(d.key)
                ? defaultEnabledFor(platformOf(ctx, d.key), ctx.workspaceType)
                : chosen.has(d.key),
        );
    }
    const active = activeFeatures(onState({ ...ctx, rows: new Map() }, on));
    for (const key of chosen.keys()) {
        if (active.has(key)) continue;
        const missing = getTransitiveDependencies(key).filter((dep) => !active.has(dep));
        const blocked = unavailableRequirement(ctx, missing);
        if (blocked) {
            fail(StatusCodes.FORBIDDEN, 'FEATURE_DEPENDENCY_UNAVAILABLE',
                `${label(key)} cannot be turned on because ${label(blocked.key)} `
                + `${featureBlockPhrase(blocked.reason)}.`,
                { feature: key, dependency: blocked.key, reason: blocked.reason, missing });
        }
        fail(StatusCodes.BAD_REQUEST, 'FEATURE_DEPENDENCY_VIOLATION',
            `${label(key)} needs ${missing.map(label).join('; ')}. Select ${missing.length > 1 ? 'them' : 'it'} too.`,
            { feature: key, missing });
    }

    const writes: PlannedFeatureWrite[] = [];
    for (const d of FEATURE_CATALOG) {
        const pf = platformOf(ctx, d.key);
        if (!isEligibleForWorkspaceType(pf, ctx.workspaceType)) continue;
        if (pf.activationMode === 'CORE_LOCKED') {
            writes.push({ key: d.key, enabled: true, source: 'DEFAULT', cascaded: false });
            continue;
        }
        if (isSubFeature(d.key)) {
            writes.push({
                key: d.key,
                enabled: defaultEnabledFor(pf, ctx.workspaceType),
                source: 'DEFAULT',
                cascaded: false,
            });
            continue;
        }
        const source = chosen.get(d.key);
        if (source) {
            writes.push({ key: d.key, enabled: true, source, cascaded: false });
        } else if (isDefaultLocked(d, pf, ctx.workspaceType)) {
            writes.push({ key: d.key, enabled: true, source: 'DEFAULT', cascaded: false });
        } else {
            writes.push({ key: d.key, enabled: false, source: 'SETUP_WIZARD', cascaded: false });
        }
    }
    return writes;
}
