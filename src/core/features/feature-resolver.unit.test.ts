import { describe, expect, it } from 'vitest';
import { FEATURE_CATALOG, type FeatureKeyId, type WorkspaceTypeId } from './feature-catalog';
import {
    type FeatureActor,
    type FeatureResolutionInput,
    type PlatformFeatureConfig,
    type WorkspaceFeatureConfig,
    SYSTEM_ACTOR,
    TtlCache,
    anyPlanGated,
    catalogPlatformConfig,
    planMeetsMinimum,
    resolveFeatureSet,
} from './feature-resolution';

const REGULAR: FeatureActor = { userId: 'member', isSuperAdmin: false };
const SUPER: FeatureActor = { userId: 'admin', isSuperAdmin: true };

function platform(overrides: Partial<Record<FeatureKeyId, Partial<PlatformFeatureConfig>>> = {}) {
    return new Map<string, PlatformFeatureConfig>(
        FEATURE_CATALOG.map((d) => [
            d.key,
            { ...catalogPlatformConfig(d.key), ...overrides[d.key] },
        ]),
    );
}

function ws(rows: Partial<Record<FeatureKeyId, Partial<WorkspaceFeatureConfig>>>) {
    return new Map<string, WorkspaceFeatureConfig>(
        Object.entries(rows).map(([key, row]) => [
            key,
            {
                featureKey: key,
                enabled: true,
                source: 'USER_TOGGLE',
                adminOverride: 'NONE',
                ...row,
            },
        ]),
    );
}

function resolve(
    opts: {
        type?: WorkspaceTypeId;
        actor?: FeatureActor;
        platform?: Partial<Record<FeatureKeyId, Partial<PlatformFeatureConfig>>>;
        rows?: Partial<Record<FeatureKeyId, Partial<WorkspaceFeatureConfig>>>;
        ownerPlan?: FeatureResolutionInput['ownerPlan'];
        planLimitsEnforced?: boolean;
    } = {},
) {
    return resolveFeatureSet({
        workspaceType: opts.type ?? 'BUSINESS',
        platformFeatures: platform(opts.platform),
        workspaceFeatures: ws(opts.rows ?? {}),
        ownerPlan: opts.ownerPlan ?? 'FREE',
        planLimitsEnforced: opts.planLimitsEnforced ?? false,
        actor: opts.actor ?? REGULAR,
    });
}

describe('resolveFeatureSet — output', () => {
    it('resolves every catalog key, carrying its tree and requirements', () => {
        const out = resolve();
        expect(Object.keys(out)).toEqual(FEATURE_CATALOG.map((d) => d.key));
        expect(out['INVOICING.CATALOG']).toMatchObject({
            key: 'INVOICING.CATALOG',
            parentKey: 'INVOICING',
            requires: ['INVOICING'],
            lifecycle: 'PUBLISHED',
        });
    });

    it('falls back to the platform default for a workspace with no saved row', () => {
        const out = resolve({ type: 'BUSINESS' });
        expect(out.INVOICING).toMatchObject({
            enabled: false,
            workspaceEnabled: false,
            reason: 'WORKSPACE_DISABLED',
            source: 'DEFAULT',
        });
        expect(out.OBLIGATIONS).toMatchObject({
            enabled: true,
            defaultLocked: true,
            source: 'DEFAULT',
        });
        expect(out.INVENTORY).toMatchObject({
            enabled: false,
            reason: 'WORKSPACE_DISABLED',
            source: 'DEFAULT',
        });
    });
});

describe('layer 1 — workspace-type eligibility', () => {
    it('blocks business-only modules on a personal workspace, even for superadmins', () => {
        for (const actor of [REGULAR, SUPER]) {
            const out = resolve({
                type: 'PERSONAL',
                actor,
                rows: { TICKETING: { enabled: true, adminOverride: 'FORCE_ENABLE' } },
            });
            expect(out.TICKETING).toMatchObject({
                enabled: false,
                canToggle: false,
                visibleInSettings: false,
                isAdminPreview: false,
                reason: 'WORKSPACE_TYPE_UNSUPPORTED',
            });
        }
    });

    it('follows the platform row, so an admin can widen eligibility', () => {
        const out = resolve({
            type: 'PERSONAL',
            platform: { TICKETING: { allowPersonal: true } },
            rows: { TICKETING: {} },
        });
        expect(out.TICKETING.enabled).toBe(true);
    });
});

describe('layer 2 — core locked', () => {
    it('keeps CASHBOOKS on and untoggleable whatever the saved row says', () => {
        const out = resolve({ rows: { CASHBOOKS: { enabled: false } } });
        expect(out.CASHBOOKS).toMatchObject({
            enabled: true,
            workspaceEnabled: true,
            canToggle: false,
            visibleInSettings: true,
            isAdminPreview: false,
        });
        expect(out.CASHBOOKS.reason).toBeUndefined();
    });
});

describe('layer 3 — parent cascade', () => {
    it('forces a sub-feature off while its parent is off, but keeps it visible', () => {
        const out = resolve({
            rows: { INVENTORY: { enabled: false }, 'INVENTORY.STOCK_TRANSFERS': { enabled: true } },
        });
        expect(out['INVENTORY.STOCK_TRANSFERS']).toMatchObject({
            enabled: false,
            workspaceEnabled: true,
            visibleInSettings: true,
            reason: 'PARENT_DISABLED',
        });
    });

    it('turns the sub-feature on with its parent', () => {
        const out = resolve({ rows: { INVENTORY: {}, 'INVENTORY.STOCK_TRANSFERS': {} } });
        expect(out['INVENTORY.STOCK_TRANSFERS'].enabled).toBe(true);
    });

    it('cascades a parent kill-switch to its children', () => {
        const out = resolve({
            platform: { INVENTORY: { lifecycle: 'ROLLED_BACK' } },
            rows: { INVENTORY: {}, 'INVENTORY.STOCK_TRANSFERS': {} },
        });
        expect(out.INVENTORY.reason).toBe('PLATFORM_ROLLED_BACK');
        expect(out['INVENTORY.STOCK_TRANSFERS']).toMatchObject({
            enabled: false,
            reason: 'PARENT_DISABLED',
        });
    });
});

describe('layer 4 — FORCE_DISABLE', () => {
    it('blocks regular users and hides the feature', () => {
        const out = resolve({
            rows: { INVOICING: { enabled: true, adminOverride: 'FORCE_DISABLE' } },
        });
        expect(out.INVOICING).toMatchObject({
            enabled: false,
            canToggle: false,
            visibleInSettings: false,
            reason: 'ADMIN_FORCE_DISABLED',
            adminOverride: 'FORCE_DISABLE',
        });
    });

    it('binds superadmins too, who can still see why', () => {
        const out = resolve({
            actor: SUPER,
            rows: { INVOICING: { enabled: true, adminOverride: 'FORCE_DISABLE' } },
        });
        expect(out.INVOICING).toMatchObject({
            enabled: false,
            canToggle: false,
            visibleInSettings: true,
            reason: 'ADMIN_FORCE_DISABLED',
        });
    });

    it('beats a published lifecycle and the workspace toggle', () => {
        const out = resolve({ rows: { TICKETING: { adminOverride: 'FORCE_DISABLE' } } });
        expect(out.TICKETING.enabled).toBe(false);
        expect(out['TICKETING.MEMBERSHIPS']).toMatchObject({
            enabled: false,
            reason: 'PARENT_DISABLED',
        });
    });
});

describe('layer 5A — PUBLISHED', () => {
    it('follows the workspace toggle', () => {
        const out = resolve({
            rows: { HOUSING: { enabled: true }, PROJECTS_TASKS: { enabled: false } },
        });
        expect(out.HOUSING).toMatchObject({
            enabled: true,
            canToggle: true,
            visibleInSettings: true,
            isAdminPreview: false,
        });
        expect(out.HOUSING.reason).toBeUndefined();
        expect(out.PROJECTS_TASKS).toMatchObject({
            enabled: false,
            canToggle: true,
            reason: 'WORKSPACE_DISABLED',
        });
    });

    it('turns on with FORCE_ENABLE and locks the toggle', () => {
        const out = resolve({
            rows: { HOUSING: { enabled: false, adminOverride: 'FORCE_ENABLE' } },
        });
        expect(out.HOUSING).toMatchObject({
            enabled: true,
            canToggle: false,
            workspaceEnabled: false,
        });
    });

    it('requires a grant for ADMIN_GRANT_ONLY features', () => {
        const p = { HOUSING: { activationMode: 'ADMIN_GRANT_ONLY' as const } };
        expect(resolve({ platform: p, rows: { HOUSING: {} } }).HOUSING).toMatchObject({
            enabled: false,
            visibleInSettings: false,
            reason: 'ADMIN_GRANT_REQUIRED',
        });
        expect(
            resolve({ platform: p, rows: { HOUSING: { adminOverride: 'FORCE_ENABLE' } } }).HOUSING
                .enabled,
        ).toBe(true);
        expect(resolve({ platform: p, actor: SUPER, rows: { HOUSING: {} } }).HOUSING).toMatchObject(
            {
                enabled: true,
                canToggle: true,
                adminPreviewAvailable: true,
                isAdminPreview: true,
            },
        );
    });

    describe('plan layer', () => {
        const gated = { INVENTORY: { minPlan: 'GROWTH' as const } };

        it('is ignored while plan limits are not enforced', () => {
            const out = resolve({ platform: gated, rows: { INVENTORY: {} }, ownerPlan: 'FREE' });
            expect(out.INVENTORY.enabled).toBe(true);
        });

        it('blocks an owner below the minimum plan, visibly', () => {
            const out = resolve({
                platform: gated,
                rows: { INVENTORY: {} },
                ownerPlan: 'STARTER',
                planLimitsEnforced: true,
            });
            expect(out.INVENTORY).toMatchObject({
                enabled: false,
                canToggle: false,
                visibleInSettings: true,
                reason: 'PLAN_REQUIRED',
            });
        });

        it('allows the minimum plan and above', () => {
            for (const ownerPlan of ['GROWTH', 'ENTERPRISE'] as const) {
                const out = resolve({
                    platform: gated,
                    rows: { INVENTORY: {} },
                    ownerPlan,
                    planLimitsEnforced: true,
                });
                expect(out.INVENTORY.enabled).toBe(true);
            }
        });

        it('is bypassed by FORCE_ENABLE', () => {
            const out = resolve({
                platform: gated,
                rows: { INVENTORY: { adminOverride: 'FORCE_ENABLE' } },
                ownerPlan: 'FREE',
                planLimitsEnforced: true,
            });
            expect(out.INVENTORY.enabled).toBe(true);
        });
    });
});

describe('layer 5B — ROLLED_BACK kill-switch', () => {
    const rolledBack = {
        TICKETING: { lifecycle: 'ROLLED_BACK' as const, statusMessage: 'Incident 42' },
    };

    it('blocks every regular user, FORCE_ENABLE pilots included', () => {
        for (const adminOverride of ['NONE', 'FORCE_ENABLE'] as const) {
            const out = resolve({
                platform: rolledBack,
                rows: { TICKETING: { enabled: true, adminOverride } },
            });
            expect(out.TICKETING).toMatchObject({
                enabled: false,
                canToggle: false,
                visibleInSettings: false,
                reason: 'PLATFORM_ROLLED_BACK',
                statusMessage: 'Incident 42',
            });
        }
    });

    it('blocks background schedulers (SYSTEM actor)', () => {
        const out = resolve({
            platform: rolledBack,
            actor: SYSTEM_ACTOR,
            rows: { TICKETING: { adminOverride: 'FORCE_ENABLE' } },
        });
        expect(out.TICKETING.enabled).toBe(false);
    });

    it('is never auto-enabled for a superadmin who has not opted in', () => {
        const out = resolve({
            platform: rolledBack,
            actor: SUPER,
            rows: { TICKETING: { enabled: false } },
        });
        expect(out.TICKETING).toMatchObject({
            enabled: false,
            isAdminPreview: false,
            adminPreviewAvailable: true,
            canToggle: true,
            visibleInSettings: true,
        });
    });

    it('is testable by a superadmin who opted in, as an admin preview', () => {
        const out = resolve({
            platform: rolledBack,
            actor: SUPER,
            rows: { TICKETING: { enabled: true } },
        });
        expect(out.TICKETING).toMatchObject({
            enabled: true,
            isAdminPreview: true,
            adminPreviewAvailable: true,
        });
    });

    it("still gives the same workspace's regular member nothing", () => {
        const rows = { TICKETING: { enabled: true, source: 'ADMIN_PREVIEW_TOGGLE' as const } };
        expect(resolve({ platform: rolledBack, actor: SUPER, rows }).TICKETING.enabled).toBe(true);
        expect(resolve({ platform: rolledBack, actor: REGULAR, rows }).TICKETING.enabled).toBe(
            false,
        );
    });
});

describe('layer 5C — BETA', () => {
    const beta = { HOUSING: { lifecycle: 'BETA' as const } };

    it('hides the feature from regular users outside the pilot', () => {
        expect(resolve({ platform: beta, rows: { HOUSING: {} } }).HOUSING).toMatchObject({
            enabled: false,
            visibleInSettings: false,
            reason: 'PLATFORM_BETA_RESTRICTED',
        });
    });

    it('runs live for FORCE_ENABLE pilots, following their toggle', () => {
        const on = resolve({
            platform: beta,
            rows: { HOUSING: { adminOverride: 'FORCE_ENABLE' } },
        }).HOUSING;
        expect(on).toMatchObject({
            enabled: true,
            canToggle: true,
            visibleInSettings: true,
            isAdminPreview: false,
        });
        const off = resolve({
            platform: beta,
            rows: { HOUSING: { enabled: false, adminOverride: 'FORCE_ENABLE' } },
        }).HOUSING;
        expect(off).toMatchObject({ enabled: false, reason: 'WORKSPACE_DISABLED' });
    });

    it('is an opt-in preview for superadmins, but not a preview inside a pilot', () => {
        expect(
            resolve({ platform: beta, actor: SUPER, rows: { HOUSING: { enabled: false } } })
                .HOUSING,
        ).toMatchObject({
            enabled: false,
            adminPreviewAvailable: true,
        });
        expect(
            resolve({ platform: beta, actor: SUPER, rows: { HOUSING: {} } }).HOUSING.isAdminPreview,
        ).toBe(true);
    });

    it('runs live for a superadmin inside a pilot: no preview on offer or in use', () => {
        const pilot = (enabled: boolean) =>
            resolve({
                platform: beta,
                actor: SUPER,
                rows: { HOUSING: { enabled, adminOverride: 'FORCE_ENABLE' } },
            }).HOUSING;
        expect(pilot(true)).toMatchObject({
            enabled: true,
            canToggle: true,
            isAdminPreview: false,
            adminPreviewAvailable: false,
        });
        expect(pilot(false)).toMatchObject({
            enabled: false,
            reason: 'WORKSPACE_DISABLED',
            isAdminPreview: false,
            adminPreviewAvailable: false,
        });
    });
});

describe('layer 5D — COMING_SOON', () => {
    const soon = { DEVELOPER_API: { lifecycle: 'COMING_SOON' as const, statusMessage: 'Q3' } };

    it('shows a non-interactive teaser to regular users', () => {
        expect(
            resolve({ platform: soon, rows: { DEVELOPER_API: {} } }).DEVELOPER_API,
        ).toMatchObject({
            enabled: false,
            canToggle: false,
            visibleInSettings: true,
            reason: 'PLATFORM_COMING_SOON',
            statusMessage: 'Q3',
        });
    });

    it('is an opt-in preview for superadmins', () => {
        expect(
            resolve({ platform: soon, actor: SUPER, rows: { DEVELOPER_API: { enabled: false } } })
                .DEVELOPER_API.enabled,
        ).toBe(false);
        expect(
            resolve({ platform: soon, actor: SUPER, rows: { DEVELOPER_API: {} } }).DEVELOPER_API,
        ).toMatchObject({
            enabled: true,
            isAdminPreview: true,
        });
    });
});

describe('layer 5E — HIDDEN', () => {
    it('is invisible to regular users even when saved on', () => {
        expect(resolve({ rows: { WORKFORCE_HR: {} } }).WORKFORCE_HR).toMatchObject({
            enabled: false,
            visibleInSettings: false,
            reason: 'PLATFORM_HIDDEN',
            lifecycle: 'HIDDEN',
        });
    });

    it('needs an explicit superadmin opt-in, which only that superadmin sees', () => {
        expect(resolve({ actor: SUPER }).WORKFORCE_HR).toMatchObject({
            enabled: false,
            isAdminPreview: false,
            adminPreviewAvailable: true,
            visibleInSettings: true,
        });
        const rows = { WORKFORCE_HR: { enabled: true, source: 'ADMIN_PREVIEW_TOGGLE' as const } };
        expect(resolve({ actor: SUPER, rows }).WORKFORCE_HR).toMatchObject({
            enabled: true,
            isAdminPreview: true,
        });
        expect(resolve({ actor: REGULAR, rows }).WORKFORCE_HR.enabled).toBe(false);
    });
});

describe('layer 3b — hard cross-module dependency cascade (M1)', () => {
    it('disables INVOICING, INVOICING.CATALOG, and EXPENSE_CLAIMS when OBLIGATIONS is force-disabled', () => {
        const res = resolve({
            rows: {
                OBLIGATIONS: { enabled: true, adminOverride: 'FORCE_DISABLE' },
                INVOICING: { enabled: true },
                'INVOICING.CATALOG': { enabled: true },
                PROJECTS_TASKS: { enabled: true },
                'PROJECTS_TASKS.EXPENSE_CLAIMS': { enabled: true },
            },
        });
        expect(res.OBLIGATIONS).toMatchObject({
            enabled: false,
            canToggle: false,
            reason: 'ADMIN_FORCE_DISABLED',
        });
        expect(res.INVOICING).toMatchObject({
            enabled: false,
            canToggle: false,
            reason: 'DEPENDENCY_DISABLED',
        });
        expect(res['INVOICING.CATALOG']).toMatchObject({
            enabled: false,
            reason: 'PARENT_DISABLED',
        });
        expect(res['PROJECTS_TASKS.EXPENSE_CLAIMS']).toMatchObject({
            enabled: false,
            canToggle: false,
            reason: 'DEPENDENCY_DISABLED',
        });
        expect(res.PROJECTS_TASKS.enabled).toBe(true);
    });

    it('cascades ROLLED_BACK OBLIGATIONS to INVOICING for regular users, but lets opted-in superadmins preview both', () => {
        const rows = {
            OBLIGATIONS: { enabled: true, source: 'ADMIN_PREVIEW_TOGGLE' as const },
            INVOICING: { enabled: true },
            'INVOICING.CATALOG': { enabled: true },
        };
        const plat = { OBLIGATIONS: { lifecycle: 'ROLLED_BACK' as const } };

        const regular = resolve({ actor: REGULAR, platform: plat, rows });
        expect(regular.OBLIGATIONS).toMatchObject({ enabled: false, reason: 'PLATFORM_ROLLED_BACK' });
        expect(regular.INVOICING).toMatchObject({
            enabled: false,
            canToggle: false,
            reason: 'DEPENDENCY_DISABLED',
        });
        expect(regular['INVOICING.CATALOG']).toMatchObject({
            enabled: false,
            reason: 'PARENT_DISABLED',
        });

        const admin = resolve({ actor: SUPER, platform: plat, rows });
        expect(admin.OBLIGATIONS).toMatchObject({ enabled: true, isAdminPreview: true });
        expect(admin.INVOICING.enabled).toBe(true);
        expect(admin['INVOICING.CATALOG'].enabled).toBe(true);
    });

    it('preserves PLAN_REQUIRED and canToggle when OBLIGATIONS is merely WORKSPACE_DISABLED', () => {
        // OBLIGATIONS made selectable (not a locked default) so it can be off.
        const selectable = { defaultBusiness: false, defaultPersonal: false };
        const res = resolve({
            platform: { INVOICING: { minPlan: 'GROWTH' }, OBLIGATIONS: selectable },
            rows: { OBLIGATIONS: { enabled: false }, INVOICING: { enabled: false } },
            ownerPlan: 'FREE',
            planLimitsEnforced: true,
        });
        expect(res.INVOICING).toMatchObject({
            enabled: false,
            reason: 'PLAN_REQUIRED',
        });

        const toggleable = resolve({
            platform: { OBLIGATIONS: selectable },
            rows: { OBLIGATIONS: { enabled: false }, INVOICING: { enabled: false } },
        });
        expect(toggleable.INVOICING).toMatchObject({
            enabled: false,
            canToggle: true,
            reason: 'WORKSPACE_DISABLED',
        });
    });
});

describe('default = locked ON', () => {
    it('locks the published top-level defaults on, whatever is saved, for both types', () => {
        for (const type of ['PERSONAL', 'BUSINESS'] as const) {
            for (const actor of [REGULAR, SUPER]) {
                const out = resolve({ type, actor, rows: { OBLIGATIONS: { enabled: false }, TARGETS: { enabled: false }, GOALS: { enabled: false } } });
                for (const key of ['OBLIGATIONS', 'TARGETS', 'GOALS'] as const) {
                    expect(out[key]).toMatchObject({
                        enabled: true,
                        canToggle: false,
                        defaultLocked: true,
                        workspaceEnabled: false,
                    });
                    expect(out[key].reason).toBeUndefined();
                }
                expect(out.CASHBOOKS).toMatchObject({ enabled: true, canToggle: false, defaultLocked: false });
            }
        }
    });

    it('still applies the plan gate to a locked default', () => {
        const out = resolve({
            platform: { TARGETS: { minPlan: 'GROWTH' } },
            ownerPlan: 'FREE',
            planLimitsEnforced: true,
        });
        expect(out.TARGETS).toMatchObject({ enabled: false, reason: 'PLAN_REQUIRED', defaultLocked: false });
    });

    it('yields to FORCE_DISABLE, superadmins included', () => {
        for (const actor of [REGULAR, SUPER]) {
            const out = resolve({ actor, rows: { TARGETS: { adminOverride: 'FORCE_DISABLE' } } });
            expect(out.TARGETS).toMatchObject({ enabled: false, reason: 'ADMIN_FORCE_DISABLED', defaultLocked: false });
        }
    });

    it('follows the platform default live, and only while published', () => {
        expect(resolve({ platform: { HOUSING: { defaultBusiness: true } } }).HOUSING)
            .toMatchObject({ enabled: true, defaultLocked: true });
        expect(resolve({ type: 'PERSONAL', platform: { HOUSING: { defaultBusiness: true } } }).HOUSING)
            .toMatchObject({ enabled: false, defaultLocked: false });
        expect(resolve({ platform: { OBLIGATIONS: { defaultBusiness: false } }, rows: { OBLIGATIONS: { enabled: false } } }).OBLIGATIONS)
            .toMatchObject({ enabled: false, canToggle: true, defaultLocked: false });
        const rolledBack = resolve({ platform: { TARGETS: { lifecycle: 'ROLLED_BACK' } } });
        expect(rolledBack.TARGETS).toMatchObject({ enabled: false, reason: 'PLATFORM_ROLLED_BACK', defaultLocked: false });
    });

    it('never locks a sub-feature, and never lets a workspace switch one', () => {
        const out = resolve({ rows: { INVENTORY: {}, TICKETING: {} }, actor: SUPER });
        for (const key of ['CASHBOOKS.RECEIPTS', 'INVENTORY.STOCK_TRANSFERS', 'TICKETING.MEMBERSHIPS'] as const) {
            expect(out[key]).toMatchObject({ enabled: true, canToggle: false, defaultLocked: false });
        }
    });
});

describe('promoted modules', () => {
    it('Item rentals and Expense claims go DEPENDENCY_DISABLED, not PARENT_DISABLED, without what they require', () => {
        const out = resolve({
            rows: {
                INVENTORY: { enabled: false },
                'INVENTORY.ITEM_RENTALS': { enabled: true },
                PROJECTS_TASKS: { enabled: false },
                'PROJECTS_TASKS.EXPENSE_CLAIMS': { enabled: true },
            },
        });
        expect(out['INVENTORY.ITEM_RENTALS']).toMatchObject({ parentKey: null, enabled: false, reason: 'DEPENDENCY_DISABLED', canToggle: true });
        expect(out['PROJECTS_TASKS.EXPENSE_CLAIMS']).toMatchObject({ parentKey: null, enabled: false, reason: 'DEPENDENCY_DISABLED' });
    });

    it('are their own toggles once what they require is on', () => {
        const out = resolve({ rows: { INVENTORY: {}, 'INVENTORY.ITEM_RENTALS': { enabled: false } } });
        expect(out['INVENTORY.ITEM_RENTALS']).toMatchObject({ enabled: false, reason: 'WORKSPACE_DISABLED', canToggle: true });
    });
});

describe('preview inherited from a parent or dependency (previewVia)', () => {
    const rolledBackObligations = { OBLIGATIONS: { lifecycle: 'ROLLED_BACK' as const } };
    const rows = {
        OBLIGATIONS: { enabled: true, source: 'ADMIN_PREVIEW_TOGGLE' as const },
        INVOICING: { enabled: true },
        'INVOICING.CATALOG': { enabled: true },
    };

    it('names the previewed dependency on a live feature that relies on it', () => {
        const admin = resolve({ actor: SUPER, platform: rolledBackObligations, rows });
        expect(admin.OBLIGATIONS).toMatchObject({ isAdminPreview: true, previewVia: null });
        expect(admin.INVOICING).toMatchObject({ enabled: true, isAdminPreview: false, previewVia: 'OBLIGATIONS' });
        // Through Invoicing, its catalog relies on the same preview.
        expect(admin['INVOICING.CATALOG']).toMatchObject({ enabled: true, previewVia: 'OBLIGATIONS' });
        expect(admin['OBLIGATIONS.PEER_LINKS']).toMatchObject({ enabled: true, previewVia: 'OBLIGATIONS' });
    });

    it('names a previewed parent on its sub-features', () => {
        const admin = resolve({
            actor: SUPER,
            platform: { TICKETING: { lifecycle: 'HIDDEN' } },
            rows: { TICKETING: { enabled: true }, 'TICKETING.MEMBERSHIPS': { enabled: true } },
        });
        expect(admin['TICKETING.MEMBERSHIPS']).toMatchObject({ enabled: true, previewVia: 'TICKETING' });
    });

    it('is null for regular users, for a feature in its own preview, and when nothing is previewed', () => {
        const regular = resolve({ platform: rolledBackObligations, rows });
        expect(regular.INVOICING).toMatchObject({ enabled: false, previewVia: null });
        const own = resolve({ actor: SUPER, platform: { INVOICING: { lifecycle: 'BETA' } }, rows: { INVOICING: {} } });
        expect(own.INVOICING).toMatchObject({ isAdminPreview: true, previewVia: null });
        const live = resolve({ actor: SUPER, rows: { INVOICING: {} } });
        expect(live.INVOICING.previewVia).toBeNull();
    });
});

describe('helpers', () => {
    it('orders plans', () => {
        expect(planMeetsMinimum('FREE', 'FREE')).toBe(true);
        expect(planMeetsMinimum('STARTER', 'GROWTH')).toBe(false);
        expect(planMeetsMinimum('ENTERPRISE', 'GROWTH')).toBe(true);
    });

    it('knows whether any feature is plan-gated', () => {
        expect(anyPlanGated(platform().values())).toBe(false);
        expect(anyPlanGated(platform({ HOUSING: { minPlan: 'STARTER' } }).values())).toBe(true);
    });

    it('caches for the TTL, and an invalidation beats a load that started before it', () => {
        let now = 1_000;
        const cache = new TtlCache<string>(30_000, () => now);
        expect(cache.get()).toBeUndefined();
        cache.set('a');
        now += 29_999;
        expect(cache.get()).toBe('a');
        now += 1;
        expect(cache.get()).toBeUndefined();

        const generation = cache.currentGeneration();
        cache.invalidate();
        cache.set('stale', generation);
        expect(cache.get()).toBeUndefined();
        cache.set('fresh', cache.currentGeneration());
        expect(cache.get()).toBe('fresh');
    });
});
