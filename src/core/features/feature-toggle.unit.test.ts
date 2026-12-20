import { describe, expect, it } from 'vitest';
import { FEATURE_CATALOG, type FeatureKeyId } from './feature-catalog';
import {
    type PlatformFeatureConfig,
    type WorkspaceFeatureConfig,
    catalogPlatformConfig,
    resolveFeatureSet,
} from './feature-resolution';
import { type FeatureToggleContext, planFeatureToggle, planSetupSelection } from './feature-toggle';

function ctx(
    rows: Partial<Record<FeatureKeyId, Partial<WorkspaceFeatureConfig>>> = {},
    platformOverrides: Partial<Record<FeatureKeyId, Partial<PlatformFeatureConfig>>> = {},
    isSuperAdmin = false,
): FeatureToggleContext {
    const platform = new Map<string, PlatformFeatureConfig>(
        FEATURE_CATALOG.map((d) => [d.key, { ...catalogPlatformConfig(d.key), ...platformOverrides[d.key] }]),
    );
    const saved = new Map<string, WorkspaceFeatureConfig>(
        Object.entries(rows).map(([key, row]) => [
            key,
            { featureKey: key, enabled: true, source: 'USER_TOGGLE', adminOverride: 'NONE', ...row },
        ]),
    );
    const actor = { userId: 'u', isSuperAdmin };
    return {
        workspaceType: 'BUSINESS',
        platform,
        rows: saved,
        isSuperAdmin,
        resolved: resolveFeatureSet({
            workspaceType: 'BUSINESS',
            platformFeatures: platform,
            workspaceFeatures: saved,
            ownerPlan: 'FREE',
            planLimitsEnforced: false,
            actor,
        }),
    };
}

const codeOf = (fn: () => unknown) => {
    try {
        fn();
    } catch (e) {
        return (e as { code?: string; details?: unknown }).code;
    }
    return undefined;
};

describe('planFeatureToggle', () => {
    it('turns a module on', () => {
        const writes = planFeatureToggle(ctx(), [{ featureKey: 'INVENTORY', enabled: true }]);
        expect(writes).toEqual([expect.objectContaining({ key: 'INVENTORY', enabled: true, cascaded: false })]);
    });

    it('refuses core features and unknown keys', () => {
        expect(codeOf(() => planFeatureToggle(ctx(), [{ featureKey: 'CASHBOOKS', enabled: false }])))
            .toBe('FEATURE_CORE_LOCKED');
        expect(codeOf(() => planFeatureToggle(ctx(), [{ featureKey: 'NOPE', enabled: true }])))
            .toBe('UNKNOWN_FEATURE');
    });

    it('refuses the same key twice', () => {
        expect(codeOf(() => planFeatureToggle(ctx(), [
            { featureKey: 'TARGETS', enabled: false },
            { featureKey: 'TARGETS', enabled: true },
        ]))).toBe('DUPLICATE_FEATURE_CHANGE');
    });

    it('refuses to strand live dependents unless asked to cascade', () => {
        const c = ctx({ INVENTORY: {}, 'INVENTORY.ITEM_RENTALS': {} });
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }])))
            .toBe('FEATURE_HAS_ACTIVE_DEPENDENTS');
        const writes = planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }], { cascadeDependents: true });
        expect(writes).toEqual(expect.arrayContaining([
            expect.objectContaining({ key: 'INVENTORY.ITEM_RENTALS', enabled: false, cascaded: true }),
        ]));
    });

    it('refuses turning a feature on without what it requires', () => {
        const c = ctx({ OBLIGATIONS: { enabled: false }, INVOICING: { enabled: false } });
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'INVOICING', enabled: true }])))
            .toBe('FEATURE_DEPENDENCY_VIOLATION');
    });

    it('a platform FORCE_DISABLE cannot be switched back on by the workspace', () => {
        const c = ctx({ TICKETING: { enabled: false, adminOverride: 'FORCE_DISABLE' } });
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'TICKETING', enabled: true }])))
            .toBe('FEATURE_ADMIN_DISABLED');
    });

    it('an unpublished feature is refused, except as a superadmin preview', () => {
        const hidden = { INVENTORY: { lifecycle: 'HIDDEN' as const } };
        expect(codeOf(() => planFeatureToggle(ctx({}, hidden), [{ featureKey: 'INVENTORY', enabled: true }])))
            .toBe('FEATURE_NOT_PUBLISHED');
        const writes = planFeatureToggle(ctx({}, hidden, true), [{ featureKey: 'INVENTORY', enabled: true }]);
        expect(writes[0]).toMatchObject({ key: 'INVENTORY', enabled: true, source: 'ADMIN_PREVIEW_TOGGLE' });
    });
});

describe('admin FORCE_ENABLE and beta pilots', () => {
    it('refuses to switch off what a published admin-enabled feature requires, even cascading', () => {
        const c = ctx({ OBLIGATIONS: {}, INVOICING: { adminOverride: 'FORCE_ENABLE' } });
        for (const cascadeDependents of [true, false]) {
            expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'OBLIGATIONS', enabled: false }], { cascadeDependents })))
                .toBe('FEATURE_ADMIN_ENABLED');
        }
    });

    it('refuses to switch off the parent of a published admin-enabled sub-feature', () => {
        const c = ctx({ INVENTORY: {}, 'INVENTORY.ITEM_RENTALS': { adminOverride: 'FORCE_ENABLE' } });
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }], { cascadeDependents: true })))
            .toBe('FEATURE_ADMIN_ENABLED');
    });

    it('counts a published admin-enabled feature as on even when its saved toggle is off', () => {
        const c = ctx({ OBLIGATIONS: {}, INVOICING: { enabled: false, adminOverride: 'FORCE_ENABLE' } });
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'OBLIGATIONS', enabled: false }], { cascadeDependents: true })))
            .toBe('FEATURE_ADMIN_ENABLED');
    });

    it('cascades a beta pilot dependent off with its parent', () => {
        const c = ctx(
            { INVENTORY: {}, 'INVENTORY.ITEM_RENTALS': { adminOverride: 'FORCE_ENABLE' } },
            { 'INVENTORY.ITEM_RENTALS': { lifecycle: 'BETA' } },
        );
        const writes = planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }], { cascadeDependents: true });
        expect(writes).toEqual(expect.arrayContaining([
            expect.objectContaining({ key: 'INVENTORY', enabled: false }),
            expect.objectContaining({ key: 'INVENTORY.ITEM_RENTALS', enabled: false, cascaded: true }),
        ]));
    });

    it('lets a beta pilot workspace opt out, cascading what requires it', () => {
        const c = ctx(
            { OBLIGATIONS: { adminOverride: 'FORCE_ENABLE' }, INVOICING: {} },
            { OBLIGATIONS: { lifecycle: 'BETA' } },
        );
        const writes = planFeatureToggle(c, [{ featureKey: 'OBLIGATIONS', enabled: false }], { cascadeDependents: true });
        expect(writes).toEqual(expect.arrayContaining([
            expect.objectContaining({ key: 'OBLIGATIONS', enabled: false, cascaded: false }),
            expect.objectContaining({ key: 'INVOICING', enabled: false, cascaded: true }),
        ]));
    });

    it('does not count an opted-out beta pilot as on', () => {
        // Pilot saved OFF: nothing requiring it is active, so turning on a
        // dependent still needs the pilot switched back on.
        const c = ctx(
            { OBLIGATIONS: { enabled: false, adminOverride: 'FORCE_ENABLE' }, INVOICING: { enabled: false } },
            { OBLIGATIONS: { lifecycle: 'BETA' } },
        );
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'INVOICING', enabled: true }])))
            .toBe('FEATURE_DEPENDENCY_VIOLATION');
    });
});

describe('planSetupSelection', () => {
    it('saves every eligible feature, selected ones on and the rest off', () => {
        const writes = planSetupSelection(ctx(), ['OBLIGATIONS', 'INVENTORY']);
        const by = new Map(writes.map((w) => [w.key, w]));
        expect(by.get('INVENTORY')).toMatchObject({ enabled: true, source: 'SETUP_WIZARD' });
        expect(by.get('TARGETS')).toMatchObject({ enabled: false });
        expect(by.get('CASHBOOKS')).toMatchObject({ enabled: true });
        expect(by.get('WORKFORCE_HR')).toMatchObject({ enabled: false });
    });

    it('refuses a selection missing a requirement', () => {
        expect(codeOf(() => planSetupSelection(ctx(), ['INVOICING']))).toBe('FEATURE_DEPENDENCY_VIOLATION');
    });
});
