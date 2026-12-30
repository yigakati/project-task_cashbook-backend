import { describe, expect, it } from 'vitest';
import { FEATURE_CATALOG, type FeatureKeyId, type WorkspaceTypeId } from './feature-catalog';
import {
    type PlatformFeatureConfig,
    type WorkspaceFeatureConfig,
    catalogPlatformConfig,
    resolveFeatureSet,
} from './feature-resolution';
import {
    type FeatureToggleContext,
    type PlannedFeatureWrite,
    planFeatureToggle,
    planSetupSelection,
} from './feature-toggle';

type Rows = Partial<Record<FeatureKeyId, Partial<WorkspaceFeatureConfig>>>;
type Platform = Partial<Record<FeatureKeyId, Partial<PlatformFeatureConfig>>>;

function ctx(
    rows: Rows = {},
    platformOverrides: Platform = {},
    isSuperAdmin = false,
    workspaceType: WorkspaceTypeId = 'BUSINESS',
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
        workspaceType,
        platform,
        rows: saved,
        isSuperAdmin,
        resolved: resolveFeatureSet({
            workspaceType,
            platformFeatures: platform,
            workspaceFeatures: saved,
            ownerPlan: 'FREE',
            planLimitsEnforced: false,
            actor,
        }),
    };
}

/** Apply planned writes to saved rows (what the service does), keeping overrides. */
function applyWrites(rows: Rows, writes: readonly PlannedFeatureWrite[]): Rows {
    const next: Rows = { ...rows };
    for (const w of writes) next[w.key] = { ...next[w.key], enabled: w.enabled, source: w.source };
    return next;
}

const errorOf = (fn: () => unknown) => {
    try {
        fn();
    } catch (e) {
        return e as { code?: string; message: string; statusCode?: number; details?: Record<string, unknown> };
    }
    return undefined;
};
const codeOf = (fn: () => unknown) => errorOf(fn)?.code;

/** OBLIGATIONS made selectable again, as a platform admin could. */
const OBLIGATIONS_SELECTABLE: Platform = { OBLIGATIONS: { defaultBusiness: false, defaultPersonal: false } };

const SUB_FEATURES: FeatureKeyId[] = [
    'CASHBOOKS.SHARED_ENTRIES',
    'CASHBOOKS.RECEIPTS',
    'OBLIGATIONS.PEER_LINKS',
    'INVOICING.CATALOG',
    'INVENTORY.STOCK_TRANSFERS',
    'TIME_ATTENDANCE.LEAVE_OVERTIME',
    'TICKETING.MEMBERSHIPS',
];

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
            { featureKey: 'INVENTORY', enabled: true },
            { featureKey: 'INVENTORY', enabled: false },
        ]))).toBe('DUPLICATE_FEATURE_CHANGE');
    });

    it('refuses to strand a live top-level dependent unless asked to cascade', () => {
        // Item rentals is its own module now, still requiring Inventory.
        const c = ctx({ INVENTORY: {}, 'INVENTORY.ITEM_RENTALS': {} });
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }])))
            .toBe('FEATURE_HAS_ACTIVE_DEPENDENTS');
        const writes = planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }], { cascadeDependents: true });
        expect(writes).toEqual(expect.arrayContaining([
            expect.objectContaining({ key: 'INVENTORY.ITEM_RENTALS', enabled: false, cascaded: true }),
        ]));
        // The internal sub-feature is never rewritten.
        expect(writes.map((w) => w.key)).not.toContain('INVENTORY.STOCK_TRANSFERS');
    });

    it('refuses turning a module on without what it requires', () => {
        const c = ctx({ PROJECTS_TASKS: { enabled: false } });
        const err = errorOf(() => planFeatureToggle(c, [{ featureKey: 'PROJECTS_TASKS.EXPENSE_CLAIMS', enabled: true }]));
        expect(err?.code).toBe('FEATURE_DEPENDENCY_VIOLATION');
        expect(err?.details).toMatchObject({ missing: ['PROJECTS_TASKS'] });
        // Together in one change is fine.
        expect(planFeatureToggle(c, [
            { featureKey: 'PROJECTS_TASKS', enabled: true },
            { featureKey: 'PROJECTS_TASKS.EXPENSE_CLAIMS', enabled: true },
        ])).toHaveLength(2);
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

describe('a requirement only InChange can turn on', () => {
    it('explains a force-disabled requirement instead of asking to turn it on', () => {
        const c = ctx({ OBLIGATIONS: { adminOverride: 'FORCE_DISABLE' }, INVOICING: { enabled: false } });
        const err = errorOf(() => planFeatureToggle(c, [{ featureKey: 'INVOICING', enabled: true }]));
        expect(err).toMatchObject({ code: 'FEATURE_DEPENDENCY_UNAVAILABLE', statusCode: 403 });
        expect(err?.message).toBe(
            'Invoicing cannot be turned on because Receivables & payables has been turned off for this workspace by InChange.',
        );
        expect(err?.details).toMatchObject({ dependency: 'OBLIGATIONS', reason: 'ADMIN_FORCE_DISABLED' });
        expect(err?.message).not.toMatch(/same change/);
    });

    it('explains a rolled-back requirement the workspace has off', () => {
        const c = ctx(
            { OBLIGATIONS: { enabled: false }, INVOICING: { enabled: false } },
            { OBLIGATIONS: { lifecycle: 'ROLLED_BACK' } },
        );
        const err = errorOf(() => planFeatureToggle(c, [{ featureKey: 'INVOICING', enabled: true }]));
        expect(err?.code).toBe('FEATURE_DEPENDENCY_UNAVAILABLE');
        expect(err?.message).toMatch(/Receivables & payables is temporarily unavailable/);
    });

    it('saves a dependent of a rolled-back requirement still saved on (offline until it is back)', () => {
        const c = ctx({ INVOICING: { enabled: false } }, { OBLIGATIONS: { lifecycle: 'ROLLED_BACK' } });
        expect(planFeatureToggle(c, [{ featureKey: 'INVOICING', enabled: true }]))
            .toEqual([expect.objectContaining({ key: 'INVOICING', enabled: true })]);
    });

    it('keeps the ordinary message when the workspace can turn the requirement on itself', () => {
        const c = ctx({ OBLIGATIONS: { enabled: false }, INVOICING: { enabled: false } }, OBLIGATIONS_SELECTABLE);
        const err = errorOf(() => planFeatureToggle(c, [{ featureKey: 'INVOICING', enabled: true }]));
        expect(err?.code).toBe('FEATURE_DEPENDENCY_VIOLATION');
        expect(err?.message).toMatch(/Turn it on in the same change/);
    });
});

describe('sub-features are managed by InChange only', () => {
    it.each(SUB_FEATURES)('refuses a workspace switch of %s, on or off, superadmins included', (key) => {
        for (const superAdmin of [false, true]) {
            for (const enabled of [true, false]) {
                const err = errorOf(() => planFeatureToggle(ctx({}, {}, superAdmin), [{ featureKey: key, enabled }]));
                expect(err).toMatchObject({ code: 'SUB_FEATURE_ADMIN_ONLY', statusCode: 403 });
                expect(err?.message).toBe('Sub-features are managed by InChange platform administration.');
            }
        }
    });

    it('resolves every sub-feature with no workspace switch', () => {
        for (const superAdmin of [false, true]) {
            const { resolved } = ctx({ INVENTORY: {}, TICKETING: {}, TIME_ATTENDANCE: {}, INVOICING: {} }, {}, superAdmin);
            for (const key of SUB_FEATURES) expect(resolved[key].canToggle).toBe(false);
        }
    });

    it('lets the workspace switch the promoted modules itself', () => {
        const { resolved } = ctx({ INVENTORY: {}, PROJECTS_TASKS: {} });
        expect(resolved['INVENTORY.ITEM_RENTALS']).toMatchObject({ parentKey: null, canToggle: true });
        expect(resolved['PROJECTS_TASKS.EXPENSE_CLAIMS']).toMatchObject({ parentKey: null, canToggle: true });
        expect(planFeatureToggle(ctx({ INVENTORY: {} }), [{ featureKey: 'INVENTORY.ITEM_RENTALS', enabled: true }]))
            .toEqual([expect.objectContaining({ key: 'INVENTORY.ITEM_RENTALS', enabled: true })]);
    });
});

describe('turning a parent off keeps its sub-features as they were', () => {
    it('INVENTORY off → on restores Stock transfers ON and a force-disabled one OFF', () => {
        for (const stockOverride of ['NONE', 'FORCE_DISABLE'] as const) {
            let rows: Rows = {
                INVENTORY: { enabled: true },
                'INVENTORY.STOCK_TRANSFERS': { enabled: true, adminOverride: stockOverride },
            };
            const before = ctx(rows).resolved['INVENTORY.STOCK_TRANSFERS'].enabled;
            expect(before).toBe(stockOverride === 'NONE');

            // Off: no confirmation needed, and only the parent's row is written.
            const off = planFeatureToggle(ctx(rows), [{ featureKey: 'INVENTORY', enabled: false }]);
            expect(off).toEqual([expect.objectContaining({ key: 'INVENTORY', enabled: false, cascaded: false })]);
            rows = applyWrites(rows, off);
            expect(ctx(rows).resolved['INVENTORY.STOCK_TRANSFERS']).toMatchObject({
                enabled: false,
                reason: 'PARENT_DISABLED',
                workspaceEnabled: true,
                adminOverride: stockOverride,
            });

            // Back on: exactly the state it had.
            rows = applyWrites(rows, planFeatureToggle(ctx(rows), [{ featureKey: 'INVENTORY', enabled: true }]));
            expect(ctx(rows).resolved['INVENTORY.STOCK_TRANSFERS'].enabled).toBe(before);
        }
    });

    it('a cascade through a dependency leaves the dependent\'s own sub-features alone', () => {
        let rows: Rows = {
            OBLIGATIONS: {},
            INVOICING: {},
            'INVOICING.CATALOG': { enabled: true },
            'OBLIGATIONS.PEER_LINKS': { enabled: false, adminOverride: 'FORCE_DISABLE' },
        };
        const c = ctx(rows, OBLIGATIONS_SELECTABLE);
        const err = errorOf(() => planFeatureToggle(c, [{ featureKey: 'OBLIGATIONS', enabled: false }]));
        expect(err?.code).toBe('FEATURE_HAS_ACTIVE_DEPENDENTS');
        // Only the top-level dependent is listed, not sub-features.
        expect(err?.details).toEqual({ dependents: ['INVOICING'] });

        const writes = planFeatureToggle(c, [{ featureKey: 'OBLIGATIONS', enabled: false }], { cascadeDependents: true });
        expect(writes.map((w) => w.key).sort()).toEqual(['INVOICING', 'OBLIGATIONS']);
        rows = applyWrites(rows, writes);
        expect(rows['INVOICING.CATALOG']).toMatchObject({ enabled: true });

        rows = applyWrites(rows, planFeatureToggle(ctx(rows, OBLIGATIONS_SELECTABLE), [
            { featureKey: 'OBLIGATIONS', enabled: true },
            { featureKey: 'INVOICING', enabled: true },
        ]));
        const after = ctx(rows, OBLIGATIONS_SELECTABLE).resolved;
        expect(after['INVOICING.CATALOG'].enabled).toBe(true);
        expect(after['OBLIGATIONS.PEER_LINKS']).toMatchObject({ enabled: false, reason: 'ADMIN_FORCE_DISABLED' });
    });

    it('still refuses to switch off the parent of a published admin-enabled sub-feature', () => {
        const c = ctx({ INVENTORY: {}, 'INVENTORY.STOCK_TRANSFERS': { adminOverride: 'FORCE_ENABLE' } });
        for (const cascadeDependents of [true, false]) {
            expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }], { cascadeDependents })))
                .toBe('FEATURE_ADMIN_ENABLED');
        }
    });
});

describe('default = locked ON', () => {
    it.each(['OBLIGATIONS', 'TARGETS', 'GOALS'] as const)('%s is included and cannot be switched off', (key) => {
        for (const type of ['PERSONAL', 'BUSINESS'] as const) {
            // Saved OFF (an older workspace) still resolves ON.
            const c = ctx({ [key]: { enabled: false } }, {}, false, type);
            expect(c.resolved[key]).toMatchObject({ enabled: true, canToggle: false, defaultLocked: true });
            const err = errorOf(() => planFeatureToggle(c, [{ featureKey: key, enabled: false }]));
            expect(err).toMatchObject({ code: 'FEATURE_DEFAULT_LOCKED', statusCode: 403 });
            expect(err?.message).toMatch(
                new RegExp(`included by default for ${type.toLowerCase()} workspaces and cannot be turned off`),
            );
        }
    });

    it('a superadmin is held to it too', () => {
        expect(codeOf(() => planFeatureToggle(ctx({}, {}, true), [{ featureKey: 'TARGETS', enabled: false }])))
            .toBe('FEATURE_DEFAULT_LOCKED');
    });

    it('Invoicing and Accounting are selectable for business workspaces', () => {
        const { resolved } = ctx();
        for (const key of ['INVOICING', 'ACCOUNTING'] as const) {
            expect(resolved[key]).toMatchObject({ enabled: false, canToggle: true, defaultLocked: false });
        }
        // An existing business that has them saved ON keeps them, and may switch them off.
        const kept = ctx({ INVOICING: {}, ACCOUNTING: {} });
        expect(kept.resolved.INVOICING.enabled).toBe(true);
        expect(planFeatureToggle(kept, [{ featureKey: 'ACCOUNTING', enabled: false }]))
            .toEqual([expect.objectContaining({ key: 'ACCOUNTING', enabled: false })]);
    });

    it('a platform default flip locks or unlocks a module live', () => {
        const locked = ctx({ INVENTORY: { enabled: false } }, { INVENTORY: { defaultBusiness: true } });
        expect(locked.resolved.INVENTORY).toMatchObject({ enabled: true, defaultLocked: true, canToggle: false });
        const unlocked = ctx({ TARGETS: { enabled: false } }, { TARGETS: { defaultBusiness: false } });
        expect(unlocked.resolved.TARGETS).toMatchObject({ enabled: false, defaultLocked: false, canToggle: true });
        expect(planFeatureToggle(unlocked, [{ featureKey: 'TARGETS', enabled: true }])).toHaveLength(1);
    });

    it('a platform FORCE_DISABLE still takes a default module away from one workspace', () => {
        const c = ctx({ OBLIGATIONS: { adminOverride: 'FORCE_DISABLE' } });
        expect(c.resolved.OBLIGATIONS).toMatchObject({ enabled: false, reason: 'ADMIN_FORCE_DISABLED', defaultLocked: false });
        expect(c.resolved.INVOICING.enabled).toBe(false);
    });

    it('only a published top-level module locks', () => {
        const beta = ctx({ TARGETS: { enabled: false } }, { TARGETS: { lifecycle: 'BETA' } });
        expect(beta.resolved.TARGETS.defaultLocked).toBe(false);
        const { resolved } = ctx({ INVENTORY: {} });
        expect(resolved['INVENTORY.STOCK_TRANSFERS'].defaultLocked).toBe(false);
    });

    it('refuses to switch off what a default-locked module requires', () => {
        const c = ctx(
            { INVENTORY: {}, 'INVENTORY.ITEM_RENTALS': { enabled: false } },
            { 'INVENTORY.ITEM_RENTALS': { defaultBusiness: true } },
        );
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'INVENTORY', enabled: false }], { cascadeDependents: true })))
            .toBe('FEATURE_DEFAULT_LOCKED');
    });
});

describe('admin FORCE_ENABLE and beta pilots', () => {
    it('refuses to switch off what a published admin-enabled feature requires, even cascading', () => {
        const c = ctx({ OBLIGATIONS: {}, INVOICING: { adminOverride: 'FORCE_ENABLE' } }, OBLIGATIONS_SELECTABLE);
        for (const cascadeDependents of [true, false]) {
            expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'OBLIGATIONS', enabled: false }], { cascadeDependents })))
                .toBe('FEATURE_ADMIN_ENABLED');
        }
    });

    it('counts a published admin-enabled feature as on even when its saved toggle is off', () => {
        const c = ctx(
            { OBLIGATIONS: {}, INVOICING: { enabled: false, adminOverride: 'FORCE_ENABLE' } },
            OBLIGATIONS_SELECTABLE,
        );
        expect(codeOf(() => planFeatureToggle(c, [{ featureKey: 'OBLIGATIONS', enabled: false }], { cascadeDependents: true })))
            .toBe('FEATURE_ADMIN_ENABLED');
    });

    it('cascades a beta pilot dependent off with what it requires', () => {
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
    const plan = (selected: string[], platform: Platform = {}) =>
        new Map(planSetupSelection(ctx({}, platform), selected).map((w) => [w.key, w]));

    it('saves every eligible feature: defaults locked on, selected modules on, the rest off', () => {
        const by = plan(['INVENTORY']);
        expect(by.get('CASHBOOKS')).toMatchObject({ enabled: true });
        expect(by.get('OBLIGATIONS')).toMatchObject({ enabled: true, source: 'DEFAULT' });
        expect(by.get('TARGETS')).toMatchObject({ enabled: true, source: 'DEFAULT' });
        expect(by.get('INVENTORY')).toMatchObject({ enabled: true, source: 'SETUP_WIZARD' });
        for (const key of ['INVOICING', 'ACCOUNTING', 'INVENTORY.ITEM_RENTALS', 'HOUSING', 'TICKETING', 'WORKFORCE_HR']) {
            expect(by.get(key as FeatureKeyId)).toMatchObject({ enabled: false, source: 'SETUP_WIZARD' });
        }
    });

    it('turns on every sub-feature of a selected module, and keeps the others dormant-on', () => {
        const by = plan(['INVENTORY']);
        expect(by.get('INVENTORY.STOCK_TRANSFERS')).toMatchObject({ enabled: true, source: 'DEFAULT' });
        expect(by.get('CASHBOOKS.SHARED_ENTRIES')).toMatchObject({ enabled: true });
        expect(by.get('CASHBOOKS.RECEIPTS')).toMatchObject({ enabled: true });
        // Invoicing not selected: its catalog waits, on, for the day it is.
        expect(by.get('INVOICING.CATALOG')).toMatchObject({ enabled: true, source: 'DEFAULT' });
        expect(by.get('TICKETING.MEMBERSHIPS')).toMatchObject({ enabled: true });
    });

    it('starts a sub-feature from its platform default', () => {
        const by = plan(['INVENTORY'], { 'INVENTORY.STOCK_TRANSFERS': { defaultBusiness: false } });
        expect(by.get('INVENTORY.STOCK_TRANSFERS')).toMatchObject({ enabled: false });
    });

    it('ignores named sub-features (older clients), with or without their parent', () => {
        const withParent = plan(['INVOICING', 'INVOICING.CATALOG']);
        expect(withParent.get('INVOICING')).toMatchObject({ enabled: true });
        expect(withParent.get('INVOICING.CATALOG')).toMatchObject({ enabled: true, source: 'DEFAULT' });
        const alone = plan(['INVENTORY.STOCK_TRANSFERS']);
        expect(alone.get('INVENTORY')).toMatchObject({ enabled: false });
    });

    it('cannot leave out a default module, and naming one is harmless', () => {
        expect(plan([]).get('OBLIGATIONS')).toMatchObject({ enabled: true });
        expect(plan(['OBLIGATIONS', 'TARGETS']).get('TARGETS')).toMatchObject({ enabled: true });
    });

    it('needs requirements selected for the promoted modules', () => {
        expect(codeOf(() => planSetupSelection(ctx(), ['INVENTORY.ITEM_RENTALS']))).toBe('FEATURE_DEPENDENCY_VIOLATION');
        expect(plan(['INVENTORY', 'INVENTORY.ITEM_RENTALS']).get('INVENTORY.ITEM_RENTALS')).toMatchObject({ enabled: true });
        expect(codeOf(() => planSetupSelection(ctx(), ['PROJECTS_TASKS.EXPENSE_CLAIMS']))).toBe('FEATURE_DEPENDENCY_VIOLATION');
        // Receivables & payables is included by default, so Projects is all it needs.
        expect(plan(['PROJECTS_TASKS', 'PROJECTS_TASKS.EXPENSE_CLAIMS']).get('PROJECTS_TASKS.EXPENSE_CLAIMS'))
            .toMatchObject({ enabled: true });
    });

    it('lets Invoicing stand alone while Receivables & payables is a default, and not otherwise', () => {
        expect(plan(['INVOICING']).get('INVOICING')).toMatchObject({ enabled: true });
        expect(codeOf(() => planSetupSelection(ctx({}, OBLIGATIONS_SELECTABLE), ['INVOICING'])))
            .toBe('FEATURE_DEPENDENCY_VIOLATION');
    });
});
