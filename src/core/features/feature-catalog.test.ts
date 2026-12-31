import { describe, expect, it } from 'vitest';
import {
    FEATURE_CATALOG,
    FEATURE_KEYS,
    type FeatureKeyId,
    defaultEnabledFor,
    getChildFeatureKeys,
    getFeatureDefinition,
    getHardDependencies,
    getTransitiveDependencies,
    getTransitiveDependents,
    isEligibleForWorkspaceType,
    isSubFeature,
    isValidFeatureKey,
    validateFeatureSelection,
} from './feature-catalog';

const def = (k: FeatureKeyId) => getFeatureDefinition(k);
const onByDefault = (type: 'PERSONAL' | 'BUSINESS') =>
    FEATURE_CATALOG.filter(
        (d) => isEligibleForWorkspaceType(d, type) && defaultEnabledFor(d, type),
    ).map((d) => d.key);

describe('feature catalog shape', () => {
    it('defines exactly the 22 canonical keys, each once, in catalog order', () => {
        expect(FEATURE_CATALOG.map((d) => d.key)).toEqual([...FEATURE_KEYS]);
        expect(new Set(FEATURE_KEYS).size).toBe(22);
    });

    it('lists every parent before its children, and every dependency before its dependents', () => {
        const seen = new Set<string>();
        for (const d of FEATURE_CATALOG) {
            for (const dep of d.requires)
                expect(seen.has(dep), `${d.key} needs ${dep} first`).toBe(true);
            seen.add(d.key);
        }
    });

    it('names a sub-feature PARENT.SUB and includes its parent among its requirements', () => {
        for (const d of FEATURE_CATALOG) {
            if (d.parentKey) {
                expect(d.key.startsWith(`${d.parentKey}.`)).toBe(true);
                expect(d.requires).toContain(d.parentKey);
            }
        }
    });

    it('keeps exactly the 7 internal sub-features nested, defaulting ON wherever eligible', () => {
        const subs = FEATURE_CATALOG.filter((d) => isSubFeature(d.key));
        expect(subs.map((d) => [d.key, d.parentKey])).toEqual([
            ['CASHBOOKS.SHARED_ENTRIES', 'CASHBOOKS'],
            ['CASHBOOKS.RECEIPTS', 'CASHBOOKS'],
            ['OBLIGATIONS.PEER_LINKS', 'OBLIGATIONS'],
            ['INVOICING.CATALOG', 'INVOICING'],
            ['INVENTORY.STOCK_TRANSFERS', 'INVENTORY'],
            ['TIME_ATTENDANCE.LEAVE_OVERTIME', 'TIME_ATTENDANCE'],
            ['TICKETING.MEMBERSHIPS', 'TICKETING'],
        ]);
        for (const d of subs) {
            expect(d.defaultPersonal).toBe(d.allowPersonal);
            expect(d.defaultBusiness).toBe(d.allowBusiness);
        }
    });

    it('makes Item rentals and Expense claims top-level modules with stable keys', () => {
        expect(def('INVENTORY.ITEM_RENTALS')).toMatchObject({
            parentKey: null,
            requires: ['INVENTORY'],
            allowPersonal: true,
            allowBusiness: true,
            defaultPersonal: false,
            defaultBusiness: false,
        });
        expect(def('PROJECTS_TASKS.EXPENSE_CLAIMS')).toMatchObject({
            parentKey: null,
            requires: ['PROJECTS_TASKS', 'OBLIGATIONS'],
            allowPersonal: false,
            allowBusiness: true,
            defaultPersonal: false,
            defaultBusiness: false,
        });
        // Every other dotted key is a real sub-feature; no other key has a dot.
        for (const d of FEATURE_CATALOG) {
            if (!d.key.includes('.')) expect(d.parentKey).toBeNull();
        }
    });

    it('never lets a sub-feature be eligible where its parent is not', () => {
        for (const d of FEATURE_CATALOG) {
            if (!d.parentKey) continue;
            const p = def(d.parentKey);
            if (d.allowPersonal) expect(p.allowPersonal).toBe(true);
            if (d.allowBusiness) expect(p.allowBusiness).toBe(true);
        }
    });

    it('has CASHBOOKS as the only core-locked feature', () => {
        expect(
            FEATURE_CATALOG.filter((d) => d.activationMode === 'CORE_LOCKED').map((d) => d.key),
        ).toEqual(['CASHBOOKS']);
    });

    it('starts WORKFORCE_HR hidden and everything else published', () => {
        for (const d of FEATURE_CATALOG) {
            expect(d.initialLifecycle).toBe(d.key === 'WORKFORCE_HR' ? 'HIDDEN' : 'PUBLISHED');
        }
    });
});

describe('workspace-type defaults (doc §2.2)', () => {
    it('turns on the personal essentials for a personal workspace', () => {
        expect(onByDefault('PERSONAL')).toEqual([
            'CASHBOOKS',
            'CASHBOOKS.SHARED_ENTRIES',
            'CASHBOOKS.RECEIPTS',
            'OBLIGATIONS',
            'OBLIGATIONS.PEER_LINKS',
            'TARGETS',
            'GOALS',
            // Saved ON "with parent" — inert while the parent is off.
            'INVOICING.CATALOG',
            'INVENTORY.STOCK_TRANSFERS',
        ]);
    });

    it('includes the same top-level defaults for a business, with Invoicing and Accounting selectable', () => {
        const topLevel = (type: 'PERSONAL' | 'BUSINESS') =>
            onByDefault(type).filter((k) => !isSubFeature(k));
        expect(topLevel('BUSINESS')).toEqual(['CASHBOOKS', 'OBLIGATIONS', 'TARGETS', 'GOALS']);
        expect(topLevel('PERSONAL')).toEqual(['CASHBOOKS', 'OBLIGATIONS', 'TARGETS', 'GOALS']);
        for (const k of [
            'INVOICING',
            'ACCOUNTING',
            'INVENTORY',
            'INVENTORY.ITEM_RENTALS',
            'HOUSING',
            'PROJECTS_TASKS',
            'PROJECTS_TASKS.EXPENSE_CLAIMS',
            'TIME_ATTENDANCE',
            'TICKETING',
            'WORKFORCE_HR',
            'DEVELOPER_API',
        ] as const) {
            expect(def(k)).toMatchObject({ defaultPersonal: false, defaultBusiness: false });
        }
    });

    it('leaves inventory, housing and projects off for both types', () => {
        for (const k of ['INVENTORY', 'HOUSING', 'PROJECTS_TASKS'] as const) {
            expect(def(k).defaultPersonal).toBe(false);
            expect(def(k).defaultBusiness).toBe(false);
        }
    });

    it('keeps item rentals and expense claims opt-in', () => {
        for (const k of ['INVENTORY.ITEM_RENTALS', 'PROJECTS_TASKS.EXPENSE_CLAIMS'] as const) {
            expect(def(k).defaultPersonal).toBe(false);
            expect(def(k).defaultBusiness).toBe(false);
        }
    });

    it('turns sub-features "on with parent" for a business', () => {
        for (const k of [
            'INVOICING.CATALOG',
            'INVENTORY.STOCK_TRANSFERS',
            'TIME_ATTENDANCE.LEAVE_OVERTIME',
            'TICKETING.MEMBERSHIPS',
        ] as const) {
            expect(def(k).defaultBusiness).toBe(true);
        }
    });

    it('makes the people, ticketing and developer modules business-only', () => {
        for (const k of [
            'PROJECTS_TASKS.EXPENSE_CLAIMS',
            'TIME_ATTENDANCE',
            'TIME_ATTENDANCE.LEAVE_OVERTIME',
            'TICKETING',
            'TICKETING.MEMBERSHIPS',
            'WORKFORCE_HR',
            'DEVELOPER_API',
        ] as const) {
            expect(def(k).allowPersonal, k).toBe(false);
            expect(def(k).allowBusiness, k).toBe(true);
        }
    });

    it('makes ticketing self-serve but off by default', () => {
        expect(def('TICKETING')).toMatchObject({
            activationMode: 'SELF_SERVE',
            allowPersonal: false,
            defaultBusiness: false,
        });
    });
});

describe('graph helpers', () => {
    it('validates keys', () => {
        expect(isValidFeatureKey('INVOICING.CATALOG')).toBe(true);
        expect(isValidFeatureKey('INVOICING.NOPE')).toBe(false);
        expect(isValidFeatureKey(42)).toBe(false);
        expect(isValidFeatureKey(undefined)).toBe(false);
    });

    it('lists direct children', () => {
        expect(getChildFeatureKeys('CASHBOOKS')).toEqual([
            'CASHBOOKS.SHARED_ENTRIES',
            'CASHBOOKS.RECEIPTS',
        ]);
        expect(getChildFeatureKeys('INVENTORY')).toEqual(['INVENTORY.STOCK_TRANSFERS']);
        expect(getChildFeatureKeys('PROJECTS_TASKS')).toEqual([]);
        expect(getChildFeatureKeys('HOUSING')).toEqual([]);
    });

    it('knows the hard dependencies of doc §2.3', () => {
        expect(getHardDependencies('INVOICING')).toEqual(['OBLIGATIONS']);
        expect(getHardDependencies('PROJECTS_TASKS.EXPENSE_CLAIMS')).toEqual([
            'PROJECTS_TASKS',
            'OBLIGATIONS',
        ]);
        expect(getHardDependencies('HOUSING')).toEqual([]);
    });

    it('follows dependencies transitively', () => {
        expect(getTransitiveDependencies('INVOICING.CATALOG')).toEqual([
            'OBLIGATIONS',
            'INVOICING',
        ]);
    });

    it('finds everything that would have to switch off with a feature', () => {
        expect(getTransitiveDependents('OBLIGATIONS')).toEqual([
            'OBLIGATIONS.PEER_LINKS',
            'INVOICING',
            'INVOICING.CATALOG',
            'PROJECTS_TASKS.EXPENSE_CLAIMS',
        ]);
        expect(getTransitiveDependents('TICKETING')).toEqual(['TICKETING.MEMBERSHIPS']);
        expect(getTransitiveDependents('DEVELOPER_API')).toEqual([]);
    });
});

describe('validateFeatureSelection', () => {
    const business = (keys: string[]) =>
        validateFeatureSelection(['CASHBOOKS', ...keys], { workspaceType: 'BUSINESS' });

    it('accepts every default set as valid, once inert "on with parent" rows are set aside', () => {
        for (const type of ['PERSONAL', 'BUSINESS'] as const) {
            const on = onByDefault(type);
            const effective = on.filter((k) => {
                const p = def(k).parentKey;
                return !p || on.includes(p);
            });
            expect(validateFeatureSelection(effective, { workspaceType: type })).toEqual({
                valid: true,
                errors: [],
            });
        }
    });

    it('rejects a sub-feature without its parent', () => {
        expect(business(['INVENTORY.ITEM_RENTALS']).errors).toEqual([
            {
                code: 'FEATURE_DEPENDENCY_VIOLATION',
                feature: 'INVENTORY.ITEM_RENTALS',
                missing: ['INVENTORY'],
            },
        ]);
    });

    it('rejects invoicing without obligations, and expense claims without both needs', () => {
        expect(business(['INVOICING']).errors).toEqual([
            {
                code: 'FEATURE_DEPENDENCY_VIOLATION',
                feature: 'INVOICING',
                missing: ['OBLIGATIONS'],
            },
        ]);
        expect(business(['PROJECTS_TASKS.EXPENSE_CLAIMS']).errors).toEqual([
            {
                code: 'FEATURE_DEPENDENCY_VIOLATION',
                feature: 'PROJECTS_TASKS.EXPENSE_CLAIMS',
                missing: ['PROJECTS_TASKS', 'OBLIGATIONS'],
            },
        ]);
        expect(business(['OBLIGATIONS', 'INVOICING']).valid).toBe(true);
    });

    it('refuses to leave out the core-locked feature', () => {
        expect(validateFeatureSelection(['TARGETS']).errors).toEqual([
            { code: 'FEATURE_CORE_LOCKED', feature: 'CASHBOOKS' },
        ]);
    });

    it('rejects business-only modules on a personal workspace', () => {
        const result = validateFeatureSelection(['CASHBOOKS', 'TICKETING'], {
            workspaceType: 'PERSONAL',
        });
        expect(result.errors).toEqual([
            { code: 'WORKSPACE_TYPE_UNSUPPORTED', feature: 'TICKETING' },
        ]);
    });

    it('reports unknown keys rather than ignoring them', () => {
        expect(validateFeatureSelection(['CASHBOOKS', 'MANUAL_CONTACTS']).errors).toEqual([
            { code: 'UNKNOWN_FEATURE', feature: 'MANUAL_CONTACTS' },
        ]);
    });
});
