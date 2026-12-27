import { describe, expect, it } from 'vitest';
import { FEATURE_CATALOG, type FeatureKeyId } from '../../core/features/feature-catalog';
import { type PlatformFeatureConfig, catalogPlatformConfig } from '../../core/features/feature-resolution';
import { type FeatureRowGroup, analyticsWindow, moduleAdoption } from './platform-analytics';

describe('analyticsWindow', () => {
    it.each([
        ['7d', '2026-03-04', '2026-02-25'],
        ['30d', '2026-02-09', '2026-01-10'],
        ['90d', '2025-12-11', '2025-09-12'],
    ] as const)('%s ends today and compares with as many days before it', (range, start, previousStart) => {
        // Late on the 10th in UTC, already the 11th east of Greenwich.
        const window = analyticsWindow(range, new Date('2026-03-10T23:30:00.000Z'));
        expect(window).toEqual({ previousStart, start, lastDay: '2026-03-10', end: '2026-03-11' });
    });

    it('crosses a leap day', () => {
        const window = analyticsWindow('7d', new Date('2028-03-03T00:00:00.000Z'));
        expect(window).toEqual({
            previousStart: '2028-02-19',
            start: '2028-02-26',
            lastDay: '2028-03-03',
            end: '2028-03-04',
        });
    });
});

describe('moduleAdoption', () => {
    const platform = (overrides: Partial<Record<FeatureKeyId, Partial<PlatformFeatureConfig>>> = {}) =>
        new Map(
            FEATURE_CATALOG.map((d) => [d.key, { ...catalogPlatformConfig(d.key), ...overrides[d.key] }]),
        );
    const row = (
        featureKey: FeatureKeyId,
        count: number,
        extra: Partial<FeatureRowGroup> = {},
    ): FeatureRowGroup => ({
        featureKey, count, type: 'BUSINESS', enabled: true, adminOverride: 'NONE', ...extra,
    });
    const find = (list: ReturnType<typeof moduleAdoption>, key: FeatureKeyId) =>
        list.find((m) => m.key === key);

    it('lists toggleable modules only, most used first', () => {
        const list = moduleAdoption(
            platform(),
            [
                row('CASHBOOKS', 10),
                row('INVOICING.CATALOG', 10),
                row('HOUSING', 2),
                row('INVENTORY', 5),
                row('INVENTORY', 1, { type: 'PERSONAL' }),
                // Dotted key, but a module of its own.
                row('INVENTORY.ITEM_RENTALS', 3),
            ],
            { PERSONAL: 0, BUSINESS: 0 },
        );
        expect(list.slice(0, 3)).toEqual([
            { key: 'INVENTORY', label: 'Inventory', personal: 1, business: 5, total: 6 },
            { key: 'INVENTORY.ITEM_RENTALS', label: 'Item rentals', personal: 0, business: 3, total: 3 },
            { key: 'HOUSING', label: 'Properties & housing', personal: 0, business: 2, total: 2 },
        ]);
        expect(find(list, 'CASHBOOKS')).toBeUndefined();
        expect(find(list, 'INVOICING.CATALOG')).toBeUndefined();
    });

    it('follows platform overrides', () => {
        const rows = [
            row('INVENTORY', 2),
            row('INVENTORY', 3, { adminOverride: 'FORCE_DISABLE' }),
            row('INVENTORY', 4, { enabled: false }),
            row('INVENTORY', 5, { enabled: false, adminOverride: 'FORCE_ENABLE' }),
        ];
        const counts = { PERSONAL: 0, BUSINESS: 14 };
        expect(find(moduleAdoption(platform(), rows, counts), 'INVENTORY')?.total).toBe(7);
    });

    it('counts a module included by default whatever was saved, and unsaved workspaces on their default', () => {
        const list = moduleAdoption(
            platform(),
            [
                row('OBLIGATIONS', 2, { enabled: false }),
                row('OBLIGATIONS', 1, { adminOverride: 'FORCE_DISABLE' }),
            ],
            // Seven more business workspaces and three personal ones have no row.
            { PERSONAL: 3, BUSINESS: 10 },
        );
        expect(find(list, 'OBLIGATIONS')).toMatchObject({ personal: 3, business: 9, total: 12 });
        expect(find(list, 'INVENTORY')).toMatchObject({ personal: 0, business: 0, total: 0 });
    });

    it('ignores a workspace type the module is not offered to', () => {
        const list = moduleAdoption(
            platform({ HOUSING: { allowPersonal: false } }),
            [row('HOUSING', 4, { type: 'PERSONAL' }), row('HOUSING', 1)],
            { PERSONAL: 4, BUSINESS: 1 },
        );
        expect(find(list, 'HOUSING')).toMatchObject({ personal: 0, business: 1, total: 1 });
    });
});
