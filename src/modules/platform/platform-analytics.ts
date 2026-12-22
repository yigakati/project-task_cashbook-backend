import {
    FEATURE_CATALOG,
    type FeatureKeyId,
    type WorkspaceTypeId,
    defaultEnabledFor,
    isEligibleForWorkspaceType,
} from '../../core/features/feature-catalog';
import { type PlatformFeatureConfig, isDefaultLocked } from '../../core/features/feature-resolution';
import type { PlatformAnalyticsRange } from './platform.dto';

/** GET /platform/analytics (INCHANGE_CLIENT docs/vega-ui-platform-architecture.md §5.2). */
export interface PlatformAnalytics {
    range: PlatformAnalyticsRange;
    generatedAt: string;
    summary: {
        users: {
            total: number;
            active: number;
            verified: number;
            newInRange: number;
            previousRange: number;
        };
        workspaces: {
            total: number;
            personal: number;
            business: number;
            newInRange: number;
            previousRange: number;
        };
        cashbooks: { active: number };
        entries: {
            posted: number;
            reversed: number;
            postedInRange: number;
            previousRange: number;
        };
        ledger: { journalEntries: number };
        storage: { usedBytes: number };
    };
    series: Array<{
        /** YYYY-MM-DD, UTC. */
        date: string;
        newUsers: number;
        newWorkspaces: number;
        postedEntries: number;
    }>;
    authProviders: Array<{ provider: string; count: number }>;
    moduleAdoption: ModuleAdoption[];
    attention: {
        pendingStorageRequests: number;
        openSupportMessages: number;
        deletionsNeedingAttention: number;
        rolledBackFeatures: number;
    };
}

export interface ModuleAdoption {
    key: FeatureKeyId;
    label: string;
    personal: number;
    business: number;
    total: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const RANGE_DAYS: Record<PlatformAnalyticsRange, number> = { '7d': 7, '30d': 30, '90d': 90 };

const utcDate = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/**
 * The days a range covers, as UTC `YYYY-MM-DD` dates: `start` up to but not
 * including `end`, today being the last day, and the same number of days just
 * before it for the growth comparison.
 *
 * Whole days, so the summary's `newInRange` always equals the sum of the
 * chart's daily points. Dates rather than instants, because `created_at` is
 * stored as a UTC timestamp without a zone: comparing it with a date gives the
 * same answer whatever time zone the database session is in.
 */
export function analyticsWindow(range: PlatformAnalyticsRange, now: Date = new Date()) {
    const days = RANGE_DAYS[range];
    const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const start = today - (days - 1) * DAY_MS;
    return {
        previousStart: utcDate(start - days * DAY_MS),
        start: utcDate(start),
        lastDay: utcDate(today),
        end: utcDate(today + DAY_MS),
    };
}

/** Active workspaces that share a type, saved toggle and override for one feature. */
export interface FeatureRowGroup {
    featureKey: string;
    type: WorkspaceTypeId;
    enabled: boolean;
    adminOverride: string;
    count: number;
}

/**
 * How many active workspaces have each toggleable module switched on, most
 * used first (ties keep catalog order). The core cashbook module and
 * sub-features are left out: nobody chooses those.
 *
 * Follows the resolver's rules for a single workspace: a platform
 * FORCE_DISABLE is off, a module included by default for the type is on
 * whatever was saved, and a workspace with no saved row is on its default.
 * A withdrawn module keeps its count — it is what a rollback affects.
 */
export function moduleAdoption(
    platformFeatures: ReadonlyMap<string, PlatformFeatureConfig>,
    rows: readonly FeatureRowGroup[],
    activeWorkspaces: Record<WorkspaceTypeId, number>,
): ModuleAdoption[] {
    const modules: ModuleAdoption[] = [];
    for (const def of FEATURE_CATALOG) {
        const pf = platformFeatures.get(def.key);
        if (!pf || def.parentKey !== null || def.activationMode === 'CORE_LOCKED') continue;

        const enabledFor = (type: WorkspaceTypeId): number => {
            if (!isEligibleForWorkspaceType(pf, type)) return 0;
            const included = isDefaultLocked(def, pf, type);
            let on = 0;
            let saved = 0;
            for (const row of rows) {
                if (row.featureKey !== def.key || row.type !== type) continue;
                saved += row.count;
                if (row.adminOverride === 'FORCE_DISABLE') continue;
                const forcedOn = row.adminOverride === 'FORCE_ENABLE' && pf.lifecycle === 'PUBLISHED';
                if (included || row.enabled || forcedOn) on += row.count;
            }
            const unsaved = Math.max(0, activeWorkspaces[type] - saved);
            return on + (defaultEnabledFor(pf, type) ? unsaved : 0);
        };

        const personal = enabledFor('PERSONAL');
        const business = enabledFor('BUSINESS');
        modules.push({ key: def.key, label: def.label, personal, business, total: personal + business });
    }
    return modules.sort((a, b) => b.total - a.total);
}
