/**
 * The canonical feature catalog — every module and sub-feature InChange can
 * turn on or off per workspace (docs/feature-control-architecture.md §2).
 *
 * Keys are strongly typed strings rather than a Postgres enum so a new feature
 * ships with a catalog entry and a `platform_features` row, never an
 * `ALTER TYPE`. Sub-features use dot-delimited keys (`PARENT.SUB`) and are
 * never effectively active while their parent is inactive.
 *
 * Deliberately pure — no Prisma client, no config — so the graph rules are
 * unit-testable and shareable with the migration seed, the bootstrap service,
 * the backfill and the resolver.
 */

export const FEATURE_KEYS = [
    'CASHBOOKS',
    'CASHBOOKS.SHARED_ENTRIES',
    'CASHBOOKS.RECEIPTS',
    'OBLIGATIONS',
    'OBLIGATIONS.PEER_LINKS',
    'TARGETS',
    'GOALS',
    'INVOICING',
    'INVOICING.CATALOG',
    'ACCOUNTING',
    'INVENTORY',
    'INVENTORY.STOCK_TRANSFERS',
    'INVENTORY.ITEM_RENTALS',
    'HOUSING',
    'PROJECTS_TASKS',
    'PROJECTS_TASKS.EXPENSE_CLAIMS',
    'TIME_ATTENDANCE',
    'TIME_ATTENDANCE.LEAVE_OVERTIME',
    'TICKETING',
    'TICKETING.MEMBERSHIPS',
    'WORKFORCE_HR',
    'DEVELOPER_API',
] as const;

export type FeatureKeyId = (typeof FEATURE_KEYS)[number];

/** Mirrors the Prisma enums of the same names; kept here so this file stays Prisma-free. */
export type FeatureLifecycleId = 'HIDDEN' | 'COMING_SOON' | 'BETA' | 'PUBLISHED' | 'ROLLED_BACK';
export type FeatureActivationModeId = 'CORE_LOCKED' | 'SELF_SERVE' | 'ADMIN_GRANT_ONLY';
export type WorkspaceTypeId = 'PERSONAL' | 'BUSINESS';

/** Settings / wizard grouping (§6.1). */
export type FeatureGroup =
    'CORE' | 'FINANCE_SALES' | 'OPERATIONS' | 'PROPERTY' | 'PEOPLE' | 'DEVELOPER';

export interface FeatureDefinition {
    key: FeatureKeyId;
    /**
     * Set only for an internal sub-feature: one InChange manages (platform
     * lifecycle, defaults and per-workspace overrides), never the workspace.
     * A dotted key does not make a sub-feature — `INVENTORY.ITEM_RENTALS` and
     * `PROJECTS_TASKS.EXPENSE_CLAIMS` are top-level modules with stable keys.
     */
    parentKey: FeatureKeyId | null;
    group: FeatureGroup;
    label: string;
    description: string;
    activationMode: FeatureActivationModeId;
    /** Lifecycle the platform row is first created with; admins change it later. */
    initialLifecycle: FeatureLifecycleId;
    allowPersonal: boolean;
    allowBusiness: boolean;
    /**
     * Default for a workspace type. On a PUBLISHED top-level module a true
     * default is live and locks the module ON for that type (docs §4.2,
     * "Default = locked ON"); on a sub-feature it is the saved state a new
     * workspace starts with, active only while the parent is.
     */
    defaultPersonal: boolean;
    defaultBusiness: boolean;
    /** Hard dependencies, parent included: none of these may be off while this is on. */
    requires: FeatureKeyId[];
    /** Whether the Business Setup Wizard has a Step-3 quick-setup card for it. */
    hasQuickSetup: boolean;
}

const def = (d: FeatureDefinition): FeatureDefinition => d;

/** In dependency order: every parent precedes its children. */
export const FEATURE_CATALOG: readonly FeatureDefinition[] = [
    def({
        key: 'CASHBOOKS',
        parentKey: null,
        group: 'CORE',
        label: 'Cashbooks & Wallets',
        description:
            'Core cashbooks, entries, wallets, contacts, basic exports and storage. Always included.',
        activationMode: 'CORE_LOCKED',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: [],
        hasQuickSetup: false,
    }),
    def({
        key: 'CASHBOOKS.SHARED_ENTRIES',
        parentKey: 'CASHBOOKS',
        group: 'CORE',
        label: 'Shared entries',
        description:
            'Offer an entry to a linked contact so it lands in their books as the opposite side.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: ['CASHBOOKS'],
        hasQuickSetup: false,
    }),
    def({
        key: 'CASHBOOKS.RECEIPTS',
        parentKey: 'CASHBOOKS',
        group: 'CORE',
        label: 'Payment receipts',
        description:
            'Branded payment receipts for money received, printable and emailed. Uses workspace branding.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: ['CASHBOOKS'],
        hasQuickSetup: false,
    }),
    def({
        key: 'OBLIGATIONS',
        parentKey: null,
        group: 'FINANCE_SALES',
        label: 'Receivables & payables',
        description: 'Track money owed to and by you, and settle it in parts.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: [],
        hasQuickSetup: false,
    }),
    def({
        key: 'OBLIGATIONS.PEER_LINKS',
        parentKey: 'OBLIGATIONS',
        group: 'FINANCE_SALES',
        label: 'Peer loans',
        description: 'Propose a loan to another InChange user and keep both books in step.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: ['OBLIGATIONS'],
        hasQuickSetup: false,
    }),
    def({
        key: 'TARGETS',
        parentKey: null,
        group: 'FINANCE_SALES',
        label: 'Targets',
        description: 'Income and spending targets for the business and its people.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: [],
        hasQuickSetup: false,
    }),
    def({
        key: 'GOALS',
        parentKey: null,
        group: 'FINANCE_SALES',
        label: 'Goals',
        description: 'What you want to get done, and how far along it is.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: [],
        hasQuickSetup: false,
    }),
    def({
        key: 'INVOICING',
        parentKey: null,
        group: 'FINANCE_SALES',
        label: 'Invoicing',
        description: 'Branded invoices that open a receivable and track payment.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: ['OBLIGATIONS'],
        hasQuickSetup: true,
    }),
    def({
        key: 'INVOICING.CATALOG',
        parentKey: 'INVOICING',
        group: 'FINANCE_SALES',
        label: 'Products, services & taxes',
        description: 'A reusable catalog of products, services and tax rates for invoices.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: ['INVOICING'],
        hasQuickSetup: true,
    }),
    def({
        key: 'ACCOUNTING',
        parentKey: null,
        group: 'FINANCE_SALES',
        label: 'Accounting & financial statements',
        description:
            'Chart of accounts, manual journals, period close and financial statements. The ledger itself always runs.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: false,
    }),
    def({
        key: 'INVENTORY',
        parentKey: null,
        group: 'OPERATIONS',
        label: 'Inventory',
        description: 'Stock items, lots, valuation and movements.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: true,
    }),
    def({
        key: 'INVENTORY.STOCK_TRANSFERS',
        parentKey: 'INVENTORY',
        group: 'OPERATIONS',
        label: 'Stock transfers',
        description: 'Send and request stock between InChange users.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: true,
        defaultBusiness: true,
        requires: ['INVENTORY'],
        hasQuickSetup: false,
    }),
    def({
        key: 'INVENTORY.ITEM_RENTALS',
        // A top-level module of its own (the dotted key is kept so saved rows
        // and API clients never change); it still needs Inventory.
        parentKey: null,
        group: 'OPERATIONS',
        label: 'Item rentals',
        description: 'Rent out stock items, with rental invoices, agreements and returns.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: ['INVENTORY'],
        hasQuickSetup: false,
    }),
    def({
        key: 'HOUSING',
        parentKey: null,
        group: 'PROPERTY',
        label: 'Properties & housing',
        description: 'Properties, units, tenancies and rent — for landlords and property managers.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: true,
    }),
    def({
        key: 'PROJECTS_TASKS',
        parentKey: null,
        group: 'OPERATIONS',
        label: 'Projects & tasks',
        description: 'Projects, tasks, assignments and approvals.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: true,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: true,
    }),
    def({
        key: 'PROJECTS_TASKS.EXPENSE_CLAIMS',
        // A top-level module of its own (stable key); it still needs Projects
        // & tasks and Receivables & payables.
        parentKey: null,
        group: 'OPERATIONS',
        label: 'Expense claims',
        description: 'Staff claim task expenses; approval posts to a cashbook or opens a payable.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: false,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: ['PROJECTS_TASKS', 'OBLIGATIONS'],
        hasQuickSetup: false,
    }),
    def({
        key: 'TIME_ATTENDANCE',
        parentKey: null,
        group: 'PEOPLE',
        label: 'Time & attendance',
        description: 'Shift clock-in and out, schedules, presence and attendance analytics.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: false,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: true,
    }),
    def({
        key: 'TIME_ATTENDANCE.LEAVE_OVERTIME',
        parentKey: 'TIME_ATTENDANCE',
        group: 'PEOPLE',
        label: 'Leave, overtime & work reports',
        description: 'Leave and overtime requests, holidays and work reports.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: false,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: true,
        requires: ['TIME_ATTENDANCE'],
        hasQuickSetup: false,
    }),
    def({
        key: 'TICKETING',
        parentKey: null,
        group: 'OPERATIONS',
        label: 'Ticketing',
        description: 'Gate desk ticket sales, shifts and day reconciliation for venues.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: false,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: true,
    }),
    def({
        key: 'TICKETING.MEMBERSHIPS',
        parentKey: 'TICKETING',
        group: 'OPERATIONS',
        label: 'Memberships',
        description: 'Loyalty memberships and tiers at the ticket desk.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: false,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: true,
        requires: ['TICKETING'],
        hasQuickSetup: false,
    }),
    def({
        key: 'WORKFORCE_HR',
        parentKey: null,
        group: 'PEOPLE',
        label: 'Workforce & HR',
        description: 'Worker records, contracts and issued work documents.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'HIDDEN',
        allowPersonal: false,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: true,
    }),
    def({
        key: 'DEVELOPER_API',
        parentKey: null,
        group: 'DEVELOPER',
        label: 'Developer API',
        description: 'Workspace API keys and the cashbook integration API.',
        activationMode: 'SELF_SERVE',
        initialLifecycle: 'PUBLISHED',
        allowPersonal: false,
        allowBusiness: true,
        defaultPersonal: false,
        defaultBusiness: false,
        requires: [],
        hasQuickSetup: false,
    }),
];

const BY_KEY: ReadonlyMap<FeatureKeyId, FeatureDefinition> = new Map(
    FEATURE_CATALOG.map((d) => [d.key, d]),
);

export function isValidFeatureKey(value: unknown): value is FeatureKeyId {
    return typeof value === 'string' && BY_KEY.has(value as FeatureKeyId);
}

export function getFeatureDefinition(key: FeatureKeyId): FeatureDefinition {
    const found = BY_KEY.get(key);
    if (!found) throw new Error(`Unknown feature key: ${key}`);
    return found;
}

/** Whether a feature is an internal sub-feature (managed by InChange only). */
export function isSubFeature(key: FeatureKeyId): boolean {
    return getFeatureDefinition(key).parentKey !== null;
}

/** Direct sub-features of a feature. */
export function getChildFeatureKeys(key: FeatureKeyId): FeatureKeyId[] {
    return FEATURE_CATALOG.filter((d) => d.parentKey === key).map((d) => d.key);
}

/** Direct hard dependencies (parent included), in catalog order. */
export function getHardDependencies(key: FeatureKeyId): FeatureKeyId[] {
    return [...getFeatureDefinition(key).requires];
}

/** Every feature this one needs, directly or through another, in catalog order. */
export function getTransitiveDependencies(key: FeatureKeyId): FeatureKeyId[] {
    const seen = new Set<FeatureKeyId>();
    const visit = (k: FeatureKeyId) => {
        for (const dep of getHardDependencies(k)) {
            if (!seen.has(dep)) {
                seen.add(dep);
                visit(dep);
            }
        }
    };
    visit(key);
    return FEATURE_KEYS.filter((k) => seen.has(k));
}

/**
 * Every feature that would have to turn off if this one did: children and
 * dependents, recursively (e.g. OBLIGATIONS → its peer links, invoicing,
 * invoicing's catalog, and expense claims).
 */
export function getTransitiveDependents(key: FeatureKeyId): FeatureKeyId[] {
    const seen = new Set<FeatureKeyId>();
    const visit = (k: FeatureKeyId) => {
        for (const d of FEATURE_CATALOG) {
            if (d.requires.includes(k) && !seen.has(d.key)) {
                seen.add(d.key);
                visit(d.key);
            }
        }
    };
    visit(key);
    return FEATURE_KEYS.filter((k) => seen.has(k));
}

export function isEligibleForWorkspaceType(
    def: Pick<FeatureDefinition, 'allowPersonal' | 'allowBusiness'>,
    type: WorkspaceTypeId,
): boolean {
    return type === 'PERSONAL' ? def.allowPersonal : def.allowBusiness;
}

/** The saved default for a workspace type (independent of the parent's state). */
export function defaultEnabledFor(
    def: Pick<FeatureDefinition, 'defaultPersonal' | 'defaultBusiness'>,
    type: WorkspaceTypeId,
): boolean {
    return type === 'PERSONAL' ? def.defaultPersonal : def.defaultBusiness;
}

export type FeatureSelectionErrorCode =
    | 'UNKNOWN_FEATURE'
    | 'FEATURE_CORE_LOCKED'
    | 'WORKSPACE_TYPE_UNSUPPORTED'
    | 'FEATURE_DEPENDENCY_VIOLATION';

export interface FeatureSelectionError {
    code: FeatureSelectionErrorCode;
    feature: string;
    /** For FEATURE_DEPENDENCY_VIOLATION: the required keys that are not selected. */
    missing?: FeatureKeyId[];
}

export interface FeatureSelectionResult {
    valid: boolean;
    errors: FeatureSelectionError[];
}

/**
 * Check a complete set of enabled features for one workspace.
 *
 * - every key must exist in the catalog;
 * - CORE_LOCKED features cannot be left out (they cannot be turned off);
 * - with a workspace type, every selected key must be eligible for it;
 * - every selected key's hard dependencies (parent included) must be selected.
 */
export function validateFeatureSelection(
    selected: Iterable<string>,
    options: { workspaceType?: WorkspaceTypeId } = {},
): FeatureSelectionResult {
    const errors: FeatureSelectionError[] = [];
    const keys = new Set<FeatureKeyId>();
    for (const raw of selected) {
        if (!isValidFeatureKey(raw)) errors.push({ code: 'UNKNOWN_FEATURE', feature: raw });
        else keys.add(raw);
    }
    for (const d of FEATURE_CATALOG) {
        const eligible =
            !options.workspaceType || isEligibleForWorkspaceType(d, options.workspaceType);
        if (d.activationMode === 'CORE_LOCKED' && eligible && !keys.has(d.key)) {
            errors.push({ code: 'FEATURE_CORE_LOCKED', feature: d.key });
        }
    }
    for (const key of keys) {
        const d = getFeatureDefinition(key);
        if (options.workspaceType && !isEligibleForWorkspaceType(d, options.workspaceType)) {
            errors.push({ code: 'WORKSPACE_TYPE_UNSUPPORTED', feature: key });
        }
        const missing = d.requires.filter((dep) => !keys.has(dep));
        if (missing.length) {
            errors.push({ code: 'FEATURE_DEPENDENCY_VIOLATION', feature: key, missing });
        }
    }
    return { valid: errors.length === 0, errors };
}
