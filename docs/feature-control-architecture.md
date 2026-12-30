# Dynamic Feature Control & Workspace Setup Architecture

> **Document Role — Source of Truth**
> This document is the canonical architecture specification and phased implementation plan for InChange's Dynamic Feature Control, Platform Feature Publishing, Workspace Setup Wizard, and Cross-Feature Decoupling across both repositories:
> - **Backend:** `project-task_cashbook-backend`
> - **Frontend / iOS Capacitor Client:** `INCHANGE_CLIENT`
>
> **How to use this document during execution:**
> - **Implementers** working on any phase (Phase 0–6) MUST read Sections 1–8 alongside their target phase in Section 9 before writing code, adhering strictly to the canonical keys, resolution precedence, API contracts, non-destructive guarantees, and store-compliance invariants defined here.
> - **Reviewers** auditing a completed phase MUST verify every deliverable and Reviewer Acceptance Criterion for that phase against the actual diff and runtime tests before signing off.

---

## 1. System Goals & Core Architectural Invariants

InChange serves both individual Personal accounts and multi-user Business workspaces across Web, Android (Google Play TWA), and native iOS (Capacitor). Previously, almost every module appeared unconditionally in the UI and remained reachable on Personal workspaces (because `requireWorkspaceMember()` bypasses role checks for Personal owners), while only `TICKETING` had a per-workspace superadmin toggle.

This architecture introduces a unified, multi-layer feature control system governed by **eight non-negotiable invariants**:

1. **Server-Authoritative Enforcement:** Hiding UI elements is a UX courtesy, never a security boundary. Every toggleable module, sub-feature, cross-feature write hook, and background scheduler enforces feature state on the backend.
2. **Non-Destructive Toggle-Off & Rollback:** Disabling a feature at the workspace level OR rolling back/unpublishing a feature at the platform level **never deletes user records**. Historical entries, invoices, stock lots, tenancies, attachments, storage accounting, and ledger journals remain intact. Re-enabling immediately restores access.
3. **Silent Double-Entry Ledger Continuity:** The core `PostingService` ledger engine always runs invisibly in the background for every cashbook entry, wallet transaction, and obligation — even if the **Accounting & Financial Statements** UI feature is OFF. Reversals of historical entries (including historical inventory-linked entries or invoice-backed obligations) and `RENT_RECEIPT_IMMUTABLE` guards always remain active so `LedgerIntegrityService` stays balanced.
4. **Simple 2-Level UX by Default, Granular Control Underneath:** Users manage a clean set of top-level modules (with smart defaults per workspace type). Related capabilities (e.g., Shared Entries, Receipts, Peer Links, Item Rentals, Expense Claims) live as **sub-features** nested under their parent module — auto-configured cleanly by default, expandable when customization is needed, and individually controllable/rollback-able by Platform Admins.
5. **Superadmin Explicit-Opt-In Testing Isolation:** Platform Superadmins (`user.isSuperAdmin === true`) can select, enable, and test unpublished (`HIDDEN`, `COMING_SOON`, `BETA`, `ROLLED_BACK`) features inside eligible workspaces using the exact same toggle/wizard flow as regular users — with unmistakable visual indicators that the feature is unpublished. Unpublished features **never** leak to non-admin members of the same workspace unless explicitly force-enabled as a non-rolled-back pilot override.
6. **Separation of Workspace Management vs. Counterparty Portals:** Receiving an external invite (e.g., as a housing tenant or employee with issued work documents) automatically surfaces the user's person-scoped portal (`/my-tenancies`, `/profile/work-documents`) **without** turning on landlord or HR management tools inside their personal workspace.
7. **Zero-Disruption Rollout for Existing Workspaces:** A data-aware migration backfill guarantees that any existing workspace with records in a feature automatically retains that feature ON, while empty modules adopt clean defaults.
8. **App Store & Play Store Compliance:** On native iOS (`isNativeApp() === true`), `COMING_SOON`, `BETA`, and plan-locked-without-IAP states MUST collapse to `HIDDEN` (no `"Coming Soon"`, `"Beta"`, or `"Upgrade to Paid Plan"` badges/upsells), keeping Apple Guidelines 2.2 & 3.1.1 and `scripts/verify-ios-release.mjs` green while preserving Web & Android TWA flows untouched.

---

## 2. Canonical Feature & Sub-Feature Catalog (`FEATURE_CATALOG`)

Feature keys use strongly-typed canonical strings (validated against `src/core/features/feature-catalog.ts` on backend and `src/types/features.ts` on frontend) rather than a rigid Postgres `enum`, allowing new features to ship without `ALTER TYPE` enum migrations.

Sub-features use dot-delimited keys (`<PARENT>.<SUB_FEATURE>`). **Cascade Invariant:** A sub-feature is NEVER effectively active if its parent feature is inactive (whether disabled by the workspace, blocked by plan, or unpublished/rolled back by Platform Admin).

### 2.1 Core Platform Spine (Non-Toggleable Foundation)

The following capabilities form the structural spine of InChange and cannot be turned off by workspaces:
- **Cashbooks & Entries** (`cashbooks`, `entries`, `categories`, `payment-modes`, basic per-book PDF/Excel `reports`, `files`/`storage`)
- **Wallets / Accounts** (`accounts`, `account-types`, `account-categories`, `account-transactions`)
- **Contacts & Workspace Identity** (`contacts`, `contact-links`, `workspace-profile`, shared workspace branding logo/accent) — *Global `manual_contacts_enabled` remains a Platform Policy Switch in `PlatformSetting`.*
- **Account, Collaboration & Audit Shell** (`auth`, `users`, `account-deletion`, `workspaces`, `members` [Business], `invites`, `notifications`, `audit`, `support`)
- **Silent Ledger Engine** (`src/core/ledger/posting.service.ts`)

| Key | Parent | Activation Mode | Scope | Personal Default | Business Default | Description |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `CASHBOOKS` | `null` | `CORE_LOCKED` | Both | **ON (Locked)** | **ON (Locked)** | Core cashbooks, entries, wallets, contacts, basic exports, storage |
| `CASHBOOKS.SHARED_ENTRIES` | `CASHBOOKS` | `SELF_SERVE` | Both | **ON** | **ON** | Automatic opposite-side entry mirroring between linked/verified contacts (`shared-entries`, `syncSharedEntry`). Not a standalone domain — a cashbook capability. |
| `CASHBOOKS.RECEIPTS` | `CASHBOOKS` | `SELF_SERVE` | Both | **ON** | **ON** | Branded payment receipt PDF & email delivery on income entries (`entries/:id/receipt/*`). Uses shared workspace branding independent of Invoicing. |

> **Why `CASHBOOKS.SHARED_ENTRIES` is a sub-feature of `CASHBOOKS`:**
> A shared entry is an opposite-side mirror of an entry recorded by a counterparty (Party A's expense offered as Party B's income so Party B does not re-enter it). Nesting it under `CASHBOOKS` keeps top-level module lists uncluttered, lets workspace owners turn off outbound entry sharing under Cashbooks capabilities, and lets Platform Admins independently roll back or pause entry sharing if needed without touching core Cashbooks.

### 2.2 Toggleable Top-Level Modules & Their Sub-Features

All 14 top-level toggleable modules use `activationMode: 'SELF_SERVE'` (including `TICKETING`, which transitions from admin-grant-only to self-serve for Business workspaces, OFF by default).

**Since Phase 7** (see §2.5):
- **Three kinds of feature.** `CASHBOOKS` is core. `OBLIGATIONS`, `TARGETS` and `GOALS` are **included by default and locked ON** for both workspace types. Every other top-level module is **selectable** and OFF by default, including `INVOICING` and `ACCOUNTING` for business workspaces.
- **Two promoted modules.** `INVENTORY.ITEM_RENTALS` and `PROJECTS_TASKS.EXPENSE_CLAIMS` are now **top-level modules** (`parentKey: null`). They keep their keys and their hard `requires`.
- **Seven internal sub-features.** The rows marked *(InChange-managed)* are internal sub-features. They are ON by default wherever eligible, follow their parent, and only InChange platform administration can switch them; a workspace never can.

| # | Feature Key | Parent | Allowed Workspaces | Default: Personal | Default: Business | Hard `requires` | Initial Lifecycle | Wizard Quick Setup (Step 3) |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| 1 | **`OBLIGATIONS`** | `null` | Personal & Business | **ON** *(locked)* | **ON** *(locked)* | Core | `PUBLISHED` | None |
| 1a | `OBLIGATIONS.PEER_LINKS` *(InChange-managed)* | `OBLIGATIONS` | Personal & Business | **ON** | **ON** | `OBLIGATIONS` | `PUBLISHED` | None |
| 2 | **`TARGETS`** | `null` | Personal & Business | **ON** *(locked)* | **ON** *(locked)* | Core | `PUBLISHED` | None |
| 3 | **`GOALS`** | `null` | Personal & Business | **ON** *(locked)* | **ON** *(locked)* | Core | `PUBLISHED` | None |
| 4 | **`INVOICING`** | `null` | Personal & Business | **OFF** | **OFF** *(selectable; was ON before 0044)* | **`OBLIGATIONS`** | `PUBLISHED` | **Invoice Branding & Defaults** (Logo, Template, Accent, Terms/Footer) |
| 3a | `INVOICING.CATALOG` *(InChange-managed)* | `INVOICING` | Personal & Business | **ON** *(with parent)* | **ON** *(with parent)* | `INVOICING` | `PUBLISHED` | None (comes with Invoicing) |
| 5 | **`ACCOUNTING`** | `null` | Personal & Business | **OFF** | **OFF** *(selectable; was ON before 0044)* | Core | `PUBLISHED` | None (COA auto-seeded) |
| 6 | **`INVENTORY`** | `null` | Personal & Business *(Admin-configurable)* | **OFF** | **OFF** | Core | `PUBLISHED` | None (set up from Inventory after creation; `Item rentals` is its own module) |
| 5a | `INVENTORY.STOCK_TRANSFERS` *(InChange-managed)* | `INVENTORY` | Personal & Business | **ON** *(with parent)* | **ON** *(with parent)* | `INVENTORY` | `PUBLISHED` | None |
| 5b | **`INVENTORY.ITEM_RENTALS`** *(top-level since Phase 7)* | `null` | Personal & Business | **OFF** | **OFF** | **`INVENTORY`** | `PUBLISHED` | None (own module card) |
| 7 | **`HOUSING`** | `null` | Personal & Business *(individual landlords use personal)* | **OFF** | **OFF** | Core *(requires Phase 0 permission split)* | `PUBLISHED` | None (properties are added from Housing) |
| 8 | **`PROJECTS_TASKS`** | `null` | Personal & Business | **OFF** | **OFF** | Core | `PUBLISHED` | None (`Expense claims` is its own module) |
| 7a | **`PROJECTS_TASKS.EXPENSE_CLAIMS`** *(top-level since Phase 7)* | `null` | **Business Only** | N/A | **OFF** | **`PROJECTS_TASKS`, `OBLIGATIONS`** | `PUBLISHED` | None (own module card) |
| 9 | **`TIME_ATTENDANCE`** | `null` | **Business Only** | N/A | **OFF** | Core | `PUBLISHED` | **Attendance Basics** (Workday hours, Timezone, Geofence toggle) |
| 8a | `TIME_ATTENDANCE.LEAVE_OVERTIME` *(InChange-managed)* | `TIME_ATTENDANCE` | **Business Only** | N/A | **ON** *(with parent)* | `TIME_ATTENDANCE` | `PUBLISHED` | None |
| 10 | **`TICKETING`** | `null` | **Business Only** | N/A | **OFF** | Core | `PUBLISHED` | **Gate Desk Provision** (optional 1-click Gate Cashbook + Revenue Category) |
| 9a | `TICKETING.MEMBERSHIPS` *(InChange-managed)* | `TICKETING` | **Business Only** | N/A | **ON** *(with parent)* | `TICKETING` | `PUBLISHED` | None |
| 11 | **`WORKFORCE_HR`** | `null` | **Business Only** | N/A | **OFF** | Core | **`HIDDEN`** *(until backend module merges)* | Optional Issuer Details & Retention basics |
| 12 | **`DEVELOPER_API`** | `null` | **Business Only** | N/A | **OFF** | Core | `PUBLISHED` | None (configured in Developer Portal) |

*(Special program feature: `REFERRALS` remains Personal-only and Platform-appointed via `ReferralAgent`, unchanged.)*

### 2.3 Dependency & Cross-Feature Relationship Graph

**Hard Dependencies (Enforced on Toggle & API):**
- `INVOICING` → requires `OBLIGATIONS` (issuing an invoice creates a `RECEIVABLE` obligation; voiding cancels it).
- `PROJECTS_TASKS.EXPENSE_CLAIMS` → requires `PROJECTS_TASKS` AND `OBLIGATIONS` (`OWN_MONEY` claims create a `PAYABLE` obligation).
- `INVENTORY.ITEM_RENTALS` → requires `INVENTORY` (a top-level dependency since Phase 7, no longer a parent).
- Every sub-feature `P.S` → requires its parent `P`.

**Dependency Mutation Rules (Workspace Settings & Setup Wizard):**
- **Turning ON a feature `F` with unmet hard dependencies:** The UI explains the dependency and prompts to enable required parent/dependency features together in one atomic batch `PATCH` (the backend rejects any request whose resulting workspace feature set violates a hard dependency with `400 FEATURE_DEPENDENCY_VIOLATION`, listing missing keys).
- **Turning OFF a feature `D` that active top-level modules depend on.** Examples: `INVOICING` → `OBLIGATIONS`, `INVENTORY.ITEM_RENTALS` → `INVENTORY`, `PROJECTS_TASKS.EXPENSE_CLAIMS` → `PROJECTS_TASKS` + `OBLIGATIONS`.
  - The UI lists the dependent modules that will also be turned off (e.g., *"Turning off Projects & tasks will also turn off Expense claims. Your existing records will not be deleted."*).
  - The backend accepts an explicit cascade (`cascadeDependents: true`) or returns `400 FEATURE_HAS_ACTIVE_DEPENDENTS`, listing only top-level dependents.
- **Turning OFF a parent `P` never touches its sub-features (Phase 7, non-destructive).**
  - Their saved rows are left exactly as they were; Layer 3 makes them dormant (`PARENT_DISABLED`).
  - When `P` comes back ON, every sub-feature returns to its prior state. One ON stays ON; one InChange force-disabled stays OFF.
  - No confirmation is needed for sub-features. The one exception is a `PUBLISHED` sub-feature that InChange `FORCE_ENABLE`d: its parent cannot be switched off (`403 FEATURE_ADMIN_ENABLED`).
- **A requirement only InChange can restore.**
  - Example: turning ON `INVOICING` while `OBLIGATIONS` is force-disabled, rolled back or plan-locked.
  - Answered with `403 FEATURE_DEPENDENCY_UNAVAILABLE`, e.g. *"Invoicing cannot be turned on because Receivables & payables has been turned off for this workspace by InChange."*
  - It does not say "turn it on in the same change", because the workspace cannot do that.

**Optional Cross-Feature Enhancements (Dynamic Adaptation Without Hard Dependency):**
- `INVENTORY` + `CASHBOOKS`: Injects item picker into `CashEntryPanel` and `AccountTransactions`. When `INVENTORY` is OFF, entry forms hide inventory linking completely and skip fetching inventory items.
- `INVENTORY` + `OBLIGATIONS`: Injects stock-purchase line items into `PAYABLE` obligations. Hidden/rejected when `INVENTORY` is OFF.
- `INVENTORY` + `INVOICING` / `INVOICING.CATALOG`: Links `ProductService.inventoryItemId` and deducts stock on invoice send. When `INVENTORY` is OFF, Invoicing & Catalog work cleanly for services and non-stock products.
- `INVENTORY.ITEM_RENTALS` + `INVOICING`: Enables `?mode=rental` on `CreateInvoice` and `lineType: 'RENTAL'`. Hidden/rejected when `INVENTORY.ITEM_RENTALS` is OFF.
- `INVENTORY.ITEM_RENTALS` & `HOUSING` ↔ `rental-issues`: `RentalIssue` serves both `HousingTenancy` and `InventoryRental`. Turning off one MUST NOT break the other's issue threads.
- `PROJECTS_TASKS` + `TIME_ATTENDANCE`: Enables project/task pickers on `TimeEntry` and `allowTaskSiteClockIn`. When `PROJECTS_TASKS` is OFF, `TIME_ATTENDANCE` operates standalone for Shift Clock-In/Out, Schedules, Presence, Leave & Overtime (hide `TimeEntry` task-log tab and task-site option).
- `OBLIGATIONS` / `INVOICING` + `ACCOUNTING`: Shows the **Receivables & Payables Aging** tab in `/reports` when either `OBLIGATIONS` or `INVOICING` is active (or when historical open obligations exist).

### 2.4 Person-Scoped Counterparty Portals (Distinct from Workspace Modules)

These 5 surfaces belong to a **user as a recipient across workspaces**, never tied to turning on the provider's management module in the recipient's personal account:

| Portal Surface | Route(s) | Visibility Condition (`GET /api/v1/users/me` → `portals`) | Global Kill-Switch Respect |
| :--- | :--- | :--- | :--- |
| **My Tenancies** | `/my-tenancies`, `/my-tenancies/:id`, `/rental-notices/:id`, `/rental-issues/:id` | Visible if `portals.hasTenancies === true` (≥1 pending/active/ended `HousingTenancy` as `tenantUserId`) | Hidden for regular users if `HOUSING` is `ROLLED_BACK` |
| **My Work Documents** | `/profile/work-documents` | Visible if `portals.hasWorkDocuments === true` (≥1 issued doc or pending account link) | Hidden for regular users if `WORKFORCE_HR` is `HIDDEN`/`ROLLED_BACK` |
| **Shared Entries Inbox** | `/shared-entries` (`SharedEntriesButton`) | Visible if `CASHBOOKS.SHARED_ENTRIES` is enabled in active workspace **OR** `portals.pendingSharedEntries > 0` | Hidden & blocked for regular users if `CASHBOOKS.SHARED_ENTRIES` is `ROLLED_BACK`/`HIDDEN` |
| **Incoming Peer Loans** | `/obligations` (Peer Links tab) | Visible if `OBLIGATIONS.PEER_LINKS` enabled **OR** `portals.pendingPeerLinks > 0` | Hidden & blocked if `OBLIGATIONS.PEER_LINKS` is `ROLLED_BACK`/`HIDDEN` |
| **Incoming Stock / Rental Agreements** | `/inventory` (Requests) / `/rentals` (Pending) / `/my-tenancies` (Borrowed items) | Visible if `portals.pendingStockRequests > 0` or `portals.activeOrPendingBorrowedRentals > 0` | Respects global lifecycle of `INVENTORY.STOCK_TRANSFERS` / `INVENTORY.ITEM_RENTALS` |

**One rule per page.** The client holds each condition above once, as an access rule in `src/hooks/useFeatureAccess.ts` (`STOCK_REQUESTS_ACCESS`, `RENTAL_AGREEMENTS_ACCESS`, `TENANCIES_ACCESS`, `SHARED_ENTRIES_ACCESS`). The route guard, the lists a page asks for, links from other pages and links in notifications all read the same rule, so none can offer what another refuses. Stock requests and rental contracts are separate rules: having one never causes a request for the other.

---

### 2.5 Default-Locked Modules, InChange-Managed Sub-Features & Unique Business Names (Phase 7)

**Default = locked ON.** A top-level feature is locked ON for a workspace when all of these hold:
- it is `PUBLISHED`;
- it is not `CORE_LOCKED`;
- its platform default for the workspace's type is `true`.

How it behaves:
- It resolves `enabled: true, canToggle: false, defaultLocked: true` whatever the workspace saved.
- The plan gate still applies first (`PLAN_REQUIRED`), and a per-workspace `FORCE_DISABLE` still wins (`ADMIN_FORCE_DISABLED`).
- Today this covers `OBLIGATIONS`, `TARGETS` and `GOALS` for both types.
- The lock is a **live rule, not a written row**:
  - flipping a platform default ON in `/platform` locks the module on in every workspace of that type at once;
  - flipping it OFF unlocks it, and each workspace's own saved toggle applies again.
- Switching a locked module off is refused with `403 FEATURE_DEFAULT_LOCKED`, superadmins included: *"Receivables & payables is included by default for business workspaces and cannot be turned off."*
- Switching off something a locked module requires is refused the same way.
- Settings shows locked modules under **"Included with your workspace"** with an **Included** badge.
- The wizard includes them automatically and shows no checkbox for them.

**InChange-managed sub-features.** The 7 sub-features are `CASHBOOKS.SHARED_ENTRIES`, `CASHBOOKS.RECEIPTS`, `OBLIGATIONS.PEER_LINKS`, `INVOICING.CATALOG`, `INVENTORY.STOCK_TRANSFERS`, `TIME_ATTENDANCE.LEAVE_OVERTIME` and `TICKETING.MEMBERSHIPS`.
- They resolve with `canToggle: false` for everyone.
- `PATCH /workspaces/:id/features` refuses them with `403 SUB_FEATURE_ADMIN_ONLY` (*"Sub-features are managed by InChange platform administration."*), superadmins included.
- InChange controls them with:
  - global lifecycle and defaults (`PATCH /platform/features/:key`);
  - per-workspace overrides (`PATCH /platform/workspaces/:id/features`: `FORCE_ENABLE` / `FORCE_DISABLE`).
- Settings and the wizard show no sub-feature switches, only a read-only *"Includes: …"* line. `/platform` keeps the full hierarchy.
- Auto-unlock (§6.3) may still turn on a sub-feature saved OFF. It respects the same hard guardrails (`FORCE_DISABLE`, `ROLLED_BACK`, `HIDDEN`, …), which are how InChange keeps one off.

**Unique business names.**
- An owner's **active** business workspaces have distinct names. Names are compared trimmed, with whitespace collapsed (`"  Acme   Ltd "` → `"Acme Ltd"`), ignoring case.
- Enforced by the partial expression index `workspaces_owner_business_name_active_key` (migration 0044). Create and rename check first, so the common case is a clean answer: `409 DUPLICATE_WORKSPACE_NAME` *"You already have a business workspace named "Acme Ltd"."*
- A unique-violation from two racing requests maps to the same 409.
- Not covered:
  - a deleted workspace frees its name;
  - another account may use the same name;
  - personal workspaces.
- Transferring ownership (`POST /workspaces/:workspaceId/transfer-ownership`) runs the same check for the receiving owner. There is no reactivation path today; if one is added, it must do the same.

---

## 3. Data Model & Prisma Schema Specification

### 3.1 Prerequisite Decoupling (Phase 0)

1. **Housing Permissions (`src/core/types/workspace-permissions.ts` & frontend `workspacePermissions.ts`):**
   - Add `WorkspacePermission.VIEW_HOUSING` and `WorkspacePermission.MANAGE_HOUSING`.
   - Grant `VIEW_HOUSING` / `MANAGE_HOUSING` to the same roles that currently hold `VIEW_INVENTORY` / `MANAGE_INVENTORY` (`OWNER`, `ADMIN`, `GENERAL_MANAGER`, plus `ACCOUNTANT` read-only where applicable — verify exact existing matrix so zero current users lose access).
   - Switch `housing.routes.ts`, `housing-access.ts`, `App.tsx`, and `navConfig.ts` from `*_INVENTORY` to `*_HOUSING`.
2. **Workspace Branding Decoupling (Zero Breaking Change to `/invoice-logos`):**
   - Today, `EntriesService` receipts read `InvoiceSettings.logoKey`, `logoSize`, and `accentColor`, and `StorageQuotaService` sums `InvoiceSettings.logoSize + artworkSize`.
   - Add a dedicated core branding endpoint: `GET /api/v1/workspaces/:workspaceId/branding` and `PATCH /api/v1/workspaces/:workspaceId/branding` (plus logo upload/delete under `/workspaces/:workspaceId/branding/logo`), gated only by `UPDATE_WORKSPACE` (NOT `INVOICING`!).
   - Under the hood, read/write the existing `InvoiceSettings.logoKey` / `logoSize` / `accentColor` columns (upserting `InvoiceSettings` if absent) OR promote them to `WorkspaceProfile` with fallback read from `InvoiceSettings` — keeping `/invoice-logos/:key` public URLs and `StorageQuotaService` 100% intact.
   - Result: When `INVOICING` is OFF, users can still manage their workspace logo & accent color under **Workspace Details** for Cashbook Receipts, while Invoice Templates, Artwork, Terms, Notes, and Footer remain hidden inside `INVOICING`.

### 3.2 New & Evolved Prisma Tables (Migration `0043_dynamic_feature_control`)

```prisma
enum FeatureLifecycle {
  HIDDEN        // Invisible to regular users; selectable by superadmins for testing
  COMING_SOON   // Non-interactive preview on Web/Android; collapsed to HIDDEN on native iOS; selectable by superadmins
  BETA          // Available to FORCE_ENABLE pilot workspaces & superadmin preview; no BETA label on native iOS
  PUBLISHED     // Live for all eligible workspaces
  ROLLED_BACK   // Emergency kill-switch: immediately off for all regular users (including pilots); testable by superadmins
}

enum FeatureActivationMode {
  CORE_LOCKED       // Always enabled, cannot be toggled off by workspace owners
  SELF_SERVE        // Workspace owners/admins toggle freely when PUBLISHED & eligible
  ADMIN_GRANT_ONLY  // Reserved for future invite-only modules (only Platform Admin can grant)
}

enum WorkspaceFeatureSource {
  DEFAULT               // Seeded from platform default at workspace creation
  SETUP_WIZARD          // Explicitly chosen during Business Workspace Setup Wizard
  USER_TOGGLE           // Toggled in Workspace Settings -> Features & Modules
  DEPENDENCY_AUTO       // Enabled automatically because another selected feature requires it
  AUTO_UNLOCK           // Enabled automatically when accepting an invite/peer-link/shared-entry
  MIGRATION_DATA        // Backfilled ON because workspace already had records in this feature
  ADMIN_OVERRIDE        // Set via Platform Admin per-workspace override
  ADMIN_PREVIEW_TOGGLE  // Toggled ON by a Superadmin while feature was unpublished/rolled back
}

enum FeatureAdminOverride {
  NONE
  FORCE_ENABLE   // Pilot/grant override (effective unless platform lifecycle is ROLLED_BACK)
  FORCE_DISABLE  // Platform Admin explicitly disabled this feature for this specific workspace
}

/// Platform-wide catalog and lifecycle control for every top-level feature and sub-feature.
model PlatformFeature {
  key             String                @id // e.g. 'INVENTORY', 'CASHBOOKS.SHARED_ENTRIES', 'TICKETING'
  parentKey       String?               @map("parent_key")
  lifecycle       FeatureLifecycle      @default(PUBLISHED)
  activationMode  FeatureActivationMode @default(SELF_SERVE) @map("activation_mode")
  allowPersonal   Boolean               @default(false) @map("allow_personal")
  allowBusiness   Boolean               @default(true)  @map("allow_business")
  defaultPersonal Boolean               @default(false) @map("default_personal")
  defaultBusiness Boolean               @default(false) @map("default_business")
  minPlan         SubscriptionPlan      @default(FREE)  @map("min_plan")
  statusMessage   String?               @map("status_message")
  rollbackReason  String?               @map("rollback_reason")
  publishedAt     DateTime?             @map("published_at")
  unpublishedAt   DateTime?             @map("unpublished_at")
  updatedById     String?               @map("updated_by_id") @db.Uuid
  createdAt       DateTime              @default(now()) @map("created_at")
  updatedAt       DateTime              @updatedAt @map("updated_at")

  parent            PlatformFeature?   @relation("FeatureHierarchy", fields: [parentKey], references: [key], onDelete: Restrict)
  children          PlatformFeature[]  @relation("FeatureHierarchy")
  updatedBy         User?              @relation("PlatformFeatureEditor", fields: [updatedById], references: [id], onDelete: SetNull)
  workspaceFeatures WorkspaceFeature[]

  @@index([parentKey])
  @@index([lifecycle])
  @@map("platform_features")
}
```

**Evolving `workspace_features` (`WorkspaceFeature`):**
Migrate the existing `workspace_features` table in-place (preserving all existing `TICKETING` rows and `enabled_at`/`enabled_by_id` history!):
- Convert `feature` (`FeatureKey` enum) → `feature_key` (`String`, FK → `platform_features.key`).
- Add columns:
  - `enabled Boolean @default(true)` (existing `TICKETING` rows migrate as `enabled = true`, `source = 'ADMIN_OVERRIDE'`, `admin_override = 'NONE'` — wait: since Ticketing is now self-serve, existing enabled orgs simply become `enabled = true, source = 'MIGRATION_DATA', admin_override = 'NONE'`, so they keep Ticketing ON and can manage it normally, while Platform Admin can still `FORCE_DISABLE` any org!).
  - `source WorkspaceFeatureSource @default(DEFAULT)`
  - `adminOverride FeatureAdminOverride @default(NONE) @map("admin_override")`
  - `autoUnlockedReason String? @map("auto_unlocked_reason")`
  - `disabledAt DateTime? @map("disabled_at")`
  - `updatedById String? @map("updated_by_id") @db.Uuid`
  - `updatedAt DateTime @updatedAt @map("updated_at")`
- Make `enabledById` nullable (for system-seeded defaults & migrations where no human actor clicked a button).
- Unique constraint: `@@unique([workspaceId, featureKey])`, indexes on `[workspaceId]` and `[featureKey, enabled]`.

**New `AuditAction` enum values:**
- `PLATFORM_FEATURE_UPDATED`
- `PLATFORM_FEATURE_PUBLISHED`
- `PLATFORM_FEATURE_ROLLED_BACK`
- `WORKSPACE_FEATURE_OVERRIDE_SET`
- `WORKSPACE_FEATURE_AUTO_UNLOCKED`
*(Retaining existing `WORKSPACE_FEATURE_ENABLED` and `WORKSPACE_FEATURE_DISABLED`.)*

---

## 4. 5-Layer Feature Resolution Algorithm & Superadmin Preview Mode

All feature checks across API middleware, services, schedulers, and workspace hydration MUST call one shared service: **`FeatureResolverService`** (`src/core/features/feature-resolver.service.ts`).

### 4.1 Resolved Feature Output Shape

For every key in `FEATURE_CATALOG`, the resolver computes:

```ts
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
  /** A hard dependency that is not a parent is inactive (Layer 3b). */
  | 'DEPENDENCY_DISABLED'
  | 'WORKSPACE_DISABLED';

export interface ResolvedFeature {
  key: FeatureKeyId;
  parentKey: FeatureKeyId | null;
  /** Whether the feature is active for THIS caller in THIS workspace right now. */
  enabled: boolean;
  /** Whether the workspace's own saved toggle is on (before platform/superadmin gating). */
  workspaceEnabled: boolean;
  /** Current global platform lifecycle for transparency & admin badges. */
  lifecycle: FeatureLifecycle;
  /** Whether an Owner/Admin (or Superadmin in preview) can toggle this in Settings/Wizard.
   *  Always false for a sub-feature (InChange-managed) and for a default-locked module. */
  canToggle: boolean;
  /** Included by default for this workspace type and locked ON (§2.5). */
  defaultLocked: boolean;
  /** True when the feature should appear in Settings/Wizard (even if coming soon or admin preview). */
  visibleInSettings: boolean;
  /** True ONLY when caller is a superadmin using a non-PUBLISHED feature they opted into. */
  isAdminPreview: boolean;
  /** For a feature that is live only because a parent or dependency is in a
   *  superadmin preview: the nearest such key (e.g. INVOICING while a
   *  superadmin previews a rolled-back OBLIGATIONS). Drives the Admin Preview
   *  banner on dependent pages; null otherwise. */
  previewVia: FeatureKeyId | null;
  /** True if caller is a superadmin viewing an unpublished feature they may opt into. */
  adminPreviewAvailable: boolean;
  /** Effective admin override on this workspace (exposed to superadmins & in reason). */
  adminOverride: FeatureAdminOverride;
  source: WorkspaceFeatureSource;
  /** Populated whenever enabled === false. */
  reason?: FeatureBlockReason;
  statusMessage?: string | null;
  requires: FeatureKeyId[];
}
```

### 4.2 Exact Deterministic Evaluation Precedence

Given `(workspace, platformFeature, workspaceConfig, ownerPlan, actor)`:

1. **Workspace-Type Eligibility (Applies to Everyone, Including Superadmins):**
   - `eligible = (workspace.type === 'PERSONAL' && pf.allowPersonal) || (workspace.type === 'BUSINESS' && pf.allowBusiness)`
   - If `!eligible`: return `{ enabled: false, canToggle: false, visibleInSettings: false, isAdminPreview: false, reason: 'WORKSPACE_TYPE_UNSUPPORTED' }`.
   - *(Rationale: A `BUSINESS`-only module like `TICKETING` cannot be staffed on a `PERSONAL` workspace. Superadmins test `BUSINESS`-only features inside a `BUSINESS` workspace, or change `allowPersonal` in `/platform`.)*

2. **Core Locked Features (`pf.activationMode === 'CORE_LOCKED'`, i.e. `CASHBOOKS`):**
   - Always `{ enabled: true, workspaceEnabled: true, canToggle: false, visibleInSettings: true, isAdminPreview: false }`.

3. **Parent Cascade Check (If `pf.parentKey !== null`):**
   - Evaluate parent `P` first (with the same `actor`).
   - Note: Even if parent is currently disabled in the workspace, Settings still computes `visibleInSettings` based on platform rules so users know what sub-features exist once parent is enabled — but **`enabled` is forced to `false`** (`reason: 'PARENT_DISABLED'`) whenever `resolvedParent.enabled === false`.
   - A sub-feature's own saved row is never rewritten by its parent turning off (§2.3), so the parent coming back restores it.
   - A sub-feature always resolves `canToggle: false` (InChange-managed, §2.5).

3b. **Hard-Dependency Cascade (`DEPENDENCY_DISABLED`):**
   - For each key in `requires` that is not the parent (e.g. `INVOICING` → `OBLIGATIONS`, `INVENTORY.ITEM_RENTALS` → `INVENTORY`, `PROJECTS_TASKS.EXPENSE_CLAIMS` → `OBLIGATIONS`): if the resolved requirement is not `enabled` for this caller, the feature is `enabled: false, reason: 'DEPENDENCY_DISABLED'`.
   - `canToggle` and `visibleInSettings` come from the feature's own layers, so a workspace can still turn on both in one change.
   - The root cause is reported by `featureBlockedError`, which walks parents and requirements. A 403 on `/invoices` while `OBLIGATIONS` is force-disabled says *"Invoicing cannot be used because Receivables & payables has been turned off for this workspace by InChange."*
   - The cascade follows the same actor. A superadmin previewing a rolled-back `OBLIGATIONS` sees `INVOICING` live, with `previewVia: 'OBLIGATIONS'`. Regular users get `DEPENDENCY_DISABLED`.

4. **Platform Admin Per-Workspace `FORCE_DISABLE` Check:**
   - If `wsConfig.adminOverride === 'FORCE_DISABLE'`:
     - **Regular user (`!actor.isSuperAdmin`):** `{ enabled: false, canToggle: false, visibleInSettings: false, reason: 'ADMIN_FORCE_DISABLED' }`.
     - **Superadmin (`actor.isSuperAdmin`):** Still respects `FORCE_DISABLE` so the superadmin can accurately verify that a force-disabled workspace has the feature turned off (they can lift the override in `/platform` if desired).

5. **Platform Lifecycle Evaluation — Regular Users vs. Superadmins:**
   - **Case A — `pf.lifecycle === 'PUBLISHED'`:**
     - If `pf.activationMode === 'ADMIN_GRANT_ONLY'` and `wsConfig.adminOverride !== 'FORCE_ENABLE'`:
       - Regular user: `{ enabled: false, canToggle: false, visibleInSettings: false, reason: 'ADMIN_GRANT_REQUIRED' }`.
       - Superadmin: sees it as `adminPreviewAvailable: true, canToggle: true` (or can grant via `/platform`).
     - Else check Plan Layer (when `config.PLAN_LIMITS_ENFORCED === true` and `wsConfig.adminOverride !== 'FORCE_ENABLE'`):
       - If `!planMeetsMinimum(ownerPlan, pf.minPlan)`: `{ enabled: false, canToggle: false, visibleInSettings: true, reason: 'PLAN_REQUIRED' }`.
     - Else, if the feature is default-locked (top-level, not `CORE_LOCKED`, `defaultFor(workspace.type) === true`; §2.5):
       - `{ enabled: true, canToggle: false, defaultLocked: true, visibleInSettings: true }` regardless of the saved toggle.
     - Else:
       - `effective = wsConfig.enabled || wsConfig.adminOverride === 'FORCE_ENABLE'`.
       - `{ enabled: effective && parentEnabled, canToggle: wsConfig.adminOverride !== 'FORCE_ENABLE', visibleInSettings: true, isAdminPreview: false, reason: effective ? undefined : 'WORKSPACE_DISABLED' }`.

   - **Case B — `pf.lifecycle === 'ROLLED_BACK'` (Emergency Kill-Switch):**
     - **Regular user (`!actor.isSuperAdmin`):** ALWAYS `{ enabled: false, canToggle: false, visibleInSettings: false, reason: 'PLATFORM_ROLLED_BACK', statusMessage: pf.statusMessage }`. *(Overrides even `FORCE_ENABLE` so an emergency kill-switch immediately halts 100% of customer traffic!)*
     - **Superadmin (`actor.isSuperAdmin`):**
       - `visibleInSettings: true`, `canToggle: true`, `adminPreviewAvailable: true`.
       - `enabled = wsConfig.enabled && parentEnabled` (**MUST be explicitly enabled by toggle — NOT forced on automatically!**).
       - `isAdminPreview = enabled` (when `true`, UI renders an unmistakable *"Admin Preview · Rolled Back"* banner).

   - **Case C — `pf.lifecycle === 'BETA'`:**
     - **Regular user (`!actor.isSuperAdmin`):**
       - If `wsConfig.adminOverride === 'FORCE_ENABLE'`: behaves as live pilot (`enabled: wsConfig.enabled && parentEnabled`, `canToggle: true`, `visibleInSettings: true`).
       - Otherwise: `{ enabled: false, canToggle: false, visibleInSettings: false, reason: 'PLATFORM_BETA_RESTRICTED' }`.
     - **Superadmin (`actor.isSuperAdmin`):**
       - `visibleInSettings: true`, `canToggle: true`, `adminPreviewAvailable: true`.
       - `enabled = wsConfig.enabled && parentEnabled`, `isAdminPreview = enabled && wsConfig.adminOverride !== 'FORCE_ENABLE'`.

   - **Case D — `pf.lifecycle === 'COMING_SOON'`:**
     - **Regular user (`!actor.isSuperAdmin`):**
       - `{ enabled: false, canToggle: false, visibleInSettings: true, reason: 'PLATFORM_COMING_SOON', statusMessage: pf.statusMessage }`.
       - *(Frontend Rule: On native iOS `isNativeApp() === true`, collapse `reason === 'PLATFORM_COMING_SOON'` to hidden!)*
     - **Superadmin (`actor.isSuperAdmin`):**
       - `visibleInSettings: true`, `canToggle: true`, `adminPreviewAvailable: true`.
       - `enabled = wsConfig.enabled && parentEnabled`, `isAdminPreview = enabled`.

   - **Case E — `pf.lifecycle === 'HIDDEN'`:**
     - **Regular user (`!actor.isSuperAdmin`):**
       - `{ enabled: false, canToggle: false, visibleInSettings: false, reason: 'PLATFORM_HIDDEN' }`.
     - **Superadmin (`actor.isSuperAdmin`):**
       - `visibleInSettings: true`, `canToggle: true`, `adminPreviewAvailable: true`.
       - `enabled = wsConfig.enabled && parentEnabled`, `isAdminPreview = enabled`.

6. **Background Scheduler Evaluation (`actor = SYSTEM`):**
   - Schedulers evaluate with `isSuperAdmin = false`.
   - Therefore, any `ROLLED_BACK`, `HIDDEN`, `COMING_SOON`, or workspace-disabled feature is skipped automatically by background jobs (`attendanceScheduler`, `housingScheduler`, `targetsScheduler`, `goalsScheduler`, `deadlineScheduler`), preventing runaway batch work during incidents while still allowing interactive Superadmin testing via HTTP APIs!
   - `enabledWorkspaceIds(key, ids)` reads the rows for `key` **and its whole dependency chain** (parents and hard dependencies), so a job is also skipped through Layer 3/3b.
     - Today's jobs gate on `TIME_ATTENDANCE`, `HOUSING`, `PROJECTS_TASKS`, `TARGETS` and `GOALS`, none of which has requirements. A job added later for a feature that does (e.g. `INVOICING`) is skipped automatically whenever what it needs (`OBLIGATIONS`) is off or rolled back.
   - Person-scoped portals (§2.4) apply the same chain to global withdrawals. Borrowed item rentals close when `INVENTORY` is rolled back, even though `INVENTORY.ITEM_RENTALS` is no longer its child.

### 4.3 Multi-Member Workspace Safety for Superadmin Testing

Suppose a Superadmin enables an unpublished (`HIDDEN` or `ROLLED_BACK`) feature inside a Business workspace that also has regular staff members:
- Because resolution checks `actor.isSuperAdmin` on every request (`req.user` / re-verified DB flag):
  - The **Superadmin** sees the feature in navigation, forms, and APIs (with the *"Admin Preview"* banner).
  - **Non-admin staff** in that same workspace still receive `enabled: false` and `404`/`403` from API routes — zero accidental exposure to regular users!
- When the Superadmin toggles an unpublished feature ON in Settings/Wizard, the API sets `source: 'ADMIN_PREVIEW_TOGGLE'` and writes an `AuditLog` entry.
- On the frontend, the toggle card displays a warning pill before and after selection:
  - e.g., **`Unpublished · Admin Preview Only`** / **`Rolled Back · Admin Preview Only`** / **`Coming Soon · Admin Preview Only`** with tooltip *"Only platform superadmins can see and test this feature while it is not published."*

### 4.4 Caching & Multi-Pod Invalidation

- `PlatformFeature` rows are cached in-memory inside `FeatureResolverService` with a **30-second TTL** (at most ~20 small rows, ~4 KB total).
- Whenever a Superadmin mutates `/api/v1/platform/features/:key`, the service:
  1. Clears its local in-memory cache immediately.
  2. Publishes an invalidation event on Redis channel `inchange:platform-features:invalidate` (via existing `src/config/redis.ts`). All API pods subscribe and clear their local cache within milliseconds.
  3. If Redis is unavailable (e.g., local test env), the 30-second TTL still guarantees fast convergence without crashing.
- `WorkspaceFeature` rows are indexed by `(workspace_id, feature_key)` (unique index) and fetched in a single batched `findMany({ where: { workspaceId } })` per request (or memoized on `req.resolvedFeatures` per HTTP request lifecycle so middlewares + services never query twice in one request!).

---

## 5. API Contracts (Backend ↔ Frontend)

### 5.1 Zero-Extra-Request Hydration

1. **`GET /api/v1/workspaces`** (`workspaces.repository.ts` / `workspaces.service.ts`):
   - Returns every owned & member workspace with:
     - `resolvedFeatures: Record<FeatureKeyId, ResolvedFeature>` (computed for the requesting user, incorporating `user.isSuperAdmin`!)
     - Preserves backward-compatible `features: { feature: string; enabledAt: string }[]` (containing enabled feature keys) during rollout so older mobile clients do not break.
2. **`GET /api/v1/users/me`** (`users.service.ts`):
   - Extends existing response with lightweight person-scoped counterparty portal summary:
     ```json
     {
       "platform": { "manualContactsEnabled": false },
       "portals": {
         "hasTenancies": false,
         "hasWorkDocuments": false,
         "pendingSharedEntries": 0,
         "pendingPeerLinks": 0,
         "pendingStockRequests": 0,
         "activeOrPendingBorrowedRentals": 0
       }
     }
     ```
   - Computed in parallel with existing profile queries using indexed `exists`/`count` queries.
   - `isReferralAgent: boolean` says whether the person has a referral section. The client asks for `GET /workspaces/:id/referrals` only when it is not `false`; for everyone else that endpoint answers 404 by design.

### 5.2 Workspace Feature Management Endpoints

- **`GET /api/v1/workspaces/:workspaceId/features`**
  - Auth: `authenticate` + `requireWorkspaceMember()`
  - Returns `{ workspaceId, workspaceType, features: ResolvedFeature[], catalogMeta: ... }` (catalog metadata includes display group, labels, descriptions, parentKey, requires, quickSetupCapabilities).
- **`PATCH /api/v1/workspaces/:workspaceId/features`**
  - Auth: `authenticate` + `requireWorkspaceMember({ requiredPermission: WorkspacePermission.UPDATE_WORKSPACE })` (Owner/Admin on Business; Owner on Personal).
  - Body:
    ```json
    {
      "changes": [
        { "featureKey": "INVOICING", "enabled": true },
        { "featureKey": "OBLIGATIONS", "enabled": true }
      ],
      "cascadeDependents": true
    }
    ```
  - Server validation:
    - Rejects `CORE_LOCKED` toggles (`400 FEATURE_CORE_LOCKED`).
    - Rejects any sub-feature change, on or off, superadmins included (`403 SUB_FEATURE_ADMIN_ONLY`, §2.5).
    - Rejects switching off a default-locked module, or anything one requires (`403 FEATURE_DEFAULT_LOCKED`).
    - Rejects turning on a module whose missing requirement only InChange can restore (`403 FEATURE_DEPENDENCY_UNAVAILABLE`, naming the dependency and its reason).
    - Rejects workspace-type ineligible keys (`400 PERSONAL_WORKSPACE_UNSUPPORTED`).
    - Rejects `FORCE_DISABLE` overrides (`403 FEATURE_ADMIN_DISABLED`).
    - Rejects non-`PUBLISHED` keys unless caller is `isSuperAdmin` (or `BETA` with `FORCE_ENABLE`).
    - Validates final state has no unmet hard dependencies (auto-cascades disable of top-level dependents when `cascadeDependents: true`). A parent turning off leaves its sub-features' rows untouched (§2.3).
    - Writes `AuditLog` (`WORKSPACE_FEATURE_ENABLED` / `WORKSPACE_FEATURE_DISABLED`) and returns updated `resolvedFeatures`.

### 5.3 Business Workspace Creation Endpoint (Unified Wizard)

- **`GET /api/v1/features/setup-catalog?workspaceType=BUSINESS`**
  - Auth: `authenticate`
  - Returns the feature picker catalog for a **brand-new** workspace (incorporating `PlatformFeature` defaults, lifecycles, dependencies, quick-setup schemas, and superadmin preview items when `user.isSuperAdmin === true`).
- **`POST /api/v1/workspaces`** (Backward-compatible extension of `CreateWorkspaceDto`)
  - Existing `{ name, type: 'BUSINESS', defaultCurrency }` continues to work identically (seeds platform `defaultBusiness` features automatically — preserving backward compatibility for older iOS binaries and existing tests!).
  - Extended optional fields for the new Business Setup Wizard:
    ```json
    {
      "name": "Savannah Hardware Ltd",
      "type": "BUSINESS",
      "defaultCurrency": "UGX",
      "timezone": "Africa/Kampala",
      "profile": {
        "phone": "+256700000000",
        "addressLine1": "Kampala Road"
      },
      "selectedFeatures": [
        "INVOICING",
        "INVENTORY",
        "TICKETING"
      ],
      "quickSetup": {
        "branding": { "accentColor": "#0F766E" },
        "invoicing": { "template": "modern", "defaultTerms": "Net 14 days" },
        "ticketing": { "provisionDefaultDesk": true, "gateCashbookName": "Gate Sales" },
        "attendance": { "dayBoundaryMinutes": 0, "geofenceEnforcement": "OFF" }
      }
    }
    ```
  - `name` is normalized (trimmed, whitespace collapsed) and must be unused among the caller's active business workspaces (`409 DUPLICATE_WORKSPACE_NAME`, §2.5). `PATCH /workspaces/:id` applies the same rule to a rename, scoped to the workspace's owner.
  - `selectedFeatures` lists **top-level modules** (Phase 7):
    - Default-locked modules (`OBLIGATIONS`, `TARGETS`, `GOALS`) are always included, whether named or not.
    - Every eligible sub-feature is saved from its platform default (ON) whether its parent was selected or not. Under an unselected parent it rests dormant until the parent is turned on.
    - Sub-features named by older clients are accepted and ignored.
    - The catalog returns `defaultLocked` and `subFeature` per item; a sub-feature is never `selectable`.
  - Executes atomically in one `prisma.$transaction`: creates Workspace → Member (`OWNER`) → Profile → Accounting/Wallets/Default Cashbook → `WorkspaceFeature` rows (validated against dependencies, platform lifecycle, and superadmin preview rules) → conditional `quickSetup` rows (strictly ignoring or rejecting `quickSetup.invoicing` if `INVOICING` wasn't selected, etc.!). Returns workspace with `resolvedFeatures` populated.

### 5.4 Platform Superadmin Endpoints (`/api/v1/platform/features`)

Protected by `authenticate` + `requireSuperAdmin()`:
- **`GET /api/v1/platform/features`** — Lists all `PlatformFeature` rows with hierarchy metadata, `enabledWorkspaceCount` (Personal vs. Business), and `overrideCount`.
- **`PATCH /api/v1/platform/features/:featureKey`**
  - Body: `{ lifecycle?, allowPersonal?, allowBusiness?, defaultPersonal?, defaultBusiness?, minPlan?, statusMessage?, rollbackReason? }`.
  - Validation: `lifecycle === 'ROLLED_BACK'` requires non-empty `rollbackReason`; `CASHBOOKS` (`CORE_LOCKED`) cannot be unpublished or rolled back; parent-child lifecycle warning returned if parent is rolled back while children are published (children cascade off automatically in resolver).
  - Clears feature cache + publishes Redis invalidation + writes `AuditLog`.
- **`PATCH /api/v1/platform/workspaces/:workspaceId/features`** *(upgraded existing route)*
  - Body: `{ featureKey: FeatureKeyId, adminOverride: 'NONE' | 'FORCE_ENABLE' | 'FORCE_DISABLE', reason?: string }`.
  - Supports **every** toggleable feature key (including turning OFF `TICKETING` or any other module for a specific workspace, or force-enabling a `BETA` feature for a pilot workspace). Writes `AuditLog`.

### 5.5 Standard Error Responses

- **Disabled feature (known to caller's tier, e.g., `WORKSPACE_DISABLED`, `PLAN_REQUIRED`, `PLATFORM_ROLLED_BACK`, `ADMIN_FORCE_DISABLED`):**
  - HTTP **`403 Forbidden`**:
    ```json
    {
      "success": false,
      "code": "FEATURE_DISABLED",
      "message": "Inventory is not enabled for this workspace.",
      "details": {
        "feature": "INVENTORY",
        "reason": "WORKSPACE_DISABLED",
        "statusMessage": null
      }
    }
    ```
- **Hidden / unpublished feature accessed directly by a non-superadmin (`PLATFORM_HIDDEN`, `PLATFORM_BETA_RESTRICTED`, `ADMIN_GRANT_REQUIRED`):**
  - HTTP **`404 Not Found`** (prevents probing unreleased features).
- **Feature management refusals (Phase 7):**

  | Status | Code | When |
  | :--- | :--- | :--- |
  | 403 | `SUB_FEATURE_ADMIN_ONLY` | Any workspace switch of a sub-feature. |
  | 403 | `FEATURE_DEFAULT_LOCKED` | Switching off a default-locked module, or what it requires. |
  | 403 | `FEATURE_DEPENDENCY_UNAVAILABLE` | Turning on a module whose requirement is force-disabled, rolled back, hidden, plan-locked, or otherwise platform-blocked. `details: { feature, dependency, reason, missing }`. |
  | 400 | `FEATURE_DEPENDENCY_VIOLATION` | The requirement is merely off and can be turned on in the same change. |
  | 409 | `DUPLICATE_WORKSPACE_NAME` | Creating or renaming a business workspace to a name its owner already uses. `details: { name }`. |
- **Ticketing `/access` exception preserved:** `GET /api/v1/workspaces/:workspaceId/ticketing/access` keeps `{ reportDisabled: true }` returning `200 { enabled: false, capabilities: [] }` so the header check stays clean and network-quiet.

---

## 6. User Flows & UX Specifications

### 6.1 Personal Account Flow
1. On signup (`AuthService.register` / OAuth), Personal workspace seeds `WorkspaceFeature` rows from `PlatformFeature` where `allowPersonal === true`:
   - ON by default: `CASHBOOKS` (Core), `CASHBOOKS.SHARED_ENTRIES`, `CASHBOOKS.RECEIPTS`, `OBLIGATIONS` *(locked)*, `OBLIGATIONS.PEER_LINKS`, `TARGETS` *(locked)*, `GOALS` *(locked)*.
   - OFF by default (opt-in): `INVOICING`, `ACCOUNTING`, `INVENTORY`, `INVENTORY.ITEM_RENTALS`, `HOUSING` and `PROJECTS_TASKS`, wherever `allowPersonal` is on.
   - Their sub-features (`INVOICING.CATALOG`, `INVENTORY.STOCK_TRANSFERS`) are saved ON and stay dormant until the parent is turned on.
2. Under **Workspace Settings → Features & Modules** (`/settings?section=features`):
   - **"Included with your workspace"**: `Cashbooks & Wallets` (core) and every default-locked module (`Receivables & payables`, `Targets`), each with an **Included** badge and no switch. *(Phase 7: the *"Customize capabilities ▸"* accordion was removed.)*
   - **Module Toggle Cards**: Clean grouped cards (*Finance & Sales*, *Operations*, *Property*) for the selectable modules, including `Item rentals` and `Expense claims` as modules of their own. A module with sub-features shows a read-only *"Includes: …"* line; sub-features have no switch (§2.5).
   - **Superadmin View**: If `profile.isSuperAdmin === true`, unpublished/rolled-back/coming-soon features appear in the same list with an amber pill (**`Unpublished · Admin Preview`** / **`Rolled Back · Admin Preview`** / **`Coming Soon · Admin Preview`**) and a normal opt-in toggle switch.

### 6.2 Unified 3-Step Business Workspace Setup Wizard
Replaces the 3 duplicated modals in `AppSidebar.tsx`, `AppHeader.tsx`, and `CashbooksPage.tsx` with one shared component (`src/components/workspaces/CreateBusinessWizard.tsx`):

- **Step 1 — Business Details:** Business Name, Base Currency, Timezone, optional Logo & Contact Phone/Address.
  - The name is checked inline against the user's own business workspaces (same normalization, ignoring case).
  - A server `409 DUPLICATE_WORKSPACE_NAME` is shown on the name field without closing the wizard, which returns to Step 1.
- **Step 2 — Choose Features for Your Business:**
  - Optional 1-click starter presets (*General Business*, *Retail / Shop*, *Services / Agency*, *Property / Landlord*, *Venue / Events*):
    - Each starts from the clean defaults, then ticks its optional modules (e.g. *General Business* ticks Invoicing and Accounting).
    - The user can customize freely afterwards.
  - Default-locked modules are shown under *"Included with your workspace"*, not as checkboxes.
  - Pre-checked defaults loaded from `GET /api/v1/features/setup-catalog?workspaceType=BUSINESS`.
  - Self-serve optional modules including **Ticketing** (unchecked by default), **Inventory**, **Housing**, **Projects & Tasks**, **Time & Attendance**, **Developer API**.
  - Live dependency feedback:
    - Ticking a module also ticks the selectable modules it requires (ticking `Item rentals` ticks `Inventory`; ticking `Expense claims` ticks `Projects & tasks`).
    - Unticking a requirement unticks the modules that need it, with a notice (unticking `Inventory` unticks `Item rentals`).
    - `Receivables & payables` is default-locked, so it is included rather than ticked and never unticked here. The cascade reaches it only if InChange turns its default off; unticking it would then untick `Invoicing` and `Expense claims`.
  - *(Phase 7)* There are no sub-feature checkboxes:
    - a checked module shows a read-only *"Includes: …"* line, and its sub-features come with it;
    - `Item rentals` and `Expense claims` are module cards of their own, which need Inventory / Projects & tasks.
  - **Superadmin Preview:** Unpublished modules appear with clear **`Admin Preview`** pills if the creator is a superadmin; regular users only see `PUBLISHED` (and `COMING_SOON` non-interactive cards on Web/Android; hidden on iOS).
- **Step 3 — Conditional Quick Setup (Dynamic):**
  - Renders **only** the setup cards matching features selected in Step 2 (if none apply, Step 3 is skipped automatically and Step 2's CTA becomes *"Create Business"*):
    - `INVOICING` selected → **Invoice Customization** (Logo preview/upload, Template selector, Accent color, Default Terms/Footer). *Never shown if `INVOICING` is unselected!*
    - `TICKETING` selected → **Ticket Desk Quick Provision** (Toggle *"Create a dedicated 'Gate Sales' cashbook & revenue category now"* or configure later).
    - `TIME_ATTENDANCE` selected → **Attendance Basics** (Workday start/end & geofence toggle).
  - Other modules (`INVENTORY`, `HOUSING`, `PROJECTS_TASKS`, …) have no Step 3 card; they are set up from their own pages after creation. `Item rentals` and `Expense claims` are chosen as modules of their own in Step 2.
  - Always includes a *"Skip quick setup & finish"* button. Every setting remains editable later in Workspace Settings.

### 6.3 Auto-Unlocking Matrix (Invites & Cross-Account Actions)

| Trigger | Auto-Unlock Pattern | Exact Behavior |
| :--- | :--- | :--- |
| **Workspace Member Invite / Cashbook Member Share / Task or Target Assignment** | **Pattern A — Inherit Business Workspace** | Accepting adds the user to the Business workspace; when switched to that workspace, they use its enabled features (subject to RBAC). Personal workspace is untouched. |
| **Peer-Link Loan Proposal** accepted into Workspace W | **Pattern B — Auto-Unlock on Accept** | Inbox surfaces if `pendingPeerLinks > 0`. If `OBLIGATIONS` or `OBLIGATIONS.PEER_LINKS` is OFF in W (and platform allows it), accept dialog states *"Accepting will turn on Obligations (Peer Links) in [W]"* and backend atomically enables them (`source: 'AUTO_UNLOCK'`, `autoUnlockedReason: 'PEER_LINK_ACCEPTED'`). |
| **Shared Entry** accepted into Workspace W | **Pattern B — Auto-Unlock on Accept** | Header inbox badge surfaces whenever `pendingSharedEntries > 0` (unless `CASHBOOKS.SHARED_ENTRIES` is globally `ROLLED_BACK`/`HIDDEN`). Accepting into W auto-enables `CASHBOOKS.SHARED_ENTRIES` in W if disabled. |
| **Stock Transfer Request** fulfilled from Workspace W | **Pattern B — Auto-Unlock on Accept** | Vendor picks destination workspace; if `INVENTORY` or `INVENTORY.STOCK_TRANSFERS` is OFF but eligible in W, prompts & auto-enables on confirm. |
| **Housing Tenancy Invite**, **Workforce Document Link**, **Item Rental Borrower Agreement** | **Pattern C — Counterparty Portal Auto-Surface** | Automatically surfaces `/my-tenancies`, `/profile/work-documents`, or borrower rental view in navigation whenever the user has ≥1 invite/active record — **without** turning on Landlord, Workforce HR, or Inventory management modules in their personal workspace! |

**Hard Auto-Unlock Guardrail:** Auto-unlock NEVER overrides `PLATFORM_ROLLED_BACK`, `PLATFORM_HIDDEN`, `ADMIN_FORCE_DISABLE`, or `WORKSPACE_TYPE_UNSUPPORTED`.

### 6.4 Native iOS & Store Compliance Rules

- When `isNativeApp() === true`:
  - `reason === 'PLATFORM_COMING_SOON'` → hidden completely (no "Coming Soon" teaser cards).
  - `lifecycle === 'BETA'` → never display a `"BETA"` badge (only render silently if enabled via `FORCE_ENABLE` pilot).
  - `reason === 'PLAN_REQUIRED'` (while IAP is not launched) → hidden completely (no external checkout or paid-plan upgrade prompts).
- All existing checks in `INCHANGE_CLIENT/scripts/verify-ios-release.mjs` and `src/lib/native/ios-compliance.test.tsx` MUST remain green; add unit tests proving `COMING_SOON` and `PLAN_REQUIRED` collapse cleanly on `isNativeApp() === true`.
- `ReviewAccountDemoSeeder` (`src/modules/platform/review-account-demo.seed.ts`) MUST explicitly ensure all features demonstrated by its seeded data (`OBLIGATIONS`, `TARGETS`, `INVOICING`, `INVOICING.CATALOG`, `INVENTORY`, `HOUSING`, `ACCOUNTING`, `PROJECTS_TASKS`, `TIME_ATTENDANCE`) are enabled on the Apple & Google Play review demo workspaces.

---

## 7. Complete Cross-Feature Decoupling Map (File-by-File Checklist)

### 7.1 Backend Routes & Middleware (`requireFeature(...)`)

| Feature Key | Router(s) to Guard (`src/routes/index.ts` & module routes) | Notes |
| :--- | :--- | :--- |
| `CASHBOOKS.SHARED_ENTRIES` | `shared-entries.routes.ts` (inbox & actions; person-scoped check checks global lifecycle, accept checks destination workspace), `entries.routes.ts` (`/:entryId/sharing/*`) | Outbound `syncSharedEntry()` checks sender workspace feature |
| `CASHBOOKS.RECEIPTS` | `entries.routes.ts` (`/:entryId/receipt/*`) | Uses core workspace branding |
| `OBLIGATIONS` | `obligations.routes.ts`, `workspaceObligationsRouter` | Historical settlement on existing `entry.obligationId` still allowed internally |
| `OBLIGATIONS.PEER_LINKS` | `peerLinksCashbookRouter`, `peerLinksRouter` (person-scoped checks global lifecycle; propose/accept checks workspace) | Requires `OBLIGATIONS`. `GET /peer-links/users/lookup` stays here for app versions already installed; everything else uses the core `GET /users/lookup` (§7.4) |
| `TARGETS` | `targets.routes.ts` | Leaf module |
| `GOALS` | `goals.routes.ts` | Leaf module. Checks `TARGETS` for money and `PROJECTS_TASKS` for a linked project ([goals](goals-architecture.md) §5) |
| `INVOICING` | `invoicing.routes.ts` (keep `/invoice-logos` public router **unguarded** so already-emailed customer logos still load!) | Requires `OBLIGATIONS` |
| `INVOICING.CATALOG` | `catalog.routes.ts` | Requires `INVOICING` |
| `ACCOUNTING` | `chart-of-accounts.routes.ts`, `ledger-reports.routes.ts` | Silent `PostingService` continues running regardless |
| `INVENTORY` | `inventory.routes.ts` (items/stock/analytics), `units-of-measure.routes.ts`, `item-categories.routes.ts` | — |
| `INVENTORY.STOCK_TRANSFERS` | `agreements.routes.ts` (stock-request routes) | Requires `INVENTORY` |
| `INVENTORY.ITEM_RENTALS` | `inventory.routes.ts` (rental sub-routes), `agreements.routes.ts` (rental-agreement routes), item-rental branch of `rental-issues.routes.ts` | Requires `INVENTORY` |
| `HOUSING` | `housingWorkspaceRouter` (`/workspaces/:workspaceId/housing`); tenant router (`/housing`) checks global `HOUSING` lifecycle only (not tenant's personal workspace toggle) | Decoupled to `VIEW_HOUSING`/`MANAGE_HOUSING` in Phase 0 |
| `PROJECTS_TASKS` | `projects.routes.ts`, `tasks.routes.ts` | — |
| `PROJECTS_TASKS.EXPENSE_CLAIMS` | `expense-claims.routes.ts` | Business-only; requires `PROJECTS_TASKS` + `OBLIGATIONS` |
| `TIME_ATTENDANCE` | `time-tracking.routes.ts`, `attendance.routes.ts` (core sessions/schedules/sites/presence/flags), `/me/attendance` (global check) | Business-only |
| `TIME_ATTENDANCE.LEAVE_OVERTIME` | Leave, overtime, holiday & work-report sub-routes in `attendance.routes.ts` | Requires `TIME_ATTENDANCE` |
| `TICKETING` | `ticketing.routes.ts` (via refactored `requireTicketing()` delegating to `FeatureResolverService`) | Business-only, Self-Serve (OFF by default) |
| `TICKETING.MEMBERSHIPS` | `/membership-tiers*`, `/memberships*`, `/analytics/memberships` in `ticketing.routes.ts` | Requires `TICKETING` |
| `DEVELOPER_API` | `api-keys.routes.ts`, `integration.routes.ts`, `cashbooks.routes.ts` (`/:cashbookId/integration/activate`) | Business-only; `integration` checks owning workspace's `DEVELOPER_API` feature on API-key auth! |

### 7.2 Backend Cross-Service Write Guards & Scheduler Filters

- **`EntriesService` (`src/modules/entries/entries.service.ts`):**
  - On `createEntry` / `updateEntry`: if `dto.inventoryItems?.length > 0`, assert `INVENTORY` enabled; if `dto.obligationId` is supplied on a brand-new link and `OBLIGATIONS` is disabled, allow settling an *already-open* historical obligation (optional grace) OR reject new non-existing links; skip creating *new* `SharedEntry` offers in `syncSharedEntry()` when `CASHBOOKS.SHARED_ENTRIES` is disabled on sender workspace (still cancel pending offers on reversal/edit!).
  - On `reverseEntryWithin` / `deleteEntry`: ALWAYS allow `reverseInventoryForReference`, `syncInvoiceFromObligation`, `RENT_RECEIPT_IMMUTABLE` check, and pending shared-entry cancellation regardless of toggle state!
- **`AccountTransactionsService` (`src/modules/account-transactions/account-transactions.service.ts`):** Reject `dto.inventoryItems` when `INVENTORY` is disabled (keep reversal cleanup intact).
- **`ObligationsService` (`src/modules/cashbook-obligations/`):** Reject `dto.inventoryItems` when `INVENTORY` is disabled.
- **`InvoicingService` & `CatalogService`:** Reject `inventoryItemId` when `INVENTORY` is disabled; reject `lineType === 'RENTAL'` when `INVENTORY.ITEM_RENTALS` is disabled; reject `productServiceId`/`taxId` creation when `INVOICING.CATALOG` is disabled.
  - **Sending** checks the stock lines again, because sending is what deducts stock and starts a rental: a draft written before `INVENTORY` or `INVENTORY.ITEM_RENTALS` went off is refused and stays a draft. Rewritten without those lines it goes out normally. Catalogue products and taxes on a draft are plain amounts by then, so they are not checked again. Voiding and paying are never checked.
- **Accepting what somebody else proposed (`assertCounterpartyFeature`):** Accepting a loan or a rental contract writes into the proposer's workspace too (a receivable or payable; a rental and its stock). The proposer must therefore still have `OBLIGATIONS.PEER_LINKS` or `INVENTORY.ITEM_RENTALS`. The person accepting is told so in words meant for them, without the reason. Declining and cancelling stay open, so reserved stock can always be released. Receiving stock that was already sent stays open as well: it is physically on its way.
- **`TicketingConfigService`:** Reject creating or changing a `MEMBERSHIP` offer when `TICKETING.MEMBERSHIPS` is disabled (deleting one stays possible).
- **`TimeTrackingService` & `AttendanceService`:** Reject `taskId`/`projectId` time entries and `allowTaskSiteClockIn` when `PROJECTS_TASKS` is disabled.
- **`MembersService` (`src/modules/members/members.service.ts`):** Reject assigning `staffTag: TICKETING` when `TICKETING` is disabled on the workspace (existing staff tags remain readable/clearable!).
- **Background Schedulers (`src/jobs/`):**
  - `attendanceScheduler.ts`: Filter `closeCompletedDays()` and session sweeps to workspaces where `TIME_ATTENDANCE` is effectively enabled (`isSuperAdmin = false`).
  - `housingScheduler.ts`: Filter tenancies to landlord workspaces where `HOUSING` is effectively enabled.
  - `targetsScheduler.ts`: Filter targets to workspaces where `TARGETS` is effectively enabled.
  - `goalsScheduler.ts`: Filter goals to workspaces where `GOALS` is effectively enabled.
  - `deadlineScheduler.ts`: Filter tasks to workspaces where `PROJECTS_TASKS` is effectively enabled.

### 7.3 Frontend Dynamic Decoupling Checklist (`INCHANGE_CLIENT`)

- **Core Hooks & Guards:**
  - `src/types/features.ts`, `src/hooks/useWorkspaceFeatures.ts`, `src/components/features/FeatureGate.tsx`, `src/components/features/RequireFeature.tsx`, `src/components/features/AdminPreviewBanner.tsx`.
  - `src/hooks/useWorkspaceNavigation.ts`: On workspace switch, if current route belongs to a feature disabled in the target workspace (including `/housing/*`, `/team/workers/*`, `/developer`, `/inventory/*`, `/invoice/*`, `/ticketing/*`, `/projects/*`, `/tasks/*`, `/time-tracking`, `/accounting`, `/reports`, `/targets`, `/obligations`, `/rentals`), navigate cleanly to `/cashbooks`. A page about one record of the old workspace (`/inventory/:id/movements`, `/projects/:id`, `/team/workers/:id`, …) goes to its list instead when the feature is on in the new one. `WorkspaceOutlet` holds the page back until that is settled, so the new workspace is never asked for the old one's record.
- **Navigation (`navConfig.ts`, `useAppNavigation.ts`, `AppSidebar.tsx`, `MobileBottomNav.tsx`):**
  - Add `feature?: FeatureKeyId` and `portalKey?: keyof UserPortals` to `NavItem`.
  - Wait until `resolvedFeatures` is loaded alongside `workspaceType` + `role` → zero sidebar flash.
  - Hide empty `NAV_SECTIONS` automatically; `MOBILE_PRIMARY_LIMIT = 4` dynamically fills from enabled items only.
- **Dashboard (`src/pages/Dashboard/Home.tsx`):**
  - Always render Wallets KPIs + Cashbooks count + Recent Cashbooks.
  - Gate Inventory 4 KPI cards, 3 ApexCharts, interval selector, Low-Stock alerts, **and** the 3 Inventory query hooks (`enabled: canUseInventory`) behind `INVENTORY`.
  - Gate `<TargetsStrip />` behind `TARGETS`.
  - Make subtitle dynamic (e.g., *"Workspace financial overview"* when `INVENTORY` is OFF).
- **Cashbooks & Entries (`CashbooksPage.tsx`, `BookDetailPage.tsx`, `CashEntryPanel.tsx`, `EntryDetailPanel.tsx`):**
  - `CashbooksPage.tsx`: Gate `<TargetsStrip />` behind `TARGETS`; show "Manage Team" only on `BUSINESS` workspaces.
  - `BookDetailPage.tsx`: Gate `Partial` / `ObligationDialog` (both desktop & mobile!) behind `OBLIGATIONS` + permission; gate `Reports` link behind `ACCOUNTING`; gate `<SharedEntriesButton />` behind `CASHBOOKS.SHARED_ENTRIES || portals.pendingSharedEntries > 0`.
  - `CashEntryPanel.tsx`: Gate `Partial` mode toggle behind `OBLIGATIONS`; gate Inventory link button + `useInventoryItems({ enabled: isInventoryOn })` behind `INVENTORY`; dynamically update expander label; gate shared-entry contact notice behind `CASHBOOKS.SHARED_ENTRIES`; gate Save & Receipt actions behind `CASHBOOKS.RECEIPTS`.
  - `EntryDetailPanel.tsx`: Gate `<EntrySharingStatus />` behind `CASHBOOKS.SHARED_ENTRIES` (or if entry already has a sharing record); gate Receipt button behind `CASHBOOKS.RECEIPTS`.
- **Invoicing & Catalog (`CreateInvoice.tsx`, `InvoiceDetails.tsx`, `ProductPanel.tsx`, `InvoiceSettings.tsx`):**
  - Gate inventory picker & `InventoryItemDialog` behind `INVENTORY`; gate `?mode=rental` and rental line fields behind `INVENTORY.ITEM_RENTALS`; gate product/tax pickers behind `INVOICING.CATALOG`.
- **Header (`AppHeader.tsx`):**
  - Gate active timer pill (`useActiveTimer`) behind `TIME_ATTENDANCE`; gate `TicketDeskButton` behind `TICKETING`; gate `SharedEntriesButton` behind `CASHBOOKS.SHARED_ENTRIES || portals.pendingSharedEntries > 0`; render subtle `<AdminPreviewBanner />` whenever the active route's feature has `isAdminPreview === true`.
- **Settings (`BusinessSettingsPage.tsx`, `BookSettingsPage.tsx`, `StoragePanel.tsx`):**
  - Add `features` tab (`Features & Modules`) to `BusinessSettingsPage.tsx`; gate `invoices` tab behind `INVOICING`; expose shared Workspace Branding (logo/accent) inside `WorkspaceDetailsForm` (`details` tab).
  - Gate `integration` tab in `BookSettingsPage.tsx` behind `DEVELOPER_API`.
  - Filter `StoragePanel.tsx` category chips to enabled features OR categories with `bytes > 0`.
- **Other Cross-Links:**
  - `TeamPage.tsx` / `MemberInfoPage.tsx`: Gate Workforce links behind `WORKFORCE_HR`; gate `StaffTagSelect` TICKETING option behind `TICKETING`.
  - `TaskDetail.tsx`: Gate Expense Claims section behind `PROJECTS_TASKS.EXPENSE_CLAIMS`.
  - `TimeTracking/MyWork.tsx` & `Settings.tsx`: Gate task/project pickers & `allowTaskSiteClockIn` behind `PROJECTS_TASKS`; gate Leave/Overtime/Reports tabs behind `TIME_ATTENDANCE.LEAVE_OVERTIME`.
  - `Reports/index.tsx`: Gate `aging` tab behind `OBLIGATIONS || INVOICING`.
  - `Housing/index.tsx`: Gate "Item rentals" cross-link behind `INVENTORY.ITEM_RENTALS`; gate "My tenancies" cross-link behind `portals.hasTenancies`.
  - `Ticketing/index.tsx`: Gate `memberships` tab behind `TICKETING.MEMBERSHIPS`.

### 7.4 Rules for Features That Use Each Other

- **A list from another feature is asked for on purpose.** `useAgreements`, `usePeerLinks` and `useObligations` fetch nothing unless the caller says so. Many screens need only their actions (propose, accept, record), and a list fetched along the way is refused when its feature is off.
- **What several features share belongs to none of them.** `GET /users/lookup?email=` finds an account by exact email for loan proposals, stock requests and rental contracts. It needs a signed-in user and no feature, so withdrawing Peer Links leaves the other two working.
- **An optional extra never blocks the main action.** Creating an inventory item with `createProductService` while `INVOICING.CATALOG` is off creates the item without a catalogue product.
- **A record's own workspace decides, not the open one.** Dialogs opened on a cashbook or an entry check features against that book's workspace.
- **The check for all of this** is `src/test/crossFeatureRequests.test.tsx` in the client. It renders each page with only the features it needs, against a stand-in server that refuses the rest, and fails if anything was refused. Add a row for every new page.

---

## 8. Data-Aware Backfill Migration & Safe Rollout Strategy

An idempotent, insert-only backfill (`src/core/features/feature-backfill.ts`) guarantees that **zero existing users lose access to data they already created**.

**It runs automatically at boot** (`src/core/features/feature-backfill-boot.ts`, called from `server.ts` right after the catalog bootstrap):
- Exactly one pod runs it: a transaction-scoped Postgres advisory lock (`pg_try_advisory_xact_lock`) picks the winner; every other pod skips immediately and boots on.
- A `platform_settings` marker (`workspace_feature_backfill`) records a fingerprint of the catalog's feature keys on completion. Every later boot is a single marker read — until a release adds a key, which changes the fingerprint and runs the backfill once more so every workspace gets a row for the new key.
- Non-fatal: if it fails or is still running, a workspace without a row for a feature resolves to the platform default for its type, and the next boot retries (the marker is only written on completion).
- It can also be run by hand: `npm run features:backfill` (skips when the marker matches) or `npm run features:backfill -- --force`.

Steps:
1. Seed/sync all 22 canonical rows into `platform_features` from `FEATURE_CATALOG` (`WORKFORCE_HR` seeded as `HIDDEN`; all live modules seeded as `PUBLISHED`; `TICKETING` seeded as `PUBLISHED`, `allowPersonal: false`, `allowBusiness: true`, `defaultBusiness: false`). Existing rows are never overwritten.
2. For every `Workspace` — **active and deactivated alike**, so a workspace that is reactivated later comes back with the modules its data needs:
   - Inspect real data presence per feature (batched `GROUP BY workspace_id` queries — O(1) queries, not N+1!):
     - `OBLIGATIONS`: `cashbook_obligations` count > 0
     - `OBLIGATIONS.PEER_LINKS`: `peer_links` count > 0
     - `TARGETS`: `targets` count > 0
     - `GOALS`: `goals` count > 0
     - `INVOICING`: `invoices` count > 0
     - `INVOICING.CATALOG`: `products_services` or `taxes` count > 0
     - `INVENTORY`: `inventory_items` count > 0
     - `INVENTORY.STOCK_TRANSFERS`: `stock_transfers` count > 0
     - `INVENTORY.ITEM_RENTALS`: `inventory_rentals` or `rental_agreements` count > 0
     - `HOUSING`: `housing_properties` or `housing_tenancies` count > 0
     - `PROJECTS_TASKS`: `projects` or `tasks` count > 0
     - `PROJECTS_TASKS.EXPENSE_CLAIMS`: `task_expense_claims` count > 0
     - `TIME_ATTENDANCE`: `work_sessions` or `time_entries` count > 0
     - `TIME_ATTENDANCE.LEAVE_OVERTIME`: `leave_requests` or `overtime_requests` count > 0
     - `TICKETING`: existing `workspace_features` row for `TICKETING` (migrated as `enabled: true, source: 'MIGRATION_DATA'`)
     - `TICKETING.MEMBERSHIPS`: `memberships` or `membership_tiers` count > 0 (or default ON when `TICKETING` is ON)
     - `DEVELOPER_API`: `api_keys` count > 0 or `cashbooks` with `book_ref IS NOT NULL`
     - `ACCOUNTING`: `journal_entries` with `source_type = 'MANUAL'` or `fiscal_periods` count > 0
   - For each workspace-type-eligible feature:
     - If already migrated (`TICKETING`) or has data > 0 → upsert `enabled: true, source: 'MIGRATION_DATA'` (and ensure any hard dependencies + parent are also `enabled: true`!).
     - Otherwise → upsert `enabled: defaultForWorkspaceType, source: 'DEFAULT'`.
3. Re-run `ReviewAccountDemoSeeder` check so Apple & Google Play review workspaces have every demonstrated feature explicitly enabled.

**Migration `0044_feature_refinements_and_unique_business_name` (Phase 7):**
1. `platform_features`:
   - `parent_key = NULL` for `INVENTORY.ITEM_RENTALS` and `PROJECTS_TASKS.EXPENSE_CLAIMS`;
   - `default_business = false` for `INVOICING` and `ACCOUNTING`;
   - `default_personal/business = allow_personal/business` for the 7 sub-features.

   Other defaults are left alone, so a choice a platform admin made on purpose survives.
2. `workspace_features`:
   - A sub-feature saved **OFF** returns to **ON**: unticked in the old wizard, switched off in Settings, or rewritten when its parent went off. Otherwise it would be stuck off, with no owner able to change it now.
   - Admin overrides are untouched; `FORCE_DISABLE` still keeps one off.
   - A superadmin's own `ADMIN_PREVIEW_TOGGLE` choice is left as it was.
   - Workspaces keep their saved `INVOICING` / `ACCOUNTING` rows.
3. **Duplicate business names.** Duplicates among an owner's active business workspaces are renamed first, so the index can never fail on existing data:
   - the oldest keeps its name;
   - later ones become `"Name (2)"`, `"Name (3)"` … in `created_at` order, skipping suffixes already taken;
   - each rename writes an `audit_logs` row (`WORKSPACE_UPDATED`, `reason: DUPLICATE_BUSINESS_NAME_MIGRATION`, `previousName`).

   Then `CREATE UNIQUE INDEX IF NOT EXISTS workspaces_owner_business_name_active_key`.

---

## 9. Phased Implementation Plan (Phases 0–7)

Each phase is independently testable, reviewable, and deployable without breaking production.

---

### Phase 0 — Prerequisite Decoupling (Permissions, Branding & Minor Fixes)
**Repositories:** Backend (`project-task_cashbook-backend`) + Frontend (`INCHANGE_CLIENT`)
**Goal:** Remove hidden cross-module structural couplings before introducing feature flags.

**Deliverables:**
1. Add `WorkspacePermission.VIEW_HOUSING` and `WorkspacePermission.MANAGE_HOUSING` to backend (`src/core/types/workspace-permissions.ts`) and frontend (`src/types/workspacePermissions.ts`), preserving identical role grants for existing roles.
2. Migrate `housing.routes.ts`, `housing-access.ts`, frontend `App.tsx`, and `navConfig.ts` off `VIEW_INVENTORY`/`MANAGE_INVENTORY` onto `VIEW_HOUSING`/`MANAGE_HOUSING`.
3. Add core workspace branding endpoints (`GET/PATCH /api/v1/workspaces/:workspaceId/branding`, `POST/DELETE /branding/logo`) gated by `UPDATE_WORKSPACE` (backing onto existing logo/accent storage so `/invoice-logos/:key` URLs and `StorageQuotaService` remain 100% unchanged).
4. Expose logo & accent editing inside `WorkspaceDetailsForm.tsx` (`Settings → Details`) so Cashbook Receipts stay brandable without Invoicing.
5. Fix the desktop vs. mobile `Partial` button permission mismatch in `BookDetailPage.tsx`.

**Reviewer Acceptance Criteria:**
- [ ] Disabling `VIEW_INVENTORY` on a test role no longer blocks `/housing`, and vice versa.
- [ ] Cashbook receipts render workspace logo & accent updated via `/branding` without touching `/invoices/settings`.
- [ ] Existing `/invoice-logos/:key` public URLs and `StorageQuotaService` byte counts remain identical.
- [ ] Backend `npm run typecheck && npm run build && npm run test:unit` and Frontend `tsc --noEmit && pnpm test && pnpm build` pass with zero regressions.

---

### Phase 1 — Feature Catalog, Prisma Schema, 5-Layer Resolver & Data-Aware Backfill
**Repository:** Backend (`project-task_cashbook-backend`)
**Goal:** Establish the database schema, canonical feature tree, deterministic 5-layer resolver (including Superadmin explicit-opt-in preview mode), caching, and zero-disruption backfill.

**Deliverables:**
1. Canonical `src/core/features/feature-catalog.ts` defining all 19 keys (1 Core + 11 Top-Level + 7 Sub-Features), `parentKey`, `requires`, default workspace-type matrix, and metadata.
2. Prisma schema + migration `0043_dynamic_feature_control`:
   - `PlatformFeature` table + enums (`FeatureLifecycle`, `FeatureActivationMode`, `WorkspaceFeatureSource`, `FeatureAdminOverride`).
   - Non-destructive migration of `workspace_features` from `FeatureKey` enum to `feature_key String` FK + new columns, preserving existing `TICKETING` grants.
   - New `AuditAction` enum entries.
3. `FeatureBootstrapService` (runs on server boot in `src/server.ts`, idempotently inserts any missing catalog keys into `platform_features` without overwriting admin changes).
4. `FeatureResolverService` implementing the exact 5-layer precedence in Section 4.2, parent→sub-feature cascade, Superadmin explicit-opt-in preview isolation (`isAdminPreview`, `adminPreviewAvailable`), request-level memoization, 30s in-memory TTL cache, and Redis pub/sub invalidation (`inchange:platform-features:invalidate`).
5. Idempotent `feature-backfill.ts` (Section 8) runnable via CLI script + integration test.
6. Seed default `WorkspaceFeature` rows inside `AuthService.register`, `AuthService.resolveOAuthUser`, `WorkspacesService.createBusinessWorkspace`, and `ReviewAccountService` / `review-account-demo.seed.ts`.
7. Hydrate `resolvedFeatures` on `GET /api/v1/workspaces` (keeping backward-compatible `features[]`) and `portals` summary on `GET /api/v1/users/me`.
8. Comprehensive unit & Postgres integration tests covering: all 5 layers, parent cascade, hard dependency validation, `ROLLED_BACK` emergency kill-switch overriding `FORCE_ENABLE`, Superadmin opt-in preview visible ONLY to superadmin and blocked for non-admin workspace members, and backfill idempotency.

**Reviewer Acceptance Criteria:**
- [ ] Migration runs cleanly on both fresh Postgres and a database with pre-existing `workspace_features (TICKETING)` rows; zero data loss.
- [ ] Superadmin does NOT get unpublished features auto-enabled without toggling; once toggled ON, non-admin member of the same workspace still gets `enabled: false`.
- [ ] `ROLLED_BACK` blocks all regular users (including `FORCE_ENABLE` pilot orgs) and background schedulers, while remaining testable by superadmin when opted in.
- [ ] `GET /api/v1/workspaces` and `GET /api/v1/users/me` return exact contracted shapes with zero N+1 query explosions.
- [ ] `npm run typecheck`, `npm run build`, `npm run test:unit`, and new feature resolver integration tests all pass.

---

### Phase 2 — Backend API Enforcement, Cross-Service Guards, Schedulers & Management APIs
**Repository:** Backend (`project-task_cashbook-backend`)
**Goal:** Enforce feature control across every route, cross-module write hook, and background job, and expose Workspace + Superadmin + Business Setup APIs.

**Deliverables:**
1. `requireFeature(featureKey, options?)` middleware (`src/middlewares/requireFeature.ts`) returning `403 FEATURE_DISABLED` (or `404` on `HIDDEN`/`ADMIN_GRANT_REQUIRED` for non-superadmins).
2. Refactor `requireTicketing()` & `ticketing-access.ts` to resolve `TICKETING` (and `TICKETING.MEMBERSHIPS`) through `FeatureResolverService` — making Ticketing self-serve for Business workspaces while keeping `TICKETING` staff tag & `GET /ticketing/access` `{ reportDisabled: true }`.
3. Mount `requireFeature(...)` across all feature & sub-feature routers listed in Section 7.1 (keeping `/invoice-logos` public and `/housing` tenant portal checked against global lifecycle only).
4. Add cross-service write guards listed in Section 7.2 (`EntriesService`, `AccountTransactionsService`, `ObligationsService`, `InvoicingService`, `CatalogService`, `TimeTrackingService`, `AttendanceService`, `MembersService`) — strictly preserving historical reversals, `RENT_RECEIPT_IMMUTABLE`, and ledger integrity.
5. Update `attendanceScheduler.ts`, `housingScheduler.ts`, `targetsScheduler.ts`, and `deadlineScheduler.ts` to filter by effective feature state (`isSuperAdmin = false`).
6. Implement Workspace Feature endpoints (`GET/PATCH /api/v1/workspaces/:workspaceId/features`, `GET /api/v1/features/setup-catalog`) and extend `POST /api/v1/workspaces` with atomic `selectedFeatures` + conditional `quickSetup` (keeping minimal `{ name, type, defaultCurrency }` payload 100% backward-compatible).
7. Implement Platform Superadmin endpoints (`GET /api/v1/platform/features`, `PATCH /api/v1/platform/features/:featureKey`, upgraded `PATCH /api/v1/platform/workspaces/:workspaceId/features` supporting `adminOverride` across all keys) with cache invalidation and `AuditLog`.
8. Integration tests covering route blocking (`403`/`404`), cross-service rejection + safe historical reversal, `LedgerIntegrityService` 0-error check after disabling features, atomic Business creation with conditional quick setup, and Superadmin rollback + preview testing.

**Reviewer Acceptance Criteria:**
- [ ] Every router in Section 7.1 is verified guarded; no route shadowing regressions (`route-shadowing.test.ts` passes).
- [ ] Reversing an old entry with inventory items or settling an old invoice obligation still works and passes `LedgerIntegrityService.verifyWorkspace()` with 0 findings even after `INVENTORY` or `INVOICING` is disabled.
- [ ] `POST /api/v1/workspaces` rejects `quickSetup.invoicing` if `INVOICING` is not in `selectedFeatures` (and rejects unmet dependencies).
- [ ] Turning `TICKETING` OFF for a specific business workspace via `/platform/workspaces/:id/features` (`FORCE_DISABLE`) immediately blocks that workspace without affecting other businesses.
- [ ] All unit & integration tests, typecheck, and build pass.

---

### Phase 3 — Frontend Feature Runtime, Dynamic Navigation & Cross-Feature UI Decoupling
**Repository:** Frontend (`INCHANGE_CLIENT`)
**Goal:** Wire frontend hydration, dynamic navigation, route guards, and remove all cross-feature UI leaks across every page and form.

**Deliverables:**
1. Create `src/types/features.ts`, `src/hooks/useWorkspaceFeatures.ts`, `<FeatureGate>`, `<RequireFeature>`, and `<AdminPreviewBanner>`.
2. Update `navConfig.ts`, `useAppNavigation.ts`, `AppSidebar.tsx`, `MobileBottomNav.tsx` for zero-flicker feature + portal filtering and empty-section collapsing.
3. Wrap all feature routes in `src/App.tsx` with `<RequireFeature>` and update `useWorkspaceNavigation.ts` to redirect cleanly to `/cashbooks` on workspace switch when target workspace disables the current route.
4. Decouple all UI surfaces in Section 7.3 (`Dashboard/Home.tsx`, `CashbooksPage.tsx`, `BookDetailPage.tsx`, `CashEntryPanel.tsx`, `EntryDetailPanel.tsx`, `CreateInvoice.tsx`, `InvoiceDetails.tsx`, `ProductPanel.tsx`, `AppHeader.tsx`, `BusinessSettingsPage.tsx`, `BookSettingsPage.tsx`, `StoragePanel.tsx`, `TeamPage.tsx`, `MemberInfoPage.tsx`, `TaskDetail.tsx`, `TimeTracking/*`, `Reports/index.tsx`, `Housing/index.tsx`, `Ticketing/index.tsx`).
5. Enforce Native iOS compliance: `isNativeApp()` collapses `COMING_SOON`, `BETA` badges, and `PLAN_REQUIRED` to hidden; add unit tests in `src/lib/native/ios-compliance.test.tsx` and feature-gating tests for `Dashboard`, `CashEntryPanel`, `navConfig`, and `AdminPreviewBanner`.

**Reviewer Acceptance Criteria:**
- [ ] When `INVENTORY` is OFF: zero inventory API calls fire on `Dashboard` or `CashEntryPanel`, zero inventory cards/charts appear on `Dashboard`, zero inventory buttons appear in `CashEntryPanel` or `CreateInvoice`.
- [ ] When `INVOICING` is OFF: Invoices & Products disappear from nav and Settings, while Cashbook Receipts & Workspace Details branding continue working.
- [ ] Switching from Business A (on `/inventory`) to Personal (where `INVENTORY` is OFF) cleanly redirects to `/cashbooks` with no 404 flash.
- [ ] When a Superadmin views an opted-in unpublished/rolled-back feature, `<AdminPreviewBanner />` clearly displays its non-public status.
- [ ] `npx tsc --noEmit`, `pnpm test`, `pnpm build`, and `pnpm verify:ios` all pass (preserving all existing `verify-ios-release.mjs` invariants!).

---

### Phase 4 — Settings "Features & Modules" UI & Unified 3-Step Business Setup Wizard
**Repository:** Frontend (`INCHANGE_CLIENT`)
**Goal:** Give Personal & Business owners intuitive self-serve feature controls and launch the unified 3-step Business Workspace Setup Wizard with conditional quick setup.

**Deliverables:**
1. Build **Settings → Features & Modules** (`src/components/settings/WorkspaceFeaturesPanel.tsx`, wired at `/settings?section=features`):
   - Core Cashbooks card with expandable *"Customize capabilities"* (Shared Entries, Receipts).
   - Grouped top-level toggle cards with nested sub-feature accordions when parent is ON.
   - Interactive dependency confirmation modal (enabling dependencies together / cascading disable with non-destructive data reassurance).
   - `COMING_SOON` preview cards on Web/Android (omitted on `isNativeApp()`).
   - Clear **`Admin Preview`** badges & opt-in switches for Superadmins viewing unpublished/rolled-back features.
2. Build shared `src/components/workspaces/CreateBusinessWizard.tsx` (3 steps: Basics → Feature Picker with optional Business Presets + self-serve Ticketing → Conditional Quick Setup panels for selected features only) and replace all 3 duplicated creation modals in `AppSidebar.tsx`, `AppHeader.tsx`, and `CashbooksPage.tsx`.
3. Unit/component tests covering: dependency auto-check/cascade modal, conditional Step 3 hiding Invoice setup when Invoicing is unchecked, Superadmin unpublished badge visibility vs. regular user hiding, and Native iOS `COMING_SOON` suppression.

**Reviewer Acceptance Criteria:**
- [ ] All 3 entry points (`AppSidebar`, `AppHeader`, `CashbooksPage`) open the exact same `CreateBusinessWizard` — zero duplicated creation modals remain.
- [ ] Unchecking `INVOICING` in Step 2 completely omits Invoice customization in Step 3; checking `TICKETING` shows Ticketing quick provision in Step 3.
- [ ] Regular users never see `HIDDEN` or `ROLLED_BACK` features in Settings or Wizard; Superadmins see them clearly badged and must explicitly toggle them to enable.
- [ ] `npx tsc --noEmit`, `pnpm test`, `pnpm build`, and `pnpm verify:ios` pass.

---

### Phase 5 — Platform Superadmin Feature Control Console
**Repository:** Frontend (`INCHANGE_CLIENT`)
**Goal:** Give Platform Superadmins complete global publish/rollback, workspace-type eligibility, default configuration, and per-workspace override controls in `/platform`.

**Deliverables:**
1. Add **"Features"** tab to `src/pages/Platform/index.tsx`:
   - Hierarchical table/cards of all top-level features and nested sub-features showing lifecycle badge, active workspace counts, `Personal` / `Business` eligibility switches, `Default Personal` / `Default Business` switches, and `minPlan` selector.
   - Lifecycle actions: **Publish**, **Mark Coming Soon**, **Set Beta**, **Hide**, and **Emergency Rollback** (modal requiring `rollbackReason`, optional `statusMessage`, and showing affected workspace count before confirming).
2. Upgrade `/platform` **"Workspaces"** tab:
   - Replace the legacy single `TICKETING` toggle with a **"Feature Overrides"** drawer allowing `Default` / `Force Enable` / `Force Disable` per feature (e.g., disabling Ticketing for one specific business, or force-enabling a `BETA` feature for a pilot workspace).
3. Ensure audit log entries for all feature actions render cleanly in the `/platform` Audit Logs tab.

**Reviewer Acceptance Criteria:**
- [ ] Core `CASHBOOKS` row is visually locked and cannot be unpublished or rolled back.
- [ ] Emergency Rollback enforces a non-empty reason and immediately reflects across workspace queries after mutation.
- [ ] Per-workspace `Force Disable` works on self-serve features like `TICKETING` without disabling `TICKETING` for other businesses.
- [ ] `npx tsc --noEmit`, `pnpm test`, `pnpm build`, and `pnpm verify:ios` pass.

---

### Phase 6 — Auto-Unlocking Flows, Counterparty Portals & End-to-End Verification
**Repositories:** Backend (`project-task_cashbook-backend`) + Frontend (`INCHANGE_CLIENT`)
**Goal:** Wire event-driven auto-unlocking on cross-account accept flows, finalize counterparty portal auto-surfacing, and run full end-to-end verification across both repos.

**Deliverables:**
1. **Backend Auto-Unlock (`source: 'AUTO_UNLOCK'`):**
   - `PeerLinksService.accept`: if destination workspace has `OBLIGATIONS` or `OBLIGATIONS.PEER_LINKS` disabled (and platform allows it), atomically enable with `autoUnlockedReason: 'PEER_LINK_ACCEPTED'` + audit log.
   - `SharedEntriesService.accept`: if destination workspace has `CASHBOOKS.SHARED_ENTRIES` disabled (and platform allows it), atomically enable with `autoUnlockedReason: 'SHARED_ENTRY_ACCEPTED'`.
   - `StockTransfersService.send` / `receive`: if fulfilling workspace has `INVENTORY` or `INVENTORY.STOCK_TRANSFERS` disabled (and eligible/allowed), atomically enable with `autoUnlockedReason: 'STOCK_TRANSFER_ACCEPTED'`.
   - Enforce guardrail: never auto-unlock if `ROLLED_BACK`, `HIDDEN`, `FORCE_DISABLE`, or `WORKSPACE_TYPE_UNSUPPORTED`.
2. **Frontend Auto-Unlock UX & Counterparty Portals:**
   - Add clear inline confirmation banners in Peer-Link accept, Shared-Entry accept, and Stock-Transfer accept modals whenever accepting will auto-enable a module in the chosen workspace (and refresh `workspaces` + `users/me` queries immediately on accept).
   - Verify Counterparty Portals (`/my-tenancies`, `/profile/work-documents`, borrowed item rentals) auto-appear when a user receives an invite/document without toggling Landlord/HR/Inventory management ON in their personal workspace.
3. **End-to-End Regression & Integrity Verification:**
   - Full integration suite covering: Personal signup defaults → Settings opt-in → Business Setup Wizard with subset → Ticketing self-serve + Admin per-workspace disable → Emergency Rollback + Superadmin opt-in preview isolation → Auto-unlock flows → Data-aware backfill → `LedgerIntegrityService` check → Android TWA & Native iOS compliance (`pnpm verify:ios`).

**Reviewer Acceptance Criteria:**
- [ ] Accepting a Peer-Link loan into a workspace with `OBLIGATIONS` OFF cleanly informs the user, auto-enables `OBLIGATIONS` + `OBLIGATIONS.PEER_LINKS`, records the audit trail, and refreshes navigation immediately.
- [ ] Accepting a Housing tenancy invite surfaces `/my-tenancies` for the tenant while keeping Landlord `/housing` OFF on their personal account.
- [ ] Auto-unlock strictly refuses to activate a `ROLLED_BACK`, `FORCE_DISABLE`, or `BUSINESS`-only feature on a `PERSONAL` workspace.
- [ ] Both repositories pass full typecheck, build, unit/integration test suites, `pnpm verify:ios`, and `LedgerIntegrityService` verification with zero findings.

---

### Phase 7 — Feature Refinements, Default-Locked Modules & Unique Business Names
**Repositories:** Backend (`project-task_cashbook-backend`) + Frontend (`INCHANGE_CLIENT`)
**Goal:** Simplify what workspace owners choose, make default modules dependable, keep InChange in control of internal capabilities, and give every business a distinct name.

**Deliverables:**
1. **Promote two modules.** `INVENTORY.ITEM_RENTALS` and `PROJECTS_TASKS.EXPENSE_CLAIMS` become top-level (`parentKey: null`, same keys and `requires`).
2. **InChange-managed sub-features** (§2.5):
   - the 7 sub-features resolve `canToggle: false`;
   - `PATCH /features` refuses them with `403 SUB_FEATURE_ADMIN_ONLY`;
   - the wizard takes top-level `selectedFeatures` and saves sub-features from their defaults;
   - sub-feature switches are removed from Settings and the wizard; `/platform` keeps the hierarchy.
3. **Non-destructive parent OFF → ON** (§2.3): a parent turning off never rewrites its sub-features. Top-level dependents still need `cascadeDependents: true`.
4. **Default-locked modules** (§2.5):
   - `OBLIGATIONS`, `TARGETS` and `GOALS` are locked ON (`defaultLocked`, `403 FEATURE_DEFAULT_LOCKED`);
   - `INVOICING` and `ACCOUNTING` become selectable for business workspaces;
   - the platform default is a live switch.
5. **Unique business names per owner** (§2.5, migration 0044, `409 DUPLICATE_WORKSPACE_NAME`), with an inline check in the wizard and the rename form.
6. **Admin Preview on dependent pages.** `previewVia` lets the banner explain e.g. *"Admin Preview: Invoicing relies on Receivables & payables, which is currently Rolled Back for regular users."*
7. **Clearer messages and notices:**
   - `403 FEATURE_DEPENDENCY_UNAVAILABLE` when a requirement is platform-blocked;
   - a status notice is cleared on any lifecycle change unless a new one is sent;
   - label lists are joined with `"; "`, because labels contain commas.

**Reviewer Acceptance Criteria:**
- [ ] A sub-feature ON and another force-disabled survive their parent going OFF → ON exactly; both are `PARENT_DISABLED` with 403s while the parent is off.
- [ ] Switching any sub-feature from a workspace is refused with 403, superadmins included; `/platform` overrides still work.
- [ ] `OBLIGATIONS` / `TARGETS` / `GOALS` cannot be switched off. Flipping a platform default locks or unlocks a module live.
- [ ] A duplicate business name (any case or spacing) is refused with 409 on create and rename. A deleted workspace's name and another user's name are accepted.
- [ ] Upgrading a database from 0043 with duplicate names applies 0044 cleanly.
- [ ] Both repositories pass typecheck, build, unit and integration suites, `pnpm verify:ios`, and `LedgerIntegrityService` with zero findings.
