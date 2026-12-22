import { z } from 'zod';

/**
 * The original grant shape, `{ feature: 'TICKETING', enabled }`, kept so the
 * current console keeps working. `feature` is an enum rather than a free
 * string so a typo cannot silently create a flag nothing reads.
 */
export const legacySetWorkspaceFeatureSchema = z
    .object({
        feature: z.enum(['TICKETING']),
        enabled: z.boolean(),
    })
    .strict();

/**
 * A platform override on one workspace, for any toggleable feature (docs
 * §5.4): FORCE_DISABLE turns it off there for everyone, FORCE_ENABLE turns it
 * on (a beta pilot, or a module a workspace may not switch off), NONE hands
 * the switch back to the workspace. The key is checked against the catalog by
 * the service, so an unknown key is a clear 400 rather than a schema error.
 */
export const workspaceFeatureOverrideSchema = z
    .object({
        featureKey: z.string().trim().min(1).max(100),
        adminOverride: z.enum(['NONE', 'FORCE_ENABLE', 'FORCE_DISABLE']),
        reason: z.string().trim().max(500).optional(),
    })
    .strict();

export const setWorkspaceFeatureSchema = z.union([
    workspaceFeatureOverrideSchema,
    legacySetWorkspaceFeatureSchema,
]);

/** PATCH /platform/features/:featureKey — the platform row (docs §5.4). */
export const updatePlatformFeatureSchema = z
    .object({
        lifecycle: z.enum(['HIDDEN', 'COMING_SOON', 'BETA', 'PUBLISHED', 'ROLLED_BACK']).optional(),
        allowPersonal: z.boolean().optional(),
        allowBusiness: z.boolean().optional(),
        defaultPersonal: z.boolean().optional(),
        defaultBusiness: z.boolean().optional(),
        minPlan: z.enum(['FREE', 'STARTER', 'GROWTH', 'ENTERPRISE']).optional(),
        statusMessage: z.string().trim().max(500).nullable().optional(),
        rollbackReason: z.string().trim().max(1000).optional(),
    })
    .strict()
    .refine((v) => Object.keys(v).length > 0, { message: 'Nothing to update' });

export type WorkspaceFeatureOverrideDto = z.infer<typeof workspaceFeatureOverrideSchema>;
export type UpdatePlatformFeatureDto = z.infer<typeof updatePlatformFeatureSchema>;
export type SetWorkspaceFeatureDto = z.infer<typeof legacySetWorkspaceFeatureSchema>;

/** GET /platform/analytics — how far back the trends and growth figures look. */
export const platformAnalyticsQuerySchema = z.object({
    range: z.enum(['7d', '30d', '90d']).default('30d'),
});

export type PlatformAnalyticsQueryDto = z.infer<typeof platformAnalyticsQuerySchema>;
export type PlatformAnalyticsRange = PlatformAnalyticsQueryDto['range'];

/**
 * Appointing or revoking a referral agent.
 *
 * Revoking sets the flag false rather than deleting the agent: the referrals
 * already credited to them still have to point somewhere, and their history is
 * the whole point of the programme.
 */
export const setReferralAgentSchema = z.object({
    isActive: z.boolean(),
    notes: z.string().trim().max(500).optional(),
});

export type SetReferralAgentDto = z.infer<typeof setReferralAgentSchema>;

/**
 * A platform-wide switch. Applies to every workspace at once — see
 * PlatformSettingsService for why manual contact entry belongs here rather
 * than in the per-workspace feature grants.
 */
export const updatePlatformSettingsSchema = z.object({
    manualContactsEnabled: z.boolean().optional(),
    /** The storage allowance every workspace gets unless it has its own. */
    defaultStorageQuotaGb: z.number().positive().max(1024).optional(),
}).refine(
    (v) => v.manualContactsEnabled !== undefined || v.defaultStorageQuotaGb !== undefined,
    { message: 'Nothing to update' },
);

export type UpdatePlatformSettingsDto = z.infer<typeof updatePlatformSettingsSchema>;
