import { z } from 'zod';

/**
 * PATCH /workspaces/:workspaceId/features — one atomic batch (docs §5.2).
 * Keys are validated against the catalog by the service, so an unknown key
 * gets the documented 400 UNKNOWN_FEATURE rather than a schema error.
 */
export const updateWorkspaceFeaturesSchema = z
    .object({
        changes: z
            .array(
                z
                    .object({
                        featureKey: z.string().trim().min(1).max(100),
                        enabled: z.boolean(),
                    })
                    .strict(),
            )
            .min(1, 'Send at least one change')
            .max(50),
        cascadeDependents: z.boolean().default(false),
    })
    .strict();

export const setupCatalogQuerySchema = z.object({
    workspaceType: z.enum(['PERSONAL', 'BUSINESS']).default('BUSINESS'),
});

export type UpdateWorkspaceFeaturesDto = z.infer<typeof updateWorkspaceFeaturesSchema>;
export type SetupCatalogQueryDto = z.infer<typeof setupCatalogQuerySchema>;
