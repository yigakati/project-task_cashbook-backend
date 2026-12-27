import { z } from 'zod';

/**
 * The one accent colour rule, shared by workspace branding and invoice
 * settings so the two endpoints can never disagree about what is valid.
 */
export const accentColorSchema = z
    .string()
    .regex(/^#[0-9a-f]{6}$/i, 'Use a six-digit hex colour, e.g. #4F46E5');

export const updateWorkspaceBrandingSchema = z
    .object({
        accentColor: accentColorSchema,
    })
    .strict();

export type UpdateWorkspaceBrandingDto = z.infer<typeof updateWorkspaceBrandingSchema>;
