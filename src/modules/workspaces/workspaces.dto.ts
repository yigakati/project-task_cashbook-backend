import { z } from 'zod';
import { GeofenceEnforcement } from '@prisma/client';
import { SUPPORTED_BASE_CURRENCY_CODES } from '../../core/finance';
import { isValidTimeZone } from '../../core/time/zones';
import { updateWorkspaceProfileSchema } from '../workspace-profile/workspace-profile.dto';
import { accentColorSchema } from '../workspace-branding/workspace-branding.dto';
import { invoiceTemplateIds } from '../invoicing/invoice-templates';

const eastAfricanCurrency = z
    .string()
    .trim()
    .transform((c) => c.toUpperCase())
    .refine((c) => (SUPPORTED_BASE_CURRENCY_CODES as readonly string[]).includes(c), {
        message: `Currency must be one of: ${SUPPORTED_BASE_CURRENCY_CODES.join(', ')}`,
    });

/**
 * Step 3 of the Business Setup Wizard (docs §6.2): optional, and each card
 * only for a feature selected in step 2 — a card for an unselected feature is
 * refused with 400 QUICK_SETUP_FEATURE_NOT_SELECTED, never silently applied.
 * Branding is core and always allowed.
 */
export const quickSetupSchema = z
    .object({
        branding: z.object({ accentColor: accentColorSchema.optional() }).strict().optional(),
        invoicing: z
            .object({
                template: z.enum(invoiceTemplateIds).optional(),
                defaultTerms: z.string().max(2000).optional(),
                defaultFooter: z.string().max(2000).optional(),
                defaultNotes: z.string().max(2000).optional(),
            })
            .strict()
            .optional(),
        ticketing: z
            .object({
                provisionDefaultDesk: z.boolean().default(false),
                gateCashbookName: z.string().trim().min(1).max(100).default('Gate / Tickets'),
                revenueCategoryName: z.string().trim().min(1).max(100).default('Ticket Sales'),
            })
            .strict()
            .optional(),
        attendance: z
            .object({
                dayBoundaryMinutes: z.coerce.number().int().min(0).max(1439).optional(),
                geofenceEnforcement: z.nativeEnum(GeofenceEnforcement).optional(),
            })
            .strict()
            .optional(),
    })
    .strict();

/**
 * `{ name, type: 'BUSINESS', defaultCurrency }` stays exactly as it was (and
 * seeds the platform's business defaults). The wizard adds the optional rest;
 * all of it is applied in the one transaction that creates the workspace.
 */
/**
 * A workspace name as stored and compared: trimmed, with runs of whitespace
 * collapsed to one space (`"  Acme   Ltd "` → `"Acme Ltd"`). Business names
 * are then unique per owner ignoring case (migration 0044).
 */
export function normalizeWorkspaceName(name: string): string {
    return name.replace(/\s+/g, ' ').trim();
}

const workspaceName = z
    .string()
    .transform(normalizeWorkspaceName)
    .pipe(z.string().min(1, 'Workspace name is required').max(200));

export const createWorkspaceSchema = z.object({
    name: workspaceName,
    type: z.literal('BUSINESS'),
    defaultCurrency: eastAfricanCurrency.default('UGX'),
    timezone: z
        .string()
        .trim()
        .refine(isValidTimeZone, { message: 'Use an IANA time zone, e.g. Africa/Kampala' })
        .optional(),
    profile: updateWorkspaceProfileSchema
        .omit({ displayName: true, paymentDetails: true })
        .strict()
        .optional(),
    /** The complete starting selection; the core spine is implied. */
    selectedFeatures: z.array(z.string().trim().min(1).max(100)).max(50).optional(),
    quickSetup: quickSetupSchema.optional(),
});

export const updateWorkspaceSchema = z.object({
    name: workspaceName.optional(),
    defaultCurrency: eastAfricanCurrency.optional(),
});

export const transferOwnershipSchema = z
    .object({ newOwnerId: z.string().uuid('Invalid newOwnerId: must be a valid UUID') })
    .strict();

export type CreateWorkspaceDto = z.infer<typeof createWorkspaceSchema>;
export type UpdateWorkspaceDto = z.infer<typeof updateWorkspaceSchema>;
export type TransferOwnershipDto = z.infer<typeof transferOwnershipSchema>;
