import { invoiceLogoUrl } from '../invoicing/invoice-logo';

/**
 * What a workspace query joins to show the workspace's logo. One join on the
 * unique `workspace_id`, so a list of workspaces never needs a query per row.
 */
export const WORKSPACE_LOGO_INCLUDE = {
    invoiceSettings: { select: { logoKey: true, accentColor: true } },
} as const;

interface WithLogoSettings {
    invoiceSettings?: { logoKey: string | null; accentColor: string | null } | null;
}

/**
 * Swap the joined settings for what clients read: a ready-to-use `logoUrl`
 * and the `accentColor`, both null when unset. The storage key never leaves
 * the server, so no client has to know how a logo URL is built.
 */
export function withWorkspaceLogo<W extends WithLogoSettings>(workspace: W) {
    const { invoiceSettings, ...rest } = workspace;
    return {
        ...rest,
        logoUrl: invoiceLogoUrl(invoiceSettings?.logoKey),
        accentColor: invoiceSettings?.accentColor ?? null,
    };
}
