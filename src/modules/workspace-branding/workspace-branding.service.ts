import { inject, injectable } from 'tsyringe';
import { InvoiceSettings, Prisma, PrismaClient } from '@prisma/client';
import { AuditAction } from '../../core/types';
import { logger } from '../../utils/logger';
import { StorageService } from '../files/storage.service';
import { invoiceLogoUrl, logoObjectKey } from '../invoicing/invoice-logo';
import { assertStorageAvailable, lockWorkspaceStorage } from '../storage/storage-quota.service';
import { normalizeLogo } from './logo-image';

/**
 * The colour a workspace starts with — the InvoiceSettings column default.
 * Returned for a workspace that has never saved any branding, so a read never
 * has to create a row.
 */
export const DEFAULT_ACCENT_COLOR = '#4F46E5';

/** Workspace branding as the API hands it out. */
export interface WorkspaceBranding {
    logoUrl: string | null;
    logoKey: string | null;
    logoSize: number | null;
    accentColor: string;
}

/** Who a branding write is recorded against in the audit log. */
export interface BrandingAuditTarget {
    action: AuditAction;
    resource: string;
}

/** Branding written through the workspace's own settings. */
const WORKSPACE_BRANDING_AUDIT: BrandingAuditTarget = {
    action: AuditAction.WORKSPACE_BRANDING_UPDATED,
    resource: 'workspace_branding',
};

export function toBranding(
    settings: Pick<InvoiceSettings, 'logoKey' | 'logoSize' | 'accentColor'> | null,
): WorkspaceBranding {
    return {
        logoUrl: invoiceLogoUrl(settings?.logoKey),
        logoKey: settings?.logoKey ?? null,
        logoSize: settings?.logoSize ?? null,
        accentColor: settings?.accentColor || DEFAULT_ACCENT_COLOR,
    };
}

/**
 * The single owner of a workspace's logo and accent colour.
 *
 * Both live on InvoiceSettings — `logoKey`, `logoSize`, `accentColor` — and stay
 * there: `/invoice-logos/:file` resolves against `logoKey`, StorageQuotaService
 * charges `logoSize`, and payment receipts read all three. Branding is a core
 * workspace concern rather than an invoicing one, so this service is what both
 * `/workspaces/:id/branding` and the invoice settings endpoints call, and is the
 * only code that uploads, replaces, removes or charges storage for a logo.
 */
@injectable()
export class WorkspaceBrandingService {
    constructor(
        private storage: StorageService,
        @inject('PrismaClient') private prisma: PrismaClient,
    ) {}

    /** Read-only: a workspace with no settings row gets the defaults. */
    async get(workspaceId: string): Promise<WorkspaceBranding> {
        const settings = await this.prisma.invoiceSettings.findUnique({
            where: { workspaceId },
            select: { logoKey: true, logoSize: true, accentColor: true },
        });
        return toBranding(settings);
    }

    /**
     * Change the accent colour.
     *
     * Bumps the settings version: the accent is part of the invoice appearance
     * an editor holds as a draft, so an invoice settings form opened before this
     * change has to see it as a conflict rather than silently save over it.
     */
    async updateAccentColor(
        workspaceId: string,
        userId: string,
        accentColor: string,
    ): Promise<WorkspaceBranding> {
        const settings = await this.prisma.$transaction(async (tx) => {
            const row = await tx.invoiceSettings.upsert({
                where: { workspaceId },
                create: { workspaceId, accentColor },
                update: { accentColor, version: { increment: 1 } },
            });
            await tx.auditLog.create({
                data: {
                    userId,
                    workspaceId,
                    action: WORKSPACE_BRANDING_AUDIT.action,
                    resource: WORKSPACE_BRANDING_AUDIT.resource,
                    resourceId: row.id,
                    details: { accentColor },
                },
            });
            return row;
        });
        return toBranding(settings);
    }

    /**
     * Upload or replace the logo.
     *
     * Logo writes deliberately leave the settings version alone — the invoice
     * editor does not hold the logo in its draft, so another editor's appearance
     * changes must still conflict after a logo change.
     */
    async uploadLogo(
        workspaceId: string,
        userId: string,
        file: Pick<Express.Multer.File, 'buffer'>,
        audit: BrandingAuditTarget = WORKSPACE_BRANDING_AUDIT,
    ): Promise<InvoiceSettings> {
        // 1. Normalise to a bounded PNG.
        const processed = await normalizeLogo(file.buffer);
        const logoSize = processed.length;

        // 2. Refuse before storing anything if it cannot fit. Replacing a logo
        //    frees the old one, so only the difference has to.
        const before = await this.prisma.invoiceSettings.findUnique({
            where: { workspaceId },
            select: { logoSize: true },
        });
        await assertStorageAvailable(this.prisma, workspaceId, logoSize, before?.logoSize ?? 0);

        // 3. Store it, in the same object store as every other uploaded file.
        const key = logoObjectKey(workspaceId);
        await this.storage.uploadBuffer(key, processed, 'image/png');

        // 4. Record it under the workspace's storage lock, re-checking the
        //    allowance so two uploads racing each other cannot both squeeze in.
        let result: { settings: InvoiceSettings; previousKey: string | null };
        try {
            result = await this.prisma.$transaction(async (tx) => {
                await lockWorkspaceStorage(tx, workspaceId);
                const current = await tx.invoiceSettings.findUnique({
                    where: { workspaceId },
                    select: { logoKey: true, logoSize: true },
                });
                await assertStorageAvailable(tx, workspaceId, logoSize, current?.logoSize ?? 0);
                const settings = await tx.invoiceSettings.upsert({
                    where: { workspaceId },
                    create: { workspaceId, logoKey: key, logoSize },
                    update: { logoKey: key, logoSize },
                });
                await tx.auditLog.create({
                    data: {
                        userId,
                        workspaceId,
                        action: audit.action,
                        resource: audit.resource,
                        resourceId: settings.id,
                        details: { logoUpdated: true },
                    },
                });
                return { settings, previousKey: current?.logoKey ?? null };
            });
        } catch (error) {
            await this.deleteStoredObject(key);
            throw error;
        }

        // 5. The logo it replaced is referenced by nothing now. Without this,
        //    every change left another file behind in the bucket.
        if (result.previousKey && result.previousKey !== key) {
            await this.deleteStoredObject(result.previousKey);
        }
        return result.settings;
    }

    /** Remove the logo. Receipts and invoices fall back to the InChange logo. */
    async removeLogo(
        workspaceId: string,
        userId: string,
        audit: BrandingAuditTarget = WORKSPACE_BRANDING_AUDIT,
    ): Promise<InvoiceSettings | null> {
        const result = await this.prisma.$transaction(async (tx) => {
            await lockWorkspaceStorage(tx, workspaceId);
            const current = await tx.invoiceSettings.findUnique({ where: { workspaceId } });
            if (!current?.logoKey) return { settings: current, orphanedKey: null };
            const settings = await tx.invoiceSettings.update({
                where: { workspaceId },
                data: logoRemoval(),
            });
            await tx.auditLog.create({
                data: {
                    userId,
                    workspaceId,
                    action: audit.action,
                    resource: audit.resource,
                    resourceId: settings.id,
                    details: { logoRemoved: true },
                },
            });
            return { settings, orphanedKey: current.logoKey };
        });
        if (result.orphanedKey) await this.deleteStoredObject(result.orphanedKey);
        return result.settings;
    }

    /** Best-effort: a failed delete leaves an orphaned file, never a failed save. */
    async deleteStoredObject(key: string): Promise<void> {
        try {
            await this.storage.deleteObject(key);
        } catch (error) {
            logger.error('Could not delete a branding image from storage', {
                key,
                error: error instanceof Error ? error.message : error,
            });
        }
    }
}

/**
 * The column change that removes a logo. Shared with invoice settings, which
 * removes the logo inside its own versioned update, so both paths release the
 * same storage bytes the same way.
 */
export function logoRemoval(): Pick<Prisma.InvoiceSettingsUpdateInput, 'logoKey' | 'logoSize'> {
    return { logoKey: null, logoSize: null };
}
