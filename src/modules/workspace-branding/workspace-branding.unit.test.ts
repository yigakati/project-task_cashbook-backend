/**
 * The pure parts of workspace branding: the accent colour rule and the logo
 * normalisation every upload path shares. The endpoints themselves are covered
 * against a database in src/test/workspace-branding/branding.test.ts.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import sharp from 'sharp';
import { accentColorSchema, updateWorkspaceBrandingSchema } from './workspace-branding.dto';
import { LOGO_MAX_EDGE, normalizeLogo } from './logo-image';

describe('accentColorSchema', () => {
    it.each(['#4F46E5', '#0f766e', '#000000', '#FFFFFF'])('accepts %s', (value) => {
        expect(accentColorSchema.safeParse(value).success).toBe(true);
    });

    it.each(['4F46E5', '#4F46E', '#4F46E5F', '#GGGGGG', 'red', '#fff', '', ' #4F46E5'])(
        'rejects %j',
        (value) => {
            expect(accentColorSchema.safeParse(value).success).toBe(false);
        },
    );

    it('is the same rule invoice settings validate against', () => {
        // invoicing.dto.ts pulls in config, so the shared rule is asserted by
        // source rather than by import: there must be no second regex.
        const invoicingDto = readFileSync(join(__dirname, '../invoicing/invoicing.dto.ts'), 'utf8');
        expect(invoicingDto).toContain('accentColor: accentColorSchema.optional()');
        expect(invoicingDto).not.toMatch(/accentColor:\s*z\s*\.string\(\)/);
    });
});

describe('updateWorkspaceBrandingSchema', () => {
    it('takes an accent colour', () => {
        expect(updateWorkspaceBrandingSchema.parse({ accentColor: '#112233' })).toEqual({
            accentColor: '#112233',
        });
    });

    it('requires the accent colour', () => {
        expect(updateWorkspaceBrandingSchema.safeParse({}).success).toBe(false);
    });

    it('refuses invoice-only fields, so branding cannot become a back door into invoicing', () => {
        for (const extra of [
            { template: 'modern' },
            { defaultFooter: 'x' },
            { logoUrl: 'https://example.com/logo.png' },
            { logoKey: 'logos/x.png' },
        ]) {
            expect(
                updateWorkspaceBrandingSchema.safeParse({ accentColor: '#112233', ...extra })
                    .success,
            ).toBe(false);
        }
    });
});

describe('normalizeLogo', () => {
    const image = (width: number, height: number, format: 'png' | 'jpeg' | 'webp' = 'png') =>
        sharp({
            create: { width, height, channels: 3, background: { r: 15, g: 118, b: 110 } },
        })
            [format]()
            .toBuffer();

    it('scales a large image down inside the bounding box, keeping its shape', async () => {
        const out = await normalizeLogo(await image(2400, 1200));
        const meta = await sharp(out).metadata();
        expect(meta.format).toBe('png');
        expect(meta.width).toBe(LOGO_MAX_EDGE);
        expect(meta.height).toBe(LOGO_MAX_EDGE / 2);
    });

    it('never enlarges a small image', async () => {
        const meta = await sharp(await normalizeLogo(await image(120, 60))).metadata();
        expect([meta.width, meta.height]).toEqual([120, 60]);
    });

    it.each(['jpeg', 'webp'] as const)('converts %s to PNG', async (format) => {
        const meta = await sharp(await normalizeLogo(await image(300, 300, format))).metadata();
        expect(meta.format).toBe('png');
    });

    it('rejects bytes that are not an image', async () => {
        await expect(normalizeLogo(Buffer.from('not an image'))).rejects.toThrow();
    });
});
