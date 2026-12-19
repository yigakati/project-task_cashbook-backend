import sharp from 'sharp';

/** Longest edge, in pixels, a stored logo is scaled down to. */
export const LOGO_MAX_EDGE = 800;

/**
 * Resize, compress and convert any accepted image to the PNG every logo is
 * stored as. One normalisation for every upload path, so a logo set from
 * Settings → Details and one set from invoice settings are the same kind of
 * object, charged to storage the same way.
 *
 * Kept free of config and Prisma imports so it can be unit-tested directly.
 */
export async function normalizeLogo(buffer: Buffer): Promise<Buffer> {
    return sharp(buffer)
        .resize({
            width: LOGO_MAX_EDGE,
            height: LOGO_MAX_EDGE,
            fit: 'inside',
            withoutEnlargement: true,
        })
        .png({ quality: 85, compressionLevel: 9 })
        .toBuffer();
}
