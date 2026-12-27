/**
 * Phase 5 backend helper endpoints:
 *   - GET /api/v1/platform/workspaces/:workspaceId/features (superadmin member-view + overrides)
 *   - GET /api/v1/platform/workspaces (active non-NONE `featureOverrides[]` alongside legacy `features[]`)
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import { createUser, createWorkspace } from '../factories';
import { FEATURE_KEYS, type FeatureKeyId } from '../../core/features/feature-catalog';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';

let app: import('express').Express;

beforeAll(async () => {
    await import('../../config/container');
    app = (await import('../../app')).default;
});

const resolver = () => resolveService(FeatureResolverService);

beforeEach(async () => {
    await resetDatabase();
    resolver().invalidatePlatformFeatureCache();
});

afterEach(() => resolver().invalidatePlatformFeatureCache());

async function cookieFor(user: { id: string; email: string }, isSuperAdmin = false) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

async function superAdmin() {
    const user = await createUser();
    await testPrisma.user.update({ where: { id: user.id }, data: { isSuperAdmin: true } });
    return { user, cookie: await cookieFor(user, true) };
}

describe('Phase 5 platform workspace feature inspection', () => {
    it('rejects non-superadmins with 403, invalid UUIDs with 400, and unknown workspaces with 404', async () => {
        const regular = await createUser();
        const ws = await createWorkspace(regular.id);
        const regularCookie = await cookieFor(regular, false);
        const admin = await superAdmin();

        const forbidden = await request(app)
            .get(`/api/v1/platform/workspaces/${ws.id}/features`)
            .set('Cookie', regularCookie);
        expect(forbidden.status).toBe(403);

        const badId = await request(app)
            .get('/api/v1/platform/workspaces/not-a-uuid/features')
            .set('Cookie', admin.cookie);
        expect(badId.status).toBe(400);

        const missing = await request(app)
            .get(`/api/v1/platform/workspaces/${randomUUID()}/features`)
            .set('Cookie', admin.cookie);
        expect(missing.status).toBe(404);
    });

    it('returns SYSTEM_ACTOR member resolution, active overrides, and catalogMeta for any workspace', async () => {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id, { name: 'Savannah Events Ltd' });
        const admin = await superAdmin();

        // Put INVENTORY in BETA and force-enable it for this pilot workspace;
        // force-disable TICKETING; roll back HOUSING globally.
        await testPrisma.platformFeature.update({
            where: { key: 'INVENTORY' },
            data: { lifecycle: 'BETA' },
        });
        await testPrisma.platformFeature.update({
            where: { key: 'HOUSING' },
            data: { lifecycle: 'ROLLED_BACK', rollbackReason: 'Incident test' },
        });
        resolver().invalidatePlatformFeatureCache();

        const patchEnable = await request(app)
            .patch(`/api/v1/platform/workspaces/${ws.id}/features`)
            .set('Cookie', admin.cookie)
            .send({ featureKey: 'INVENTORY', adminOverride: 'FORCE_ENABLE', reason: 'Pilot org' });
        expect(patchEnable.status).toBe(200);

        const patchDisable = await request(app)
            .patch(`/api/v1/platform/workspaces/${ws.id}/features`)
            .set('Cookie', admin.cookie)
            .send({ featureKey: 'TICKETING', adminOverride: 'FORCE_DISABLE', reason: 'Compliance hold' });
        expect(patchDisable.status).toBe(200);

        // Superadmin is NOT a member of ws, yet can inspect it via /platform/workspaces/:id/features
        const res = await request(app)
            .get(`/api/v1/platform/workspaces/${ws.id}/features`)
            .set('Cookie', admin.cookie);

        expect(res.status).toBe(200);
        const body = res.body.data;
        expect(body).toMatchObject({
            workspaceId: ws.id,
            workspaceName: 'Savannah Events Ltd',
            workspaceType: 'BUSINESS',
            isActive: true,
        });
        expect(body.features).toHaveLength(FEATURE_KEYS.length);
        expect(body.catalogMeta).toHaveLength(FEATURE_KEYS.length);

        const byKey = new Map<FeatureKeyId, any>(body.features.map((f: any) => [f.key, f]));

        // Pilot BETA with FORCE_ENABLE is ON for regular members
        expect(byKey.get('INVENTORY')).toMatchObject({
            adminOverride: 'FORCE_ENABLE',
            enabled: true,
            workspaceEnabled: true,
            lifecycle: 'BETA',
        });

        // FORCE_DISABLE blocks regular members
        expect(byKey.get('TICKETING')).toMatchObject({
            adminOverride: 'FORCE_DISABLE',
            enabled: false,
            reason: 'ADMIN_FORCE_DISABLED',
        });

        // ROLLED_BACK resolves as SYSTEM_ACTOR (blocked for regular members, NOT superadmin preview)
        expect(byKey.get('HOUSING')).toMatchObject({
            enabled: false,
            lifecycle: 'ROLLED_BACK',
            reason: 'PLATFORM_ROLLED_BACK',
            isAdminPreview: false,
        });

        // GET /platform/workspaces includes only non-NONE overrides alongside legacy features[]
        const listRes = await request(app)
            .get('/api/v1/platform/workspaces')
            .query({ search: 'Savannah Events Ltd' })
            .set('Cookie', admin.cookie);

        expect(listRes.status).toBe(200);
        const listed = listRes.body.data.find((w: any) => w.id === ws.id);
        expect(listed).toBeDefined();
        expect(Array.isArray(listed.features)).toBe(true);
        // `enabled` reflects the preserved saved workspace toggle while `adminOverride`
        // enforces the superadmin override (e.g. TICKETING stays saved ON from factory
        // seeding while FORCE_DISABLE blocks members).
        expect(listed.featureOverrides).toEqual(
            expect.arrayContaining([
                { featureKey: 'INVENTORY', adminOverride: 'FORCE_ENABLE', enabled: true },
                { featureKey: 'TICKETING', adminOverride: 'FORCE_DISABLE', enabled: true },
            ]),
        );
        expect(listed.featureOverrides).toHaveLength(2);
    });
});
