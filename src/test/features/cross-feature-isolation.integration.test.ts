/**
 * One feature being off must not break another that is on.
 *
 * Addressing somebody by email belongs to no single feature: stock requests
 * and rental contracts do it too. And an item is still an item when the
 * catalogue it would have been listed in is switched off.
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { resetDatabase, testPrisma } from '../setup';
import { resolveService } from '../container';
import { createUser, createWorkspace } from '../factories';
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

async function cookieFor(user: { id: string; email: string }) {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin: false, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return `accessToken=${token}`;
}

describe('GET /users/lookup', () => {
    const lookup = async (email: string, path = '/api/v1/users/lookup') =>
        request(app).get(path).query({ email }).set('Cookie', await cookieFor(await createUser()));

    it('finds an account by exact email, whatever its case, and returns only what names it', async () => {
        const bob = await createUser();
        const res = await lookup(bob.email.toUpperCase());

        expect(res.status).toBe(200);
        expect(res.body.data).toEqual({
            id: bob.id,
            email: bob.email,
            firstName: bob.firstName,
            lastName: bob.lastName,
        });

        const partial = await lookup(bob.email.slice(1));
        expect(partial.status).toBe(404);
        expect(partial.body.code).toBe('USER_NOT_FOUND');
    });

    it('does not find a deactivated account', async () => {
        const bob = await createUser();
        await testPrisma.user.update({ where: { id: bob.id }, data: { isActive: false } });
        expect((await lookup(bob.email)).status).toBe(404);
    });

    it('needs a signed-in caller and a real address', async () => {
        const bob = await createUser();
        const anonymous = await request(app).get('/api/v1/users/lookup').query({ email: bob.email });
        expect(anonymous.status).toBe(401);
        expect((await lookup('not-an-email')).status).toBe(400);
    });

    it('keeps answering while Peer Links is withdrawn, unlike the path it replaces', async () => {
        const bob = await createUser();
        const old = '/api/v1/peer-links/users/lookup';
        expect((await lookup(bob.email, old)).body.data.id).toBe(bob.id);

        await testPrisma.platformFeature.update({
            where: { key: 'OBLIGATIONS.PEER_LINKS' },
            data: { lifecycle: 'ROLLED_BACK' },
        });
        resolver().invalidatePlatformFeatureCache();

        expect((await lookup(bob.email, old)).status).toBe(403);
        const res = await lookup(bob.email);
        expect(res.status).toBe(200);
        expect(res.body.data.id).toBe(bob.id);
    });
});

describe('creating an inventory item that asks for a catalogue product', () => {
    async function create(catalogOn: boolean) {
        const owner = await createUser();
        const ws = await createWorkspace(owner.id);
        await testPrisma.workspaceFeature.update({
            where: { workspaceId_featureKey: { workspaceId: ws.id, featureKey: 'INVOICING.CATALOG' } },
            data: catalogOn ? { enabled: true } : { adminOverride: 'FORCE_DISABLE' },
        });
        const res = await request(app)
            .post(`/api/v1/workspaces/${ws.id}/inventory/items`)
            .set('Cookie', await cookieFor(owner))
            .send({ name: 'Projector', unit: 'pcs', sellingPrice: '500', createProductService: true });
        const products = await testPrisma.productService.count({ where: { workspaceId: ws.id } });
        return { res, products };
    }

    it('creates both while the catalogue is on', async () => {
        const { res, products } = await create(true);
        expect(res.status).toBe(201);
        expect(products).toBe(1);
    });

    it('creates the item alone while the catalogue is off', async () => {
        const { res, products } = await create(false);
        expect(res.status).toBe(201);
        expect(res.body.data).toMatchObject({ name: 'Projector', productsServices: [] });
        expect(products).toBe(0);
    });
});
