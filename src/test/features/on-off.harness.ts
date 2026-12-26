/**
 * What the ON/OFF suites share: a business set up the way a person sets one
 * up — through the API, wizard included — and the platform levers InChange
 * holds over it. Everything goes over HTTP, so a passing test says the whole
 * path works: route guard, validation, service and database.
 */
import { randomUUID } from 'node:crypto';
import { expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { testPrisma } from '../setup';
import { resolveService } from '../container';
import { createUser } from '../factories';
import { FeatureResolverService } from '../../core/features/feature-resolver.service';
import { LedgerIntegrityService } from '../../core/ledger/integrity.service';
import type { FeatureKeyId, FeatureLifecycleId } from '../../core/features/feature-catalog';
import type { FeatureAdminOverrideId, ResolvedFeature } from '../../core/features/feature-resolution';

let app: import('express').Express;

/** Call from `beforeAll`: the app reads its configuration when first imported. */
export async function loadApp() {
    await import('../../config/container');
    app = (await import('../../app')).default;
}

export const forgetPlatformCache = () =>
    resolveService(FeatureResolverService).invalidatePlatformFeatureCache();

type Method = 'get' | 'post' | 'patch' | 'put' | 'delete';
export type Api = (method: Method, path: string, body?: object) => Promise<request.Response>;

async function apiFor(user: { id: string; email: string }, isSuperAdmin = false): Promise<Api> {
    const { config } = await import('../../config');
    const token = jwt.sign(
        { userId: user.id, email: user.email, isSuperAdmin, jti: `test-${randomUUID()}` },
        config.JWT_ACCESS_SECRET,
        { expiresIn: '15m' },
    );
    return async (method, path, body) => {
        const req = request(app)[method](`/api/v1${path}`).set('Cookie', `accessToken=${token}`);
        return method === 'get' ? req : req.set('Idempotency-Key', randomUUID()).send(body ?? {});
    };
}

/** A call made with an integration key instead of a session. */
export const withApiKey = (key: string, path: string, body: object) =>
    request(app).post(`/api/v1${path}`).set('x-api-key', key).set('Idempotency-Key', randomUUID()).send(body);

export interface Person {
    id: string;
    email: string;
    api: Api;
}

export async function person(): Promise<Person> {
    const user = await createUser();
    return { id: user.id, email: user.email, api: await apiFor(user) };
}

export async function superAdmin(): Promise<Person> {
    const user = await createUser();
    await testPrisma.user.update({ where: { id: user.id }, data: { isSuperAdmin: true } });
    return { id: user.id, email: user.email, api: await apiFor(user, true) };
}

/** The answer's data, or a failure that says what the server objected to. */
export function ok(res: request.Response, status?: number) {
    const said = `${res.status} ${res.body.code ?? ''} ${res.body.message ?? ''} ${JSON.stringify(res.body.errors ?? '')}`;
    if (status) expect(res.status, said).toBe(status);
    else expect(res.status, said).toBeLessThan(300);
    return res.body.data;
}

/** Refused because of a feature — which one, and why. */
export function refused(res: request.Response, feature: FeatureKeyId, reason?: string) {
    expect({ status: res.status, code: res.body.code, feature: res.body.details?.feature }, res.body.message)
        .toEqual({ status: 403, code: 'FEATURE_DISABLED', feature });
    if (reason) expect(res.body.details.reason).toBe(reason);
}

export interface Business {
    owner: Person;
    api: Api;
    /** `/workspaces/:id` */
    path: string;
    id: string;
    book: string;
    wallet: string;
    customer: string;
}

/**
 * A business created by the wizard with `modules` selected, one cashbook, one
 * wallet and one customer. The other top-level modules are off; sub-features
 * are on, as InChange ships them.
 */
export async function business(modules: FeatureKeyId[] = [], owner?: Person): Promise<Business> {
    const who = owner ?? (await person());
    const ws = ok(await who.api('post', '/workspaces', {
        name: `Business ${randomUUID().slice(0, 8)}`,
        type: 'BUSINESS',
        defaultCurrency: 'UGX',
        selectedFeatures: modules,
    }), 201);
    return furnish(who, ws.id);
}

/** The same for the person's own workspace, with `modules` switched on in Settings. */
export async function personal(modules: FeatureKeyId[] = [], owner?: Person): Promise<Business> {
    const who = owner ?? (await person());
    const ws = await testPrisma.workspace.create({
        data: { name: 'My books', type: 'PERSONAL', ownerId: who.id, defaultCurrency: 'UGX' },
    });
    const home = await furnish(who, ws.id);
    if (modules.length) ok(await toggle(home, Object.fromEntries(modules.map((key) => [key, true]))));
    return home;
}

async function furnish(who: Person, id: string): Promise<Business> {
    const path = `/workspaces/${id}`;
    const existing = await testPrisma.cashbook.findFirst({ where: { workspaceId: id }, select: { id: true } });
    const book = existing?.id
        ?? ok(await who.api('post', `/cashbooks/workspace/${id}`, { name: 'Main book', currency: 'UGX' })).id;
    const kind = (await testPrisma.accountType.findFirst({ where: { workspaceId: id, classification: 'ASSET' } }))
        ?? (await testPrisma.accountType.create({ data: { workspaceId: id, name: 'Cash', classification: 'ASSET' } }));
    const wallet = ok(await who.api('post', `${path}/accounts`, {
        accountTypeId: kind.id, name: 'Till', currency: 'UGX', initialBalance: '0', allowNegative: true,
    })).id;
    const customer = await testPrisma.contact.create({
        data: { workspaceId: id, type: 'CUSTOMER', name: 'Ada Client' },
    });
    return { owner: who, api: who.api, path, id, book, wallet, customer: customer.id };
}

/** Settings → Features. */
export const toggle = (
    b: Business,
    changes: Partial<Record<FeatureKeyId, boolean>>,
    options: { cascadeDependents?: boolean } = {},
) =>
    b.api('patch', `${b.path}/features`, {
        changes: Object.entries(changes).map(([featureKey, enabled]) => ({ featureKey, enabled })),
        ...options,
    });

/** InChange's levers, pulled through the platform console's own endpoints. */
export function platform(admin: Person) {
    return {
        override: async (b: Pick<Business, 'id'>, key: FeatureKeyId, adminOverride: FeatureAdminOverrideId) =>
            ok(await admin.api('patch', `/platform/workspaces/${b.id}/features`, {
                featureKey: key, adminOverride, reason: 'on/off test',
            })),
        lifecycle: async (key: FeatureKeyId, lifecycle: FeatureLifecycleId) =>
            ok(await admin.api('patch', `/platform/features/${key}`, {
                lifecycle, ...(lifecycle === 'ROLLED_BACK' ? { rollbackReason: 'on/off test' } : {}),
            })),
        minPlan: async (key: FeatureKeyId, minPlan: 'FREE' | 'GROWTH') =>
            ok(await admin.api('patch', `/platform/features/${key}`, { minPlan })),
    };
}

/** What the workspace's own people get. */
export async function resolved(b: Business): Promise<Record<FeatureKeyId, ResolvedFeature>> {
    const { features } = ok(await b.api('get', `${b.path}/features`)) as { features: ResolvedFeature[] };
    return Object.fromEntries(features.map((f) => [f.key, f])) as Record<FeatureKeyId, ResolvedFeature>;
}

/** The saved switches, as rows. */
export async function saved(b: Pick<Business, 'id'>): Promise<Record<string, boolean>> {
    const rows = await testPrisma.workspaceFeature.findMany({ where: { workspaceId: b.id } });
    return Object.fromEntries(rows.map((r) => [r.featureKey, r.enabled]));
}

/** Every ledger check passes: balanced journals, and caches that agree with them. */
export async function expectBooksWhole(b: Pick<Business, 'id'>) {
    const report = await resolveService(LedgerIntegrityService).verifyWorkspace(b.id);
    expect(report.findings).toEqual([]);
    expect(report.stats.journalEntries).toBeGreaterThan(0);
}

export const today = (days = 0) =>
    new Date(Date.now() + 3 * 3_600_000 + days * 86_400_000).toISOString().slice(0, 10);
export const at = (days = 0) => `${today(days)}T09:00:00.000Z`;
export const now = () => new Date().toISOString();
