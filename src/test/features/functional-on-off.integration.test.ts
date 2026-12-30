/**
 * Every feature at work, on and off, through the API: what it is for still
 * gets done with the features it does not need switched off, and once it is
 * off itself nothing new can be written through it — while the money already
 * recorded can still be put right.
 *
 * Where money or stock moves, the ledger is checked afterwards.
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { resetDatabase, testPrisma } from '../setup';
import { addWorkspaceMember } from '../factories';
import { WorkspaceRole } from '../../core/types';
import {
    type Business,
    type Person,
    at,
    business,
    expectBooksWhole,
    forgetPlatformCache,
    loadApp,
    now,
    ok,
    person,
    personal,
    platform,
    refused,
    resolved,
    superAdmin,
    today,
    toggle,
    withApiKey,
} from './on-off.harness';
import type { FeatureKeyId } from '../../core/features/feature-catalog';

let inchange: ReturnType<typeof platform>;

beforeAll(loadApp);
beforeEach(async () => {
    await resetDatabase();
    forgetPlatformCache();
    inchange = platform(await superAdmin());
});
afterEach(forgetPlatformCache);

/** Taken away by InChange, whatever the workspace has saved. */
const without = async (b: Business, ...keys: FeatureKeyId[]) => {
    for (const key of keys) await inchange.override(b, key, 'FORCE_DISABLE');
};
const giveBack = (b: Business, key: FeatureKeyId) => inchange.override(b, key, 'NONE');

const post = (b: Business, type: 'INCOME' | 'EXPENSE', amount: string, more: object = {}) =>
    b.api('post', `/entries/cashbook/${b.book}`, {
        type, amount, description: `${type} of ${amount}`, accountId: b.wallet, entryDate: now(), ...more,
    });
const reverse = (b: Business, entryId: string) =>
    b.api('delete', `/entries/${entryId}/cashbook/${b.book}`, { reason: 'Recorded by mistake' });
/** What is in the till. */
const balance = async (b: Business) =>
    Number((await testPrisma.account.findUniqueOrThrow({ where: { id: b.wallet } })).balance);
const onHand = async (itemId: string) =>
    (await testPrisma.inventoryStock.findUniqueOrThrow({ where: { itemId } })).quantityOnHand;

async function stockItem(b: Business, quantity: number, more: object = {}): Promise<string> {
    const item = ok(await b.api('post', `${b.path}/inventory/items`, {
        name: `Item ${randomUUID().slice(0, 6)}`, unit: 'pcs', commercialMode: 'SELL_AND_RENT', ...more,
    }), 201);
    ok(await b.api('post', `${b.path}/inventory/transactions`, {
        itemId: item.id, transactionType: 'PURCHASE', quantity, unitCost: '1000',
    }));
    return item.id;
}

const line = (more: object = {}) => ({ name: 'Consulting', quantity: '2', unitPrice: '500', ...more });
const rentalLine = (inventoryItemId: string) => line({
    name: 'Hire', quantity: '1', lineType: 'RENTAL', inventoryItemId,
    rentalStart: at(), rentalPeriodUnit: 'DAY', rentalPeriodCount: 2,
});
const invoice = (b: Business, items: object[], more: object = {}) =>
    b.api('post', `${b.path}/invoices`, {
        customerId: b.customer, cashbookId: b.book, issueDate: now(), dueDate: at(14), currency: 'UGX', items, ...more,
    });
const invoiceRow = (id: string) => testPrisma.invoice.findUniqueOrThrow({ where: { id } });

describe('Cashbooks & wallets', () => {
    it('take money in and out, and put it right, with everything else off', async () => {
        const b = await business();
        await without(b, 'OBLIGATIONS', 'TARGETS', 'GOALS', 'CASHBOOKS.SHARED_ENTRIES', 'CASHBOOKS.RECEIPTS');
        const on = Object.values(await resolved(b)).filter((f) => f.enabled).map((f) => f.key);
        expect(on).toEqual(['CASHBOOKS']);

        const income = ok(await post(b, 'INCOME', '900', { contactId: b.customer }), 201);
        ok(await post(b, 'EXPENSE', '200'), 201);
        expect(await balance(b)).toBe(700);
        ok(await b.api('patch', `/entries/${income.id}/cashbook/${b.book}`, {
            amount: '1000', expectedVersion: income.version,
        }));
        expect(await balance(b)).toBe(800);
        ok(await reverse(b, income.id));
        expect(await balance(b)).toBe(-200);
        await expectBooksWhole(b);
    });

    it('print receipts while Payment receipts is on, and not after', async () => {
        const b = await business();
        const income = ok(await post(b, 'INCOME', '900', { contactId: b.customer }), 201);
        const receipt = (rest = '') => b.api('get', `/entries/${income.id}/receipt${rest}/cashbook/${b.book}`);
        ok(await receipt());
        expect((await receipt('/pdf')).headers['content-type']).toContain('application/pdf');

        await without(b, 'CASHBOOKS.RECEIPTS');
        refused(await receipt(), 'CASHBOOKS.RECEIPTS', 'ADMIN_FORCE_DISABLED');
        refused(await receipt('/pdf'), 'CASHBOOKS.RECEIPTS');
        refused(
            await b.api('post', `/entries/${income.id}/receipt/send/cashbook/${b.book}`, { email: 'ada@example.test' }),
            'CASHBOOKS.RECEIPTS',
        );
        expect(await balance(b)).toBe(900);
    });

    it('offer an entry to the other person while Shared entries is on, and only then', async () => {
        const [seller, buyer] = [await business(), await personal()];
        const contact = await testPrisma.contact.create({
            data: { workspaceId: seller.id, type: 'VENDOR', name: 'Bo Buyer', userId: buyer.owner.id, email: buyer.owner.email },
        });
        const offers = (sourceEntryId: string) => testPrisma.sharedEntry.findMany({ where: { sourceEntryId } });

        const first = ok(await post(seller, 'EXPENSE', '300', { contactId: contact.id }), 201);
        const [offer] = await offers(first.id);
        expect(offer).toMatchObject({ status: 'PENDING', type: 'INCOME' });
        ok(await seller.api('get', `/entries/${first.id}/sharing/cashbook/${seller.book}`));
        ok(await buyer.api('post', `/shared-entries/${offer.id}/accept`, {
            cashbookId: buyer.book, accountId: buyer.wallet, expectedVersion: offer.sourceVersion,
        }));
        expect(await balance(buyer)).toBe(300);
        await expectBooksWhole(buyer);

        // One is still waiting when the feature goes.
        const second = ok(await post(seller, 'EXPENSE', '50', { contactId: contact.id }), 201);
        await without(seller, 'CASHBOOKS.SHARED_ENTRIES');
        refused(await seller.api('get', `/entries/${second.id}/sharing/cashbook/${seller.book}`), 'CASHBOOKS.SHARED_ENTRIES');
        const third = ok(await post(seller, 'EXPENSE', '70', { contactId: contact.id }), 201);
        expect(await offers(third.id)).toEqual([]);

        // Taking the entry back still takes its offer back.
        expect(await offers(second.id)).toMatchObject([{ status: 'PENDING' }]);
        ok(await reverse(seller, second.id));
        expect(await offers(second.id)).toMatchObject([{ status: 'CANCELLED' }]);
        await expectBooksWhole(seller);
    });
});

describe('Receivables & payables', () => {
    const owe = (b: Business, type: 'RECEIVABLE' | 'PAYABLE', totalAmount: string) =>
        b.api('post', `/cashbooks/${b.book}/obligations`, { type, title: `${type} for Ada`, totalAmount, contactId: b.customer });
    const outstanding = async (id: string) =>
        Number((await testPrisma.cashbookObligation.findUniqueOrThrow({ where: { id } })).outstandingAmount);

    it('open and are paid in parts with Peer loans off', async () => {
        const b = await business();
        await without(b, 'OBLIGATIONS.PEER_LINKS');
        const receivable = ok(await owe(b, 'RECEIVABLE', '1000'), 201);
        const payable = ok(await owe(b, 'PAYABLE', '600'), 201);
        ok(await post(b, 'INCOME', '400', { obligationId: receivable.id }), 201);
        ok(await post(b, 'EXPENSE', '600', { obligationId: payable.id }), 201);
        expect(await outstanding(receivable.id)).toBe(600);
        expect(await outstanding(payable.id)).toBe(0);
        refused(
            await b.api('post', `/cashbooks/${b.book}/peer-links`, {
                direction: 'LENDING', counterpartyEmail: 'bo@example.test', title: 'Loan', totalAmount: '100',
            }),
            'OBLIGATIONS.PEER_LINKS',
        );
        expect(await testPrisma.peerLink.count()).toBe(0);
        await expectBooksWhole(b);
    });

    it.each<FeatureKeyId>(['OBLIGATIONS.PEER_LINKS', 'OBLIGATIONS'])(
        'do not take on a loan once the person who offered it has lost %s',
        async (key) => {
            const [lender, borrower] = [await business(), await personal()];
            const offer = async (title: string) => ok(await lender.api('post', `/cashbooks/${lender.book}/peer-links`, {
                direction: 'LENDING', counterpartyEmail: borrower.owner.email, title, totalAmount: '100',
            }), 201).id as string;
            const [first, second] = [await offer('First'), await offer('Second')];
            const accept = (id: string) => borrower.api('post', `/peer-links/${id}/accept`, { cashbookId: borrower.book });
            ok(await accept(first));
            expect(await testPrisma.cashbookObligation.count()).toBe(2);

            await without(lender, key);
            const res = await accept(second);
            refused(res, 'OBLIGATIONS.PEER_LINKS');
            expect(res.body.message).toMatch(/^The person who sent this loan/);
            expect(await testPrisma.cashbookObligation.count()).toBe(2);
            ok(await borrower.api('post', `/peer-links/${second}/decline`));
            for (const b of [lender, borrower]) await expectBooksWhole(b);
        },
    );

    it.each(['force-disabled here', 'rolled back everywhere'])(
        'once %s, nothing can open one by any route, and what was recorded can be reversed',
        async (how) => {
            const b = await business(['INVOICING', 'PROJECTS_TASKS', 'PROJECTS_TASKS.EXPENSE_CLAIMS']);
            const old = ok(await owe(b, 'RECEIVABLE', '1000'), 201);
            const part = ok(await post(b, 'INCOME', '400', { obligationId: old.id }), 201);
            const draft = ok(await invoice(b, [line()]), 201);
            const project = ok(await b.api('post', `${b.path}/projects`, { name: 'Website' }), 201);

            if (how.startsWith('force')) await without(b, 'OBLIGATIONS');
            else await inchange.lifecycle('OBLIGATIONS', 'ROLLED_BACK');
            const count = async () => ({
                obligations: await testPrisma.cashbookObligation.count({ where: { workspaceId: b.id } }),
                journals: await testPrisma.journalEntry.count({ where: { workspaceId: b.id } }),
                invoices: await testPrisma.invoice.count({ where: { workspaceId: b.id } }),
                claims: await testPrisma.taskExpenseClaim.count({ where: { workspaceId: b.id } }),
            });
            const before = await count();

            refused(await owe(b, 'PAYABLE', '10'), 'OBLIGATIONS');
            refused(await b.api('post', `${b.path}/invoices/${draft.id}/send`), 'INVOICING', 'DEPENDENCY_DISABLED');
            refused(await invoice(b, [line()]), 'INVOICING', 'DEPENDENCY_DISABLED');
            refused(
                await b.api('post', `${b.path}/expense-claims`, {
                    projectId: project.id, amount: '50', currency: 'UGX', description: 'Taxi',
                    incurredOn: today(), paymentSource: 'OWN_MONEY',
                }),
                'PROJECTS_TASKS.EXPENSE_CLAIMS',
                'DEPENDENCY_DISABLED',
            );
            expect(await count()).toEqual(before);
            expect((await invoiceRow(draft.id)).status).toBe('DRAFT');

            ok(await reverse(b, part.id));
            expect(await outstanding(old.id)).toBe(1000);
            await expectBooksWhole(b);
        },
    );
});

describe('Invoicing', () => {
    const send = (b: Business, id: string, body: object = {}) => b.api('post', `${b.path}/invoices/${id}/send`, body);

    it('bills and is paid for plain work, with the catalogue and stock off', async () => {
        const b = await business(['INVOICING']);
        const tax = ok(await b.api('post', `${b.path}/catalog/taxes`, { name: 'VAT', rate: '18' }), 201);
        const service = ok(await b.api('post', `${b.path}/catalog/products`, { name: 'Shoot', price: '1000', type: 'SERVICE' }), 201);
        await without(b, 'INVOICING.CATALOG');
        const draft = ok(await invoice(b, [line()]), 201);
        ok(await b.api('patch', `${b.path}/invoices/${draft.id}`, { items: [line({ quantity: '3' })], notes: 'Three days' }));
        ok(await send(b, draft.id, { paymentAmount: '1500', accountId: b.wallet }));
        expect(await invoiceRow(draft.id)).toMatchObject({ status: 'PAID' });
        expect(await balance(b)).toBe(1500);
        await expectBooksWhole(b);

        refused(await invoice(b, [line({ productServiceId: service.id })]), 'INVOICING.CATALOG');
        refused(await invoice(b, [line({ taxId: tax.id })]), 'INVOICING.CATALOG');
    });

    it('uses a service and a tax from the catalogue', async () => {
        const b = await business(['INVOICING']);
        const tax = ok(await b.api('post', `${b.path}/catalog/taxes`, { name: 'VAT', rate: '18' }), 201);
        const service = ok(await b.api('post', `${b.path}/catalog/products`, {
            name: 'Photo shoot', price: '1000', type: 'SERVICE', taxId: tax.id,
        }), 201);
        const draft = ok(await invoice(b, [line({ productServiceId: service.id, taxId: tax.id, quantity: '1', unitPrice: '1000' })]), 201);
        ok(await send(b, draft.id));
        expect(Number((await invoiceRow(draft.id)).totalAmount)).toBe(1180);
        await expectBooksWhole(b);
    });

    it('sells stock with Inventory on, and rents it only with Item rentals on', async () => {
        const b = await business(['INVOICING', 'INVENTORY']);
        const item = await stockItem(b, 10);
        const sale = ok(await invoice(b, [line({ inventoryItemId: item })]), 201);
        ok(await send(b, sale.id));
        expect(await onHand(item)).toBe(8);

        refused(await invoice(b, [rentalLine(item)]), 'INVENTORY.ITEM_RENTALS', 'WORKSPACE_DISABLED');
        expect(await testPrisma.inventoryRental.count({ where: { workspaceId: b.id } })).toBe(0);

        ok(await toggle(b, { 'INVENTORY.ITEM_RENTALS': true }));
        const hire = ok(await invoice(b, [rentalLine(item)]), 201);
        ok(await send(b, hire.id));
        const rental = await testPrisma.inventoryRental.findFirstOrThrow({ where: { invoiceId: hire.id } });
        expect(rental.status).toBe('ACTIVE');
        ok(await b.api('post', `${b.path}/inventory/rentals/${rental.id}/return`));
        expect((await testPrisma.inventoryRental.findUniqueOrThrow({ where: { id: rental.id } })).status).toBe('RETURNED');
        expect(await onHand(item)).toBe(8);
        await expectBooksWhole(b);
    });

    it('does not move stock or start a rental from a draft written before those went off', async () => {
        const b = await business(['INVOICING', 'INVENTORY', 'INVENTORY.ITEM_RENTALS']);
        const item = await stockItem(b, 10);
        const hire = ok(await invoice(b, [rentalLine(item)]), 201);
        const sale = ok(await invoice(b, [line({ inventoryItemId: item })]), 201);

        ok(await toggle(b, { 'INVENTORY.ITEM_RENTALS': false }));
        refused(await send(b, hire.id), 'INVENTORY.ITEM_RENTALS', 'WORKSPACE_DISABLED');
        ok(await toggle(b, { INVENTORY: false }));
        refused(await send(b, sale.id), 'INVENTORY', 'WORKSPACE_DISABLED');

        expect((await invoiceRow(hire.id)).status).toBe('DRAFT');
        expect((await invoiceRow(sale.id)).status).toBe('DRAFT');
        expect(await onHand(item)).toBe(10);
        expect(await testPrisma.inventoryRental.count({ where: { workspaceId: b.id } })).toBe(0);
        expect(await testPrisma.cashbookObligation.count({ where: { workspaceId: b.id } })).toBe(0);

        // Rewritten without the stock it goes out as any other.
        ok(await b.api('patch', `${b.path}/invoices/${sale.id}`, { items: [line()] }));
        ok(await send(b, sale.id));
        expect(await onHand(item)).toBe(10);
        await expectBooksWhole(b);
    });

    it('still takes an old invoice back, stock and all, once Inventory is off', async () => {
        const b = await business(['INVOICING', 'INVENTORY']);
        const item = await stockItem(b, 10);
        const sale = ok(await invoice(b, [line({ inventoryItemId: item })]), 201);
        ok(await send(b, sale.id));
        ok(await toggle(b, { INVENTORY: false }));
        ok(await b.api('post', `${b.path}/invoices/${sale.id}/void`));
        expect(await onHand(item)).toBe(10);
        await expectBooksWhole(b);
    });

    it('off: nothing is billed, while branding, receipts and payment of old invoices go on', async () => {
        const b = await business(['INVOICING']);
        const [draft, sent] = [ok(await invoice(b, [line()]), 201), ok(await invoice(b, [line()]), 201)];
        ok(await send(b, sent.id));
        ok(await toggle(b, { INVOICING: false }));

        refused(await invoice(b, [line()]), 'INVOICING', 'WORKSPACE_DISABLED');
        refused(await send(b, draft.id), 'INVOICING');
        refused(await b.api('post', `${b.path}/invoices/${sent.id}/void`), 'INVOICING');
        ok(await b.api('patch', `${b.path}/branding`, { accentColor: '#3554F2' }));

        const receivable = await testPrisma.cashbookObligation.findFirstOrThrow({ where: { referenceId: sent.id } });
        const paid = ok(await post(b, 'INCOME', '1000', { obligationId: receivable.id, contactId: b.customer }), 201);
        ok(await b.api('get', `/entries/${paid.id}/receipt/cashbook/${b.book}`));
        expect((await invoiceRow(sent.id)).status).toBe('PAID');
        await expectBooksWhole(b);
    });
});

describe('Inventory', () => {
    const buy = (b: Business, itemId: string, quantity: number) =>
        post(b, 'EXPENSE', String(quantity * 1000), { inventoryItems: [{ itemId, quantity, unitCost: '1000' }] });

    it('buys and sells through the cashbook with Stock transfers off', async () => {
        const b = await business(['INVENTORY']);
        await without(b, 'INVENTORY.STOCK_TRANSFERS');
        const item = await stockItem(b, 5);
        ok(await buy(b, item, 5), 201);
        ok(await post(b, 'INCOME', '3000', { inventoryItems: [{ itemId: item, quantity: 2, sellingPrice: '1500' }] }), 201);
        expect(await onHand(item)).toBe(8);
        refused(
            await b.api('post', `${b.path}/agreements/stock-requests`, { itemId: item, quantity: 1, vendorEmail: 'bo@example.test' }),
            'INVENTORY.STOCK_TRANSFERS',
        );
        await expectBooksWhole(b);
    });

    it('off: no stock moves by any route, and an old purchase can still be reversed', async () => {
        const b = await business(['INVENTORY', 'INVENTORY.ITEM_RENTALS']);
        const item = await stockItem(b, 5);
        const bought = ok(await buy(b, item, 5), 201);
        ok(await toggle(b, { INVENTORY: false }, { cascadeDependents: true }));

        refused(await b.api('post', `${b.path}/inventory/transactions`, {
            itemId: item, transactionType: 'PURCHASE', quantity: 1, unitCost: '1',
        }), 'INVENTORY');
        refused(await buy(b, item, 1), 'INVENTORY');
        refused(await b.api('post', `${b.path}/inventory/rentals/direct`), 'INVENTORY');
        refused(
            await b.api('post', `${b.path}/agreements/stock-requests`, { itemId: item, quantity: 1, vendorEmail: 'bo@example.test' }),
            'INVENTORY.STOCK_TRANSFERS',
            'PARENT_DISABLED',
        );
        // Correcting the note on an old purchase is not a stock movement.
        ok(await b.api('patch', `/entries/${bought.id}/cashbook/${b.book}`, { description: 'Five tents' }));
        expect(await onHand(item)).toBe(10);
        ok(await reverse(b, bought.id));
        expect(await onHand(item)).toBe(5);
        await expectBooksWhole(b);
    });

    describe('a rental contract sent to somebody else', () => {
        async function offered() {
            const [lender, borrower] = [await business(['INVENTORY', 'INVENTORY.ITEM_RENTALS']), await personal()];
            const item = await stockItem(lender, 5);
            const agreement = ok(await lender.api('post', `${lender.path}/agreements/rental-agreements/${item}`, {
                quantity: 2, borrowerEmail: borrower.owner.email, periodUnit: 'DAY', periodCount: 1, startDate: at(), rate: '500',
            }), 201);
            const accept = () => borrower.api('post', `/agreements/rental-agreements/${agreement.id}/accept`, { borrowerWorkspaceId: borrower.id });
            const rentals = () => testPrisma.inventoryRental.count({ where: { workspaceId: lender.id } });
            return { lender, borrower, item, agreement, accept, rentals };
        }

        it('starts when it is accepted, without Inventory on the borrower’s side', async () => {
            const { lender, borrower, accept, rentals } = await offered();
            expect((await resolved(borrower)).INVENTORY.enabled).toBe(false);
            ok(await accept());
            expect(await rentals()).toBe(1);
            expect((await resolved(borrower)).INVENTORY.enabled).toBe(false);
        });

        it.each<FeatureKeyId>(['INVENTORY.ITEM_RENTALS', 'INVENTORY'])(
            'does not start once the lender no longer has %s, and can be called off',
            async (key) => {
                const { lender, item, agreement, accept, rentals } = await offered();
                await without(lender, key);
                const res = await accept();
                refused(res, 'INVENTORY.ITEM_RENTALS');
                expect(res.body.message).toMatch(/^The business lending these items/);
                expect(await rentals()).toBe(0);
                expect((await testPrisma.rentalAgreement.findUniqueOrThrow({ where: { id: agreement.id } })).status).toBe('PENDING');

                ok(await lender.api('post', `/agreements/rental-agreements/${agreement.id}/cancel`));
                expect(await testPrisma.inventoryStock.findUniqueOrThrow({ where: { itemId: item } }))
                    .toMatchObject({ quantityOnHand: 5, quantityReserved: 0, quantityRentedOut: 0 });
            },
        );
    });
});

describe('Properties & housing', () => {
    /** A let room, with the tenant invited and in. */
    async function letRoom() {
        const [landlord, tenant] = [await business(['HOUSING']), await personal()];
        const plan = { name: 'Hill View', defaultMonthlyRent: '5000', defaultKind: 'ROOM', unitCount: 2 };
        const preview = ok(await landlord.api('post', `${landlord.path}/housing/properties/preview`, plan));
        ok(await landlord.api('post', `${landlord.path}/housing/properties`, {
            ...plan, unitLabelPrefix: 'Unit ', unitNumberStart: 1, requestId: randomUUID(), previewToken: preview.previewToken,
        }));
        const unit = await testPrisma.housingUnit.findFirstOrThrow({ where: { workspaceId: landlord.id } });
        const contact = await testPrisma.contact.create({
            data: { workspaceId: landlord.id, type: 'CUSTOMER', name: 'Tess Tenant', userId: tenant.owner.id, email: tenant.owner.email },
        });
        const tenancy = ok(await landlord.api('post', `${landlord.path}/housing/tenancies`, {
            unitId: unit.id, tenantName: 'Tess Tenant', contactId: contact.id,
            startDate: today(), monthlyRent: '5000', dueDay: 1,
        }));
        const row = await testPrisma.housingTenancy.findUniqueOrThrow({ where: { id: tenancy.id } });
        ok(await landlord.api('post', `${landlord.path}/housing/tenancies/${row.id}/invite`, {
            contactId: contact.id, expectedVersion: row.version,
        }));
        const invited = await testPrisma.housingTenancy.findUniqueOrThrow({ where: { id: row.id } });
        ok(await tenant.api('post', `/housing/tenancies/${row.id}/accept`, { expectedVersion: invited.version }));
        return { landlord, tenant, tenancy: row.id as string };
    }
    const report = (who: Person, subject: object) => who.api('post', '/rental-issues', {
        ...subject, title: 'The tap drips', description: 'All night long', kind: 'MAINTENANCE',
    });

    it('lets a room and takes the rent, while the tenant follows along without the module', async () => {
        const { landlord, tenant, tenancy } = await letRoom();
        const [period] = await testPrisma.rentPeriod.findMany({ where: { tenancyId: tenancy }, orderBy: { dueDate: 'asc' } });
        ok(await landlord.api('post', `${landlord.path}/housing/tenancies/${tenancy}/payments`, {
            requestId: randomUUID(), cashbookId: landlord.book, accountId: landlord.wallet, entryDate: now(),
            allocations: [{ periodId: period.id, amount: '100' }],
        }));
        expect(await balance(landlord)).toBe(100);
        await expectBooksWhole(landlord);

        expect((await resolved(tenant)).HOUSING.enabled).toBe(false);
        refused(await tenant.api('get', `${tenant.path}/housing/summary`), 'HOUSING', 'WORKSPACE_DISABLED');
        ok(await tenant.api('get', '/housing/tenancies'));
        ok(await tenant.api('get', `/housing/tenancies/${tenancy}`));
        const issue = ok(await report(tenant.owner, { tenancyId: tenancy }));
        ok(await tenant.api('get', `/rental-issues/${issue.id}`));
        ok(await landlord.api('get', `/rental-issues/${issue.id}`));
        expect((ok(await tenant.api('get', '/users/me'))).portals.hasTenancies).toBe(true);
    });

    it('and Item rentals each keep their issues going while the other is off', async () => {
        const { landlord, tenant, tenancy } = await letRoom();
        ok(await toggle(landlord, { INVENTORY: true, 'INVENTORY.ITEM_RENTALS': true }));
        const item = await stockItem(landlord, 3);
        const agreement = ok(await landlord.api('post', `${landlord.path}/agreements/rental-agreements/${item}`, {
            quantity: 1, borrowerEmail: tenant.owner.email, periodUnit: 'DAY', startDate: at(),
        }), 201);
        ok(await tenant.api('post', `/agreements/rental-agreements/${agreement.id}/accept`));
        const rental = await testPrisma.inventoryRental.findFirstOrThrow({ where: { workspaceId: landlord.id } });

        ok(await toggle(landlord, { HOUSING: false }));
        ok(await report(landlord.owner, { rentalId: rental.id }));
        refused(await report(landlord.owner, { tenancyId: tenancy }), 'HOUSING');

        ok(await toggle(landlord, { HOUSING: true, 'INVENTORY.ITEM_RENTALS': false }));
        ok(await report(landlord.owner, { tenancyId: tenancy }));
        refused(await report(landlord.owner, { rentalId: rental.id }), 'INVENTORY.ITEM_RENTALS');

        // The other side of a contract can always be heard.
        ok(await report(tenant.owner, { rentalId: rental.id }));
        ok(await report(tenant.owner, { tenancyId: tenancy }));
    });
});

describe('Projects, tasks, claims and time', () => {
    /** A project with one task given to the owner. */
    async function assigned(b: Business) {
        const project = ok(await b.api('post', `${b.path}/projects`, { name: 'Website' }), 201);
        const task = ok(await b.api('post', `${b.path}/tasks`, { title: 'Write copy', projectId: project.id }), 201);
        ok(await b.api('post', `${b.path}/tasks/${task.id}/assign`, { userIds: [b.owner.id] }));
        return { project: project.id as string, task: task.id as string };
    }

    it('take a task from idea to approved without claims or time', async () => {
        const b = await business(['PROJECTS_TASKS']);
        const { project, task } = await assigned(b);
        ok(await b.api('patch', `${b.path}/tasks/${task}`, { title: 'Write the copy', priority: 'HIGH' }));
        ok(await b.api('patch', `${b.path}/tasks/${task}/status`, { status: 'IN_PROGRESS' }));
        ok(await b.api('get', `${b.path}/projects/${project}`));
        ok(await b.api('get', `${b.path}/tasks/${task}`));
        const done = ok(await b.api('post', `${b.path}/tasks/${task}/reports`, { summary: 'Written', minutesSpent: 90 }));
        ok(await b.api('post', `${b.path}/tasks/reports/${done.id}/review`, { approve: true }));

        refused(await b.api('get', `${b.path}/expense-claims`), 'PROJECTS_TASKS.EXPENSE_CLAIMS');
        refused(await b.api('post', `${b.path}/time-tracking/sessions/clock-in`), 'TIME_ATTENDANCE');
        refused(await b.api('post', `${b.path}/time-tracking/timer/start`, { taskId: task }), 'TIME_ATTENDANCE');
        expect(await testPrisma.workSession.count({ where: { workspaceId: b.id } })).toBe(0);
    });

    it('claim an expense from the till and from one’s own pocket', async () => {
        const b = await business(['PROJECTS_TASKS', 'PROJECTS_TASKS.EXPENSE_CLAIMS']);
        const { task, project } = await assigned(b);
        const claim = async (more: object) => ok(await b.api('post', `${b.path}/expense-claims`, {
            taskId: task, projectId: project, amount: '150', currency: 'UGX', description: 'Fonts', incurredOn: today(), ...more,
        }), 201).id;
        const approve = async (id: string) => {
            // Straight to the row: an upload needs the file store.
            await testPrisma.attachment.create({
                data: {
                    expenseClaimId: id, uploadedById: b.owner.id, fileName: 'receipt.pdf',
                    fileSize: 1024, mimeType: 'application/pdf', s3Key: `receipts/${id}.pdf`,
                },
            });
            ok(await b.api('post', `${b.path}/expense-claims/${id}/review`, { approve: true, cashbookId: b.book }));
        };

        await approve(await claim({ paymentSource: 'ORG_WALLET', accountId: b.wallet }));
        expect(await balance(b)).toBe(-150);
        await approve(await claim({ paymentSource: 'OWN_MONEY' }));
        expect(await balance(b)).toBe(-150);
        expect(await testPrisma.cashbookObligation.findMany({ where: { workspaceId: b.id } }))
            .toMatchObject([{ type: 'PAYABLE', status: 'OPEN' }]);
        await expectBooksWhole(b);
    });

    it('clock in and out with projects and leave off', async () => {
        const b = await business(['TIME_ATTENDANCE']);
        await without(b, 'TIME_ATTENDANCE.LEAVE_OVERTIME');
        const time = `${b.path}/time-tracking`;
        // An app that still names a task clocks in like anybody else.
        ok(await b.api('post', `${time}/sessions/clock-in`, { taskId: randomUUID() }));
        for (const read of [`${time}/sessions/active`, `${time}/sessions`, `${time}/summary`, `${b.path}/attendance/team`]) {
            ok(await b.api('get', read));
        }
        ok(await b.api('post', `${b.path}/attendance/presence`, { status: 'BREAK' }));
        ok(await b.api('post', `${time}/sessions/clock-out`, { earlyOutReason: 'Test over' }));
        expect(await testPrisma.workSession.findMany({ where: { workspaceId: b.id } })).toMatchObject([{ clockOut: expect.any(Date) }]);

        refused(await b.api('post', `${time}/timer/start`, { taskId: randomUUID() }), 'PROJECTS_TASKS');
        refused(await b.api('post', `${time}/entries`, { projectId: randomUUID(), startTime: at(-1), endTime: now() }), 'PROJECTS_TASKS');
        for (const [path, body] of [
            ['leave', { leaveTypeId: randomUUID(), startDate: today(1), endDate: today(1), reason: 'Rest' }],
            ['overtime', { businessDate: today(), requestedMinutes: 60, reason: 'Stock count' }],
            ['holidays', { date: today(3), name: 'Founders’ day' }],
            ['leave-types', { name: 'Annual leave' }],
        ] as const) {
            refused(await b.api('post', `${b.path}/attendance/${path}`, body), 'TIME_ATTENDANCE.LEAVE_OVERTIME');
        }
    });

    it('give time off with Leave & overtime on, once the business has said what kinds there are', async () => {
        const b = await business(['TIME_ATTENDANCE']);
        const hr = `${b.path}/attendance`;
        const worker = await person();
        await addWorkspaceMember(b.id, worker.id, WorkspaceRole.MEMBER);

        // A new business starts without any, and only whoever runs attendance adds them.
        expect(ok(await worker.api('get', `${hr}/leave-types`))).toEqual([]);
        expect((await worker.api('post', `${hr}/leave-types`, { name: 'Long lunch' })).status).toBe(403);
        const annual = ok(await b.api('post', `${hr}/leave-types`, { name: 'Annual leave' }), 201);
        const unpaid = ok(await b.api('post', `${hr}/leave-types`, { name: 'Unpaid leave', isPaid: false }), 201);
        expect((await b.api('post', `${hr}/leave-types`, { name: ' annual  Leave' })).body.code).toBe('LEAVE_TYPE_EXISTS');
        expect((await b.api('post', `${hr}/leave-types`, { name: '   ' })).status).toBe(400);
        expect(ok(await worker.api('get', `${hr}/leave-types`)))
            .toMatchObject([{ name: 'Annual leave', isPaid: true }, { name: 'Unpaid leave', isPaid: false }]);

        const ask = (leaveTypeId: string, from: number) =>
            worker.api('post', `${hr}/leave`, { leaveTypeId, startDate: today(from), endDate: today(from + 6), reason: 'Rest' });
        // No working hours saved, so every day counts — except a holiday.
        ok(await b.api('post', `${hr}/holidays`, { date: today(3), name: 'Founders’ day' }));
        const booked = ok(await ask(annual.id, 1), 201);
        expect(Number(booked.totalDays)).toBe(6);
        const later = ok(await ask(annual.id, 20), 201);
        ok(await b.api('post', `${hr}/leave/${booked.id}/review`, { approve: true }));
        expect(await testPrisma.leaveDay.count({ where: { leaveRequestId: booked.id } })).toBe(6);

        // Removing a kind closes it to new requests; those already made keep it.
        ok(await b.api('delete', `${hr}/leave-types/${annual.id}`));
        expect((await b.api('delete', `${hr}/leave-types/${annual.id}`)).status).toBe(404);
        expect(ok(await worker.api('get', `${hr}/leave-types`))).toMatchObject([{ id: unpaid.id }]);
        expect((await ask(annual.id, 40)).status).toBe(404);
        ok(await b.api('post', `${hr}/leave/${later.id}/review`, { approve: true }));
        expect(ok(await worker.api('get', `${hr}/leave`)).map((r: any) => r.leaveType.name)).toEqual(['Annual leave', 'Annual leave']);

        // And it can be brought back, as it is wanted now.
        const again = ok(await b.api('post', `${hr}/leave-types`, { name: 'Annual Leave', isPaid: false }), 201);
        expect(again).toMatchObject({ id: annual.id, name: 'Annual Leave', isPaid: false, isActive: true });

        const other = await business(['TIME_ATTENDANCE']);
        expect((await other.api('delete', `${other.path}/attendance/leave-types/${unpaid.id}`)).status).toBe(404);
    });

    it('do not clock anybody in or out with Time & attendance off, though an old shift can be closed', async () => {
        const b = await business(['TIME_ATTENDANCE']);
        ok(await b.api('post', `${b.path}/time-tracking/sessions/clock-in`));
        ok(await toggle(b, { TIME_ATTENDANCE: false }));
        refused(await b.api('post', `${b.path}/time-tracking/sessions/clock-out`), 'TIME_ATTENDANCE', 'WORKSPACE_DISABLED');
        refused(await b.api('post', `${b.path}/time-tracking/sessions/clock-in`), 'TIME_ATTENDANCE');
        ok(await b.api('post', '/me/attendance/close-open-session'));
        expect(await testPrisma.workSession.findMany({ where: { workspaceId: b.id } })).toMatchObject([{ clockOut: expect.any(Date) }]);
    });
});

describe('Ticketing', () => {
    async function desk(b: Business) {
        const t = `${b.path}/ticketing`;
        ok(await b.api('post', `${t}/settings/provision`));
        const session = ok(await b.api('post', `${t}/sessions`, {
            name: 'Every day', dayOfWeek: new Date(Date.now() + 3 * 3_600_000).getUTCDay(),
        }));
        const adult = ok(await b.api('post', `${t}/sessions/${session.id}/types`, { name: 'Adult', price: '1000' }));
        const sale = (quantity: number, more: object = {}) => ({
            sessionId: session.id, lines: [{ ticketTypeId: adult.id, quantity }], ...more,
        });
        return { t, sale };
    }

    it('sells and takes back tickets with Memberships off, and has no way to a member price', async () => {
        const b = await business(['TICKETING']);
        const { t, sale } = await desk(b);
        const tier = ok(await b.api('post', `${t}/membership-tiers`, { name: 'Gold', discountValue: '10' }));
        const forMembers = { name: 'Gold card', type: 'MEMBERSHIP', value: '10', membershipTierId: tier.id };
        const offer = ok(await b.api('post', `${t}/rules`, forMembers));
        await without(b, 'TICKETING.MEMBERSHIPS');

        ok(await b.api('post', `${t}/shifts/open`));
        ok(await b.api('get', `${t}/today`));
        ok(await b.api('post', `${t}/quote`, sale(2)));
        const sold = ok(await b.api('post', `${t}/sales`, sale(2, { accountId: b.wallet })));
        expect(await balance(b)).toBe(2000);
        const saleId = (sold.sale ?? sold).id;
        ok(await b.api('post', `${t}/sales/${saleId}/void`, { reason: 'Rung up twice' }));
        expect(await balance(b)).toBe(0);
        await expectBooksWhole(b);

        refused(await b.api('post', `${t}/quote`, sale(1, { memberNo: 'GOLD-1' })), 'TICKETING.MEMBERSHIPS');
        refused(await b.api('post', `${t}/sales`, sale(1, { memberNo: 'GOLD-1', accountId: b.wallet })), 'TICKETING.MEMBERSHIPS');
        refused(await b.api('post', `${t}/membership-tiers`, { name: 'Silver' }), 'TICKETING.MEMBERSHIPS');
        refused(await b.api('post', `${t}/memberships`, { tierId: tier.id, name: 'Mo' }), 'TICKETING.MEMBERSHIPS');
        // An old offer for members can be taken down, but not changed or copied.
        refused(await b.api('post', `${t}/rules`, forMembers), 'TICKETING.MEMBERSHIPS');
        refused(await b.api('patch', `${t}/rules/${offer.id}`, { value: '20' }), 'TICKETING.MEMBERSHIPS');
        ok(await b.api('delete', `${t}/rules/${offer.id}`));
        ok(await b.api('post', `${t}/rules`, { name: 'Coach party', type: 'GROUP', value: '5', config: { minQuantity: 10 } }));
    });

    it('gives a member their price with Memberships on', async () => {
        const b = await business(['TICKETING']);
        const { t, sale } = await desk(b);
        const tier = ok(await b.api('post', `${t}/membership-tiers`, { name: 'Gold', discountValue: '10', validityMonths: 12 }));
        ok(await b.api('post', `${t}/memberships`, { tierId: tier.id, contactId: b.customer, memberNo: 'GOLD-1' }));
        ok(await b.api('post', `${t}/sales`, sale(1, { memberNo: 'GOLD-1', accountId: b.wallet })));
        expect(await balance(b)).toBe(900);
        await expectBooksWhole(b);
    });

    it('off: the desk is shut, nobody new is put on it, and whoever was on it can be taken off', async () => {
        const b = await business(['TICKETING']);
        const { t, sale } = await desk(b);
        const [on, other] = [await person(), await person()];
        await testPrisma.workspaceMember.createMany({
            data: [on, other].map(({ id }) => ({ workspaceId: b.id, userId: id, role: 'MEMBER' as const })),
        });
        const tag = (who: Person, staffTag: string | null) => b.api('patch', `${b.path}/members/${who.id}`, { staffTag });
        ok(await tag(on, 'TICKETING'));
        ok(await toggle(b, { TICKETING: false }));

        refused(await b.api('post', `${t}/sales`, sale(1, { accountId: b.wallet })), 'TICKETING');
        refused(await b.api('post', `${t}/shifts/open`), 'TICKETING');
        refused(await tag(other, 'TICKETING'), 'TICKETING', 'WORKSPACE_DISABLED');
        ok(await tag(on, null));
        const tags = await testPrisma.workspaceMember.findMany({ where: { workspaceId: b.id, userId: { in: [on.id, other.id] } } });
        expect(tags.map((m) => m.staffTag)).toEqual([null, null]);
    });
});

describe('Targets', () => {
    it('are set and followed, and close when InChange takes them away', async () => {
        const b = await business();
        const body = { name: 'Monthly sales', amount: '5000', period: { kind: 'preset', preset: 'THIS_MONTH' } };
        const target = ok(await b.api('post', `${b.path}/targets`, body), 201);
        await without(b, 'TARGETS');
        refused(await b.api('get', `${b.path}/targets`), 'TARGETS', 'ADMIN_FORCE_DISABLED');
        refused(await b.api('post', `${b.path}/targets`, body), 'TARGETS');
        ok(await post(b, 'INCOME', '100'), 201);
        await giveBack(b, 'TARGETS');
        ok(await b.api('get', `${b.path}/targets/${target.id}`));
    });
});

describe('Accounting & financial statements', () => {
    it('are right on the day they are opened, whatever happened while they were closed', async () => {
        const b = await business(['INVENTORY', 'INVOICING']);
        const reports = ['balance-sheet', 'income-statement', 'trial-balance', 'general-ledger', 'cash-flow'];
        const account = await testPrisma.ledgerAccount.findFirstOrThrow({ where: { workspaceId: b.id } });
        const read = (name: string) => b.api(
            'get', `${b.path}/ledger-reports/${name}?from=${at(-30)}&to=${at(1)}&ledgerAccountId=${account.id}`,
        );
        for (const name of reports) refused(await read(name), 'ACCOUNTING', 'WORKSPACE_DISABLED');
        refused(await b.api('get', `${b.path}/chart-of-accounts`), 'ACCOUNTING');

        ok(await post(b, 'INCOME', '9000'), 201);
        const rent = ok(await post(b, 'EXPENSE', '2000'), 201);
        ok(await post(b, 'EXPENSE', '500'), 201);
        ok(await reverse(b, rent.id));
        const item = await stockItem(b, 4);
        const sale = ok(await invoice(b, [line({ inventoryItemId: item })]), 201);
        ok(await b.api('post', `${b.path}/invoices/${sale.id}/send`, { paymentAmount: '400', accountId: b.wallet }));

        ok(await toggle(b, { ACCOUNTING: true }));
        for (const name of reports) ok(await read(name));
        // The books are cash basis (docs/accounting-model.md): 9,000 and the
        // 400 paid on the invoice, less 500. The other 600 is owed, not earned.
        const [income] = ok(await read('income-statement')).byCurrency;
        expect(Number(income.sections.consolidated.totals.net)).toBe(8900);
        for (const name of ['balance-sheet', 'trial-balance']) {
            expect(Number(ok(await read(name)).byCurrency[0].outOfBalance), name).toBe(0);
        }
        const sums = await testPrisma.journalLine.aggregate({ where: { workspaceId: b.id }, _sum: { debit: true, credit: true } });
        expect(String(sums._sum.debit)).toBe(String(sums._sum.credit));
        expect(await balance(b)).toBe(8900);
        await expectBooksWhole(b);
    });
});

describe('Developer API', () => {
    it('takes entries from a key, and stops the moment it is switched off', async () => {
        const b = await business(['DEVELOPER_API']);
        const made = ok(await b.api('post', `${b.path}/api-keys`, {
            name: 'Shop', scopes: ['WRITE_ENTRIES', 'READ_ENTRIES'], allowedBookIds: [b.book],
        }), 201);
        ok(await b.api('post', `/cashbooks/workspace/${b.id}/${b.book}/integration/activate`));
        const { bookRef } = await testPrisma.cashbook.findUniqueOrThrow({ where: { id: b.book } });
        const key = made.key ?? made.rawKey ?? made.apiKey;
        const submit = () => withApiKey(key, '/integrate/entries', {
            bookRef, type: 'INCOME', amount: '250', description: 'Web sale', externalRef: randomUUID(),
        });
        const received = () => testPrisma.entry.count({ where: { cashbookId: b.book, amount: 250 } });
        expect((await submit()).status).toBe(201);
        expect(await received()).toBe(1);

        ok(await toggle(b, { DEVELOPER_API: false }));
        refused(await submit(), 'DEVELOPER_API', 'WORKSPACE_DISABLED');
        refused(await b.api('post', `${b.path}/api-keys`), 'DEVELOPER_API');
        refused(await b.api('post', `/cashbooks/workspace/${b.id}/${b.book}/integration/activate`), 'DEVELOPER_API');
        expect(await received()).toBe(1);

        ok(await toggle(b, { DEVELOPER_API: true }));
        expect((await submit()).status).toBe(201);
        expect(await received()).toBe(2);
        await expectBooksWhole(b);
    });
});

describe('Workforce & HR, not published yet', () => {
    it('is seen by nobody but the superadmin who chose to try it', async () => {
        const b = await business();
        const admin = await superAdmin();
        await testPrisma.workspaceMember.create({ data: { workspaceId: b.id, userId: admin.id, role: 'ADMIN' } });
        expect((await toggle(b, { WORKFORCE_HR: true })).body.code).toBe('FEATURE_NOT_PUBLISHED');
        const as = (who: Person): Business => ({ ...b, owner: who, api: who.api });
        ok(await toggle(as(admin), { WORKFORCE_HR: true }));

        expect((await resolved(as(admin))).WORKFORCE_HR).toMatchObject({ enabled: true, isAdminPreview: true });
        expect((await resolved(b)).WORKFORCE_HR).toMatchObject({ enabled: false, visibleInSettings: false, reason: 'PLATFORM_HIDDEN' });
    });
});
