import { randomUUID } from 'node:crypto';
import { injectable, inject } from 'tsyringe';
import {
    ContactType,
    EntryType,
    PrismaClient,
    TaskPriority,
    TaskStatus,
    WorkspaceFeatureSource,
    WorkspaceType,
} from '@prisma/client';
import { DateTime } from 'luxon';
import { WorkspacesService } from '../workspaces/workspaces.service';
import { CashbooksService } from '../cashbooks/cashbooks.service';
import { EntriesService } from '../entries/entries.service';
import { AccountTransactionsService } from '../account-transactions/account-transactions.service';
import { InventoryService } from '../inventory/inventory.service';
import { CatalogService } from '../catalog/catalog.service';
import { InvoicingService } from '../invoicing/invoicing.service';
import { TargetsService } from '../targets/targets.service';
import { HousingPropertiesService } from '../housing/housing-properties.service';
import { HousingService } from '../housing/housing.service';
import { ProjectsService } from '../projects/projects.service';
import { TasksService } from '../tasks/tasks.service';
import { logger } from '../../utils/logger';
import type { FeatureKeyId } from '../../core/features/feature-catalog';
import { enableWorkspaceFeatures } from '../../core/features/workspace-feature-seed';

/**
 * Every module the store-review workspaces demonstrate, switched on
 * explicitly so a reviewer never meets a hidden screen, whatever the platform
 * defaults are at the time. Features a workspace type cannot use are skipped.
 */
export const REVIEW_DEMO_FEATURES: FeatureKeyId[] = [
    'OBLIGATIONS',
    'OBLIGATIONS.PEER_LINKS',
    'TARGETS',
    'INVOICING',
    'INVOICING.CATALOG',
    'INVENTORY',
    'HOUSING',
    'ACCOUNTING',
    'PROJECTS_TASKS',
    'TIME_ATTENDANCE',
];

const DEMO_BUSINESS_NAME = 'Savannah Retail Demo Ltd';
const DEMO_CURRENCY = 'UGX';

/**
 * Seeds isolated, 100% fictional demonstration records for an app-store review
 * account so reviewers immediately experience populated dashboards, balanced
 * double-entry books, wallets, invoices, inventory, housing, targets and tasks.
 *
 * Safety guarantees:
 *  - Only writes inside workspaces owned solely by `userId` (never touches any
 *    other tenant or real customer data).
 *  - Uses zero real emails/phones on contacts so outbound SMTP is never sent.
 *  - Every financial mutation flows through the real double-entry services
 *    (`AccountTransactionsService`, `EntriesService`, `InvoicingService`) so
 *    `LedgerIntegrityService` reports zero variances.
 *  - The demo business workspace has zero other members (`members.length === 0`
 *    excluding the owner), so in-app account deletion is never blocked by
 *    `OWNS_SHARED_WORKSPACE`.
 *  - Idempotent: if the user already has a business workspace or any personal
 *    entries, seeding is a fast no-op.
 */
@injectable()
export class ReviewAccountDemoSeeder {
    constructor(
        @inject('PrismaClient') private prisma: PrismaClient,
        private workspacesService: WorkspacesService,
        private cashbooksService: CashbooksService,
        private entriesService: EntriesService,
        private accountTransactionsService: AccountTransactionsService,
        private inventoryService: InventoryService,
        private catalogService: CatalogService,
        private invoicingService: InvoicingService,
        private targetsService: TargetsService,
        private housingPropertiesService: HousingPropertiesService,
        private housingService: HousingService,
        private projectsService: ProjectsService,
        private tasksService: TasksService,
    ) {}

    /** True when the account has not yet been seeded with sample demo records. */
    async needsDemoData(userId: string): Promise<boolean> {
        const [businessCount, personalEntryCount] = await Promise.all([
            this.prisma.workspace.count({
                where: { ownerId: userId, type: WorkspaceType.BUSINESS, isActive: true },
            }),
            this.prisma.entry.count({
                where: {
                    cashbook: {
                        workspace: {
                            ownerId: userId,
                            type: WorkspaceType.PERSONAL,
                            isActive: true,
                        },
                    },
                },
            }),
        ]);
        return businessCount === 0 && personalEntryCount === 0;
    }

    /**
     * Keep every demonstrated module switched on in the account's workspaces.
     * Runs on every boot check (not only on first seed), so accounts seeded
     * before feature control existed are brought in line too. Idempotent.
     */
    async ensureDemoFeatures(userId: string): Promise<void> {
        const workspaces = await this.prisma.workspace.findMany({
            where: { ownerId: userId, isActive: true },
            select: { id: true, type: true },
        });
        for (const w of workspaces) {
            await enableWorkspaceFeatures(this.prisma, w.id, w.type, REVIEW_DEMO_FEATURES, {
                source: WorkspaceFeatureSource.SETUP_WIZARD,
                actorId: userId,
            });
        }
    }

    /** Populate fictional Personal + Business demo data idempotently. */
    async seedIfEmpty(userId: string): Promise<boolean> {
        if (!(await this.needsDemoData(userId))) return false;

        // Serialize per-user seeding across replicas with a session-safe check:
        // create the business workspace only after confirming inside a short
        // advisory-locked check that no sibling replica started first.
        const lockKey = `bootstrap:review-demo:${userId}`;
        const claimed = await this.prisma.$transaction(async (tx) => {
            await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;
            const existing = await tx.workspace.count({
                where: { ownerId: userId, type: WorkspaceType.BUSINESS, isActive: true },
            });
            return existing === 0;
        });
        if (!claimed) return false;

        const now = DateTime.utc();
        const daysAgoIso = (days: number) =>
            now.minus({ days }).set({ hour: 10, minute: 0, second: 0, millisecond: 0 }).toISO()!;

        await this.seedPersonalWorkspace(userId, daysAgoIso);
        await this.seedBusinessWorkspace(userId, now, daysAgoIso);

        logger.info('Review account demo data seeded', { userId, business: DEMO_BUSINESS_NAME });
        return true;
    }

    private async seedPersonalWorkspace(
        userId: string,
        daysAgoIso: (days: number) => string,
    ): Promise<void> {
        const personal = await this.prisma.workspace.findFirst({
            where: { ownerId: userId, type: WorkspaceType.PERSONAL, isActive: true },
            select: { id: true },
        });
        if (!personal) return;

        await enableWorkspaceFeatures(this.prisma, personal.id, 'PERSONAL', REVIEW_DEMO_FEATURES, {
            source: WorkspaceFeatureSource.SETUP_WIZARD,
            actorId: userId,
        });

        const [cashbook, wallets] = await Promise.all([
            this.prisma.cashbook.findFirst({
                where: { workspaceId: personal.id, isActive: true },
                orderBy: { createdAt: 'asc' },
            }),
            this.prisma.account.findMany({
                where: { workspaceId: personal.id, archivedAt: null },
            }),
        ]);
        if (!cashbook || wallets.length === 0) return;

        if (!cashbook.allowBackdate) {
            await this.prisma.cashbook.update({
                where: { id: cashbook.id },
                data: { allowBackdate: true },
            });
        }

        const byName = (name: string) =>
            wallets.find((w) => w.name.toLowerCase() === name.toLowerCase()) ?? wallets[0];
        const bank = byName('Bank');
        const momo = byName('MTN MoMo');
        const cash = byName('Cash on Hand');

        // Seed opening wallet balances via balanced direct transactions
        await this.accountTransactionsService.createDirectTransaction(personal.id, bank.id, userId, {
            type: EntryType.INCOME,
            amount: '1850000',
            description: 'Opening bank balance (Demo)',
            transactionDate: daysAgoIso(14),
        });
        await this.accountTransactionsService.createDirectTransaction(personal.id, momo.id, userId, {
            type: EntryType.INCOME,
            amount: '420000',
            description: 'Opening mobile money balance (Demo)',
            transactionDate: daysAgoIso(14),
        });
        await this.accountTransactionsService.createDirectTransaction(personal.id, cash.id, userId, {
            type: EntryType.INCOME,
            amount: '150000',
            description: 'Opening cash on hand (Demo)',
            transactionDate: daysAgoIso(14),
        });

        // Categories
        const [salaryCat, groceriesCat, utilitiesCat, transportCat] = await Promise.all([
            this.prisma.category.create({
                data: { workspaceId: personal.id, name: 'Salary & Consulting', color: '#16a34a' },
            }),
            this.prisma.category.create({
                data: { workspaceId: personal.id, name: 'Groceries', color: '#2563eb' },
            }),
            this.prisma.category.create({
                data: { workspaceId: personal.id, name: 'Utilities', color: '#d97706' },
            }),
            this.prisma.category.create({
                data: { workspaceId: personal.id, name: 'Transport', color: '#7c3aed' },
            }),
        ]);

        // Sample personal entries
        const personalEntries = [
            {
                type: 'INCOME' as const,
                amount: '2400000',
                description: 'Monthly consulting retainer (Demo)',
                categoryId: salaryCat.id,
                accountId: bank.id,
                entryDate: daysAgoIso(10),
            },
            {
                type: 'EXPENSE' as const,
                amount: '185000',
                description: 'Weekly groceries and household supplies (Demo)',
                categoryId: groceriesCat.id,
                accountId: momo.id,
                entryDate: daysAgoIso(7),
            },
            {
                type: 'EXPENSE' as const,
                amount: '95000',
                description: 'Electricity and water utility bill (Demo)',
                categoryId: utilitiesCat.id,
                accountId: momo.id,
                entryDate: daysAgoIso(5),
            },
            {
                type: 'EXPENSE' as const,
                amount: '60000',
                description: 'Fuel and local commuting (Demo)',
                categoryId: transportCat.id,
                accountId: cash.id,
                entryDate: daysAgoIso(3),
            },
            {
                type: 'INCOME' as const,
                amount: '350000',
                description: 'Weekend design project payout (Demo)',
                categoryId: salaryCat.id,
                accountId: momo.id,
                entryDate: daysAgoIso(1),
            },
        ];

        for (const entry of personalEntries) {
            await this.entriesService.createEntry(cashbook.id, userId, entry);
        }

        // Personal savings target
        await this.targetsService.create(personal.id, userId, {
            name: 'Monthly Personal Income Goal (Demo)',
            source: 'BOOKS',
            metric: 'MONEY_IN',
            amount: '3500000',
            period: { kind: 'preset', preset: 'THIS_MONTH' },
            workingDays: [1, 2, 3, 4, 5, 6, 7],
            cashbookIds: [cashbook.id],
            assigneeId: null,
            openingAmount: '0',
            repeats: true,
            alertsEnabled: true,
            emailAlerts: false,
            remindToRecord: false,
        });
    }

    private async seedBusinessWorkspace(
        userId: string,
        now: DateTime,
        daysAgoIso: (days: number) => string,
    ): Promise<void> {
        // Sole-owner business workspace (0 other members -> account deletion remains unblocked)
        const business = await this.workspacesService.createBusinessWorkspace(userId, {
            name: DEMO_BUSINESS_NAME,
            type: 'BUSINESS',
            defaultCurrency: DEMO_CURRENCY,
        });

        await enableWorkspaceFeatures(this.prisma, business.id, 'BUSINESS', REVIEW_DEMO_FEATURES, {
            source: WorkspaceFeatureSource.SETUP_WIZARD,
            actorId: userId,
        });

        await this.prisma.workspaceProfile.update({
            where: { workspaceId: business.id },
            data: {
                displayName: DEMO_BUSINESS_NAME,
                phone: '+256 700 000 000',
                addressLine1: 'Plot 14 Demo Commerce Road',
                city: 'Kampala',
                country: 'Uganda',
                taxId: 'DEMO-TIN-100024',
            },
        });

        const [defaultBook, wallets] = await Promise.all([
            this.prisma.cashbook.findFirst({
                where: { workspaceId: business.id, isActive: true },
                orderBy: { createdAt: 'asc' },
            }),
            this.prisma.account.findMany({
                where: { workspaceId: business.id, archivedAt: null },
            }),
        ]);
        if (!defaultBook || wallets.length === 0) return;

        if (!defaultBook.allowBackdate) {
            await this.prisma.cashbook.update({
                where: { id: defaultBook.id },
                data: { allowBackdate: true },
            });
        }

        // Second business cashbook for multi-book demonstration
        const expensesBook = await this.cashbooksService.createCashbook(business.id, userId, {
            name: 'Operating Expenses (Demo)',
            description: 'Rent, supplier restocks, and daily operating costs',
            currency: DEMO_CURRENCY,
            allowBackdate: true,
        });

        const byName = (name: string) =>
            wallets.find((w) => w.name.toLowerCase() === name.toLowerCase()) ?? wallets[0];
        const bank = byName('Bank');
        const momo = byName('MTN MoMo');
        const airtel = byName('Airtel Money');
        const cash = byName('Cash on Hand');

        // Balanced opening wallet funds
        await this.accountTransactionsService.createDirectTransaction(business.id, bank.id, userId, {
            type: EntryType.INCOME,
            amount: '8500000',
            description: 'Business capital opening deposit (Demo)',
            transactionDate: daysAgoIso(20),
        });
        await this.accountTransactionsService.createDirectTransaction(business.id, momo.id, userId, {
            type: EntryType.INCOME,
            amount: '2200000',
            description: 'Merchant mobile money float (Demo)',
            transactionDate: daysAgoIso(20),
        });
        await this.accountTransactionsService.createDirectTransaction(
            business.id,
            airtel.id,
            userId,
            {
                type: EntryType.INCOME,
                amount: '1150000',
                description: 'Airtel merchant float (Demo)',
                transactionDate: daysAgoIso(20),
            },
        );
        await this.accountTransactionsService.createDirectTransaction(business.id, cash.id, userId, {
            type: EntryType.INCOME,
            amount: '950000',
            description: 'Cash drawer opening float (Demo)',
            transactionDate: daysAgoIso(20),
        });

        // Categories & Payment Modes
        const [salesCat, servicesCat, suppliesCat, rentCat] = await Promise.all([
            this.prisma.category.create({
                data: { workspaceId: business.id, name: 'Retail Sales', color: '#16a34a' },
            }),
            this.prisma.category.create({
                data: { workspaceId: business.id, name: 'Delivery & Setup', color: '#0284c7' },
            }),
            this.prisma.category.create({
                data: { workspaceId: business.id, name: 'Stock & Supplies', color: '#d97706' },
            }),
            this.prisma.category.create({
                data: { workspaceId: business.id, name: 'Shop Utilities & Rent', color: '#dc2626' },
            }),
        ]);

        const [momoMode, bankMode, cashMode] = await Promise.all([
            this.prisma.paymentMode.create({
                data: { workspaceId: business.id, name: 'Mobile Money' },
            }),
            this.prisma.paymentMode.create({
                data: { workspaceId: business.id, name: 'Bank Transfer' },
            }),
            this.prisma.paymentMode.create({
                data: { workspaceId: business.id, name: 'Cash' },
            }),
        ]);

        // Offline fictional contacts (email: null so no outbound emails are ever triggered)
        const [customerA, customerB, supplier] = await Promise.all([
            this.prisma.contact.create({
                data: {
                    workspaceId: business.id,
                    name: 'Grace Namono (Demo Customer)',
                    company: 'Crestline Office Hub (Demo)',
                    type: ContactType.CUSTOMER,
                },
            }),
            this.prisma.contact.create({
                data: {
                    workspaceId: business.id,
                    name: 'David Okello (Demo Customer)',
                    company: 'Lakeside Cafe (Demo)',
                    type: ContactType.CUSTOMER,
                },
            }),
            this.prisma.contact.create({
                data: {
                    workspaceId: business.id,
                    name: 'Kampala Paper Supplies (Demo)',
                    company: 'Kampala Paper Supplies Ltd (Demo)',
                    type: ContactType.VENDOR,
                },
            }),
        ]);

        // Sample business cashbook entries
        const salesEntries = [
            {
                type: 'INCOME' as const,
                amount: '1450000',
                description: 'Counter retail sales batch — Week 1 (Demo)',
                categoryId: salesCat.id,
                paymentModeId: momoMode.id,
                accountId: momo.id,
                entryDate: daysAgoIso(12),
            },
            {
                type: 'INCOME' as const,
                amount: '980000',
                contactId: customerA.id,
                description: 'Office stationery bulk order (Demo)',
                categoryId: salesCat.id,
                paymentModeId: bankMode.id,
                accountId: bank.id,
                entryDate: daysAgoIso(9),
            },
            {
                type: 'INCOME' as const,
                amount: '640000',
                contactId: customerB.id,
                description: 'Packaging materials & express delivery (Demo)',
                categoryId: servicesCat.id,
                paymentModeId: momoMode.id,
                accountId: airtel.id,
                entryDate: daysAgoIso(6),
            },
            {
                type: 'INCOME' as const,
                amount: '820000',
                description: 'Walk-in cash register sales (Demo)',
                categoryId: salesCat.id,
                paymentModeId: cashMode.id,
                accountId: cash.id,
                entryDate: daysAgoIso(2),
            },
        ];

        for (const entry of salesEntries) {
            await this.entriesService.createEntry(defaultBook.id, userId, entry);
        }

        const expenseEntries = [
            {
                type: 'EXPENSE' as const,
                amount: '750000',
                contactId: supplier.id,
                description: 'Wholesale paper & ink restock (Demo)',
                categoryId: suppliesCat.id,
                paymentModeId: bankMode.id,
                accountId: bank.id,
                entryDate: daysAgoIso(11),
            },
            {
                type: 'EXPENSE' as const,
                amount: '480000',
                description: 'Monthly shop electricity and internet (Demo)',
                categoryId: rentCat.id,
                paymentModeId: momoMode.id,
                accountId: momo.id,
                entryDate: daysAgoIso(8),
            },
            {
                type: 'EXPENSE' as const,
                amount: '215000',
                description: 'Local rider deliveries and packaging tape (Demo)',
                categoryId: suppliesCat.id,
                paymentModeId: cashMode.id,
                accountId: cash.id,
                entryDate: daysAgoIso(4),
            },
        ];

        for (const entry of expenseEntries) {
            await this.entriesService.createEntry(expensesBook.id, userId, entry);
        }

        // Inventory items + stock-in + catalog products
        const paperItem = await this.inventoryService.createItem(business.id, userId, {
            name: 'A4 Printing Paper Box (Demo)',
            sku: 'DEMO-A4-001',
            unit: 'box',
            category: 'Stationery',
            currency: DEMO_CURRENCY,
            commercialMode: 'SELL_ONLY',
            sellingPrice: '125000',
            lowStockThreshold: 5,
            costMethod: 'WEIGHTED_AVERAGE',
            allowNegativeStock: false,
            createProductService: false,
        });
        if (!paperItem) throw new Error('Failed to seed demo paper inventory item');
        await this.inventoryService.createTransaction(business.id, userId, {
            itemId: paperItem.id,
            transactionType: 'PURCHASE',
            quantity: 25,
            unitCost: '95000',
            referenceType: 'MANUAL',
            notes: 'Opening demo inventory stock',
        });

        const tonerItem = await this.inventoryService.createItem(business.id, userId, {
            name: 'Laser Printer Toner Cartridge (Demo)',
            sku: 'DEMO-TNR-002',
            unit: 'unit',
            category: 'Office Equipment',
            currency: DEMO_CURRENCY,
            commercialMode: 'SELL_ONLY',
            sellingPrice: '210000',
            lowStockThreshold: 3,
            costMethod: 'WEIGHTED_AVERAGE',
            allowNegativeStock: false,
            createProductService: false,
        });
        if (!tonerItem) throw new Error('Failed to seed demo toner inventory item');
        await this.inventoryService.createTransaction(business.id, userId, {
            itemId: tonerItem.id,
            transactionType: 'PURCHASE',
            quantity: 12,
            unitCost: '165000',
            referenceType: 'MANUAL',
            notes: 'Opening demo toner stock',
        });

        const paperProduct = await this.catalogService.createProductService(business.id, userId, {
            name: 'A4 Printing Paper Box (Demo)',
            description: '5 reams per box — 80gsm bright white paper',
            price: '125000',
            currency: DEMO_CURRENCY,
            type: 'PRODUCT',
            isSellable: true,
            isBuyable: true,
            inventoryItemId: paperItem.id,
        });

        const setupService = await this.catalogService.createProductService(business.id, userId, {
            name: 'On-Site Office Delivery & Setup (Demo)',
            description: 'Same-day delivery and printer cartridge installation',
            price: '75000',
            currency: DEMO_CURRENCY,
            type: 'SERVICE',
            isSellable: true,
            isBuyable: false,
        });

        // Two sample invoices: 1 PAID, 1 SENT (creates live AR on Balance Sheet)
        const paidInvoice = await this.invoicingService.createInvoice(business.id, userId, {
            customerId: customerA.id,
            cashbookId: defaultBook.id,
            currency: DEMO_CURRENCY,
            issueDate: daysAgoIso(8),
            dueDate: daysAgoIso(1),
            paymentTerms: 'Payment due within 7 days.',
            notes: 'Thank you for your business (Sample Demo Invoice).',
            items: [
                {
                    productServiceId: paperProduct.id,
                    inventoryItemId: paperItem.id,
                    lineType: 'SALE',
                    name: 'A4 Printing Paper Box (Demo)',
                    quantity: '4',
                    unitPrice: '125000',
                },
                {
                    productServiceId: setupService.id,
                    lineType: 'SALE',
                    name: 'On-Site Office Delivery & Setup (Demo)',
                    quantity: '1',
                    unitPrice: '75000',
                },
            ],
        });
        if (paidInvoice) {
            await this.invoicingService.sendInvoice(paidInvoice.id, business.id, userId, {
                paymentAmount: '575000',
                accountId: bank.id,
                paymentDescription: `Settled ${paidInvoice.invoiceNumber} via Bank Transfer (Demo)`,
                entryDate: daysAgoIso(5),
            });
        }

        const openInvoice = await this.invoicingService.createInvoice(business.id, userId, {
            customerId: customerB.id,
            cashbookId: defaultBook.id,
            currency: DEMO_CURRENCY,
            issueDate: daysAgoIso(2),
            dueDate: now.plus({ days: 12 }).toISO()!,
            paymentTerms: 'Net 14 days.',
            notes: 'Awaiting settlement (Sample Demo Invoice).',
            items: [
                {
                    productServiceId: paperProduct.id,
                    inventoryItemId: paperItem.id,
                    lineType: 'SALE',
                    name: 'A4 Printing Paper Box (Demo)',
                    quantity: '3',
                    unitPrice: '125000',
                },
            ],
        });
        if (openInvoice) {
            await this.invoicingService.sendInvoice(openInvoice.id, business.id, userId);
        }

        // Business revenue target
        await this.targetsService.create(business.id, userId, {
            name: 'Monthly Sales Target (Demo)',
            source: 'BOOKS',
            metric: 'MONEY_IN',
            amount: '8000000',
            period: { kind: 'preset', preset: 'THIS_MONTH' },
            workingDays: [1, 2, 3, 4, 5, 6],
            cashbookIds: [defaultBook.id],
            assigneeId: null,
            openingAmount: '0',
            repeats: true,
            alertsEnabled: true,
            emailAlerts: false,
            remindToRecord: false,
        });

        // Housing property, 3 units, and 1 active offline demo tenancy
        const propertyInput = {
            name: 'Acacia Heights Demo',
            address: 'Ntinda Demo Lane, Kampala',
            description: 'Sample residential property for reviewing housing & rent tracking',
            defaultKind: 'APARTMENT' as const,
            defaultMonthlyRent: '650000',
            unitLabelPrefix: 'Unit A',
            unitNumberStart: 1,
            unitCount: 3,
            units: [
                { name: 'Unit A1', kind: 'APARTMENT' as const, monthlyRent: '650000' },
                { name: 'Unit A2', kind: 'APARTMENT' as const, monthlyRent: '700000' },
                { name: 'Unit A3', kind: 'ROOM' as const, monthlyRent: '450000' },
            ],
        };
        const preview = await this.housingPropertiesService.preview(
            business.id,
            userId,
            propertyInput,
        );
        const createdProperty = await this.housingPropertiesService.create(business.id, userId, {
            ...propertyInput,
            requestId: randomUUID(),
            previewToken: preview.previewToken,
        });
        if (createdProperty.unitIds[0]) {
            await this.housingService.createTenancy(business.id, userId, {
                unitId: createdProperty.unitIds[0],
                tenantName: 'Samuel Kato (Demo Tenant)',
                startDate: now.startOf('month').toISODate()!,
                monthlyRent: '650000',
                dueDay: 5,
                notes: 'Sample active tenancy for App Store review demonstration',
            });
        }

        // Project & Tasks for Projects / Tasks / Time Tracking views
        const project = await this.projectsService.createProject(business.id, userId, {
            name: 'Branch Inventory Audit (Demo)',
            description: 'Sample project tracking stock verification and quarterly reporting',
            budgetAmount: '1500000',
            currency: DEMO_CURRENCY,
        });

        await this.tasksService.createTask(business.id, userId, {
            title: 'Verify monthly cashbook and wallet reconciliation (Demo)',
            description: 'Cross-check mobile money and bank wallet totals against statements.',
            projectId: project.id,
            status: TaskStatus.IN_PROGRESS,
            priority: TaskPriority.HIGH,
            dueDate: now.plus({ days: 5 }).toISO()!,
        });

        await this.tasksService.createTask(business.id, userId, {
            title: 'Prepare customer invoices for monthly deliveries (Demo)',
            description: 'Review pending customer orders and generate PDF invoices.',
            projectId: project.id,
            status: TaskStatus.TODO,
            priority: TaskPriority.MEDIUM,
            dueDate: now.plus({ days: 8 }).toISO()!,
        });
    }
}
