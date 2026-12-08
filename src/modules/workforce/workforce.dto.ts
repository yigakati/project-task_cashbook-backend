import { z } from 'zod';

const text = (max = 200) => z.string().trim().min(1).max(max);
export const date = z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .refine(
        (v) => Number.isFinite(Date.parse(v)) && new Date(v).toISOString().slice(0, 10) === v,
        'Enter a valid calendar date',
    );
export const id = z.string().uuid();
export const version = z.number().int().positive();
export const pageSchema = z.object({
    page: z.coerce.number().int().min(1).max(100000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    search: z.string().trim().max(100).optional(),
    status: z.enum(['all', 'current', 'former', 'unconfirmed']).default('all'),
});
export const workerSchema = z
    .object({
        operationId: id.optional(),
        name: text(),
        email: z.string().trim().email().max(254).nullable().optional(),
        address: text(1000).nullable().optional(),
        employeeNumber: text(80).nullable().optional(),
    })
    .strict();
export const workerPatchSchema = workerSchema
    .omit({ operationId: true })
    .partial()
    .extend({ version })
    .strict();
export const engagementSchema = z
    .object({
        operationId: id.optional(),
        kind: z.enum(['EMPLOYEE', 'CONTRACTOR', 'INTERN', 'APPRENTICE', 'VOLUNTEER', 'OTHER']),
        country: z.string().regex(/^[A-Z]{2}$/),
        region: z.enum(['MAINLAND', 'ZANZIBAR']).nullable().optional(),
        legalEmployer: text(),
        startDate: date.nullable(),
        expectedEndDate: date.nullable().optional(),
        continuousFrom: date.nullable().optional(),
        attendanceTracked: z.boolean().default(false),
        title: text(),
        department: text().optional(),
        location: text(500),
    })
    .strict()
    .superRefine((v, ctx) => {
        if (v.country === 'TZ' && !v.region)
            ctx.addIssue({
                code: 'custom',
                path: ['region'],
                message: 'Select Mainland or Zanzibar',
            });
        if (v.startDate && v.expectedEndDate && v.expectedEndDate < v.startDate)
            ctx.addIssue({
                code: 'custom',
                path: ['expectedEndDate'],
                message: 'Expected end precedes start',
            });
        if (v.continuousFrom && (!v.startDate || v.continuousFrom > v.startDate))
            ctx.addIssue({
                code: 'custom',
                path: ['continuousFrom'],
                message: 'Continuity must begin on or before confirmed start',
            });
    });
export const positionSchema = z
    .object({
        version,
        title: text(),
        department: text().optional(),
        location: text(500),
        effectiveFrom: date,
    })
    .strict();
export const endSchema = z
    .object({ version, endDate: date, reason: text(2000).optional() })
    .strict();
export const confirmDatesSchema = z.object({ version, startDate: date }).strict();
export const engagementPatchSchema = z
    .object({
        version,
        expectedEndDate: date.nullable(),
        continuousFrom: date.nullable(),
        attendanceTracked: z.boolean(),
        reason: text(2000),
    })
    .strict();
export const unlinkSchema = z.object({ version, reason: text(2000) }).strict();
export const templateIds = ['formal', 'clean', 'classic', 'modern', 'recognition'] as const;
export const documentKinds = [
    'CONFIRMATION',
    'SERVICE',
    'SUMMARY',
    'TRAINING',
    'APPRECIATION',
    'RECOMMENDATION',
] as const;
export const contractContentSchema = z
    .object({
        parties: text(2000),
        position: text(1000),
        location: text(1000),
        terms: text(30000),
        pay: text(2000).optional(),
        hours: text(2000).optional(),
        leave: text(2000).optional(),
        notice: text(2000).optional(),
    })
    .strict();
export const contractSchema = z
    .object({
        operationId: id.optional(),
        title: text(),
        language: text(80),
        content: contractContentSchema,
        originalAssetId: id.optional(),
        expiresOn: date.nullable().optional(),
    })
    .strict();
export const revisionSchema = contractSchema
    .omit({ title: true, operationId: true })
    .extend({ version })
    .strict();
export const contractActionSchema = z
    .object({ version, action: z.enum(['ISSUE', 'WITHDRAW', 'END']) })
    .strict();
export const evidenceSchema = z
    .object({ assetId: id, signedOn: date, source: text(1000) })
    .strict();
export const settingsSchema = z
    .object({
        version: z.number().int().min(0),
        issuerName: text(),
        address: text(1000),
        contact: text(500),
        businessNature: text(1000),
        signatories: z
            .array(z.object({ userId: id, name: text(), title: text() }).strict())
            .max(30),
        presets: z
            .array(
                z
                    .object({
                        name: text(80),
                        template: z.enum(templateIds),
                        accent: z.string().regex(/^#[0-9a-fA-F]{6}$/),
                        font: z.enum(['sans', 'serif']),
                    })
                    .strict(),
            )
            .max(20),
        contractTemplates: z
            .array(
                z
                    .object({ name: text(100), language: text(80), content: contractContentSchema })
                    .strict(),
            )
            .max(10)
            .default([]),
        retentionBasis: text(2000),
        retentionReviewAt: date,
        legalHold: z.boolean(),
    })
    .strict()
    .refine(
        (v) => new Set(v.signatories.map((s) => s.userId)).size === v.signatories.length,
        'Choose each signatory once',
    );
export const documentSchema = z
    .object({
        engagementId: id,
        kind: z.enum(documentKinds),
        template: z.enum(templateIds),
        language: text(80),
        accent: z
            .string()
            .regex(/^#[0-9a-fA-F]{6}$/)
            .default('#174c66'),
        font: z.enum(['sans', 'serif']).default('sans'),
        originalAssetId: id.optional(),
        title: text(),
        wording: text(10000).optional(),
        activity: text(500).optional(),
        eventDate: date.optional(),
        criteria: text(3000).optional(),
        evidence: text(3000).optional(),
        finalWages: text(500).optional(),
        requestedReason: text(2000).optional(),
        requestId: id.optional(),
        replacesId: id.optional(),
    })
    .strict();
export const issueSchema = documentSchema
    .extend({ operationId: id, previewHash: z.string().regex(/^[a-f0-9]{64}$/) })
    .strict();
export const requestSchema = z
    .object({
        kind: z.enum([...documentKinds, 'CORRECTION']),
        note: text(3000).optional(),
        channel: z.enum(['APP', 'WRITTEN', 'VERBAL']).default('APP'),
    })
    .strict();
export const linkSchema = z.object({ email: z.string().trim().email().max(254) }).strict();
export const tokenSchema = z.object({ token: z.string().regex(/^[a-f0-9]{64}$/) }).strict();
export const shareSchema = z.object({ days: z.number().int().min(1).max(90) }).strict();
export const revokeSchema = z.object({ version, reason: text(2000) }).strict();
export const acknowledgementSchema = z
    .object({ decision: z.enum(['ACKNOWLEDGED', 'DECLINED']) })
    .strict();
export const requestResponseSchema = z
    .object({ response: text(3000), status: z.enum(['OPEN', 'RESOLVED']) })
    .strict();
export type DocumentInput = z.infer<typeof documentSchema>;
export type IssueInput = z.infer<typeof issueSchema>;
