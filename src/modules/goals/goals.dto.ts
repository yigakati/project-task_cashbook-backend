import { z } from 'zod';
import { bookFilterSchema } from '../targets/targets.dto';

/** What a Decimal(20, 4) column holds: sixteen digits, then up to four places. */
const decimal = z.string().trim()
    .regex(/^\d+(\.\d{1,4})?$/, 'Enter a number with up to 4 decimal places')
    .refine((value) => value.split('.')[0].replace(/^0+/, '').length <= 16, 'That number is too big');
const positive = decimal.refine((value) => Number(value) > 0, 'Enter a number more than zero');

const isoDate = z.string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, 'Use a date like 2026-12-31')
    .refine((value) => {
        const date = new Date(`${value}T00:00:00.000Z`);
        return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value);
    }, 'That date does not exist');

/** The same limit as a target's name: one-to-one, they are the same text. */
const title = z.string().trim().min(1, 'Give the goal a title').max(120);
const text = (max: number) => z.string().trim().max(max, `Keep this under ${max} characters`).nullable();
const milestoneTitle = z.string().trim().min(1, 'Say what the step is').max(200);

/** The seven values a category could once have. An app that has not been updated yet still sends them. */
const FORMER_CATEGORIES = new Map([
    ['SAVINGS', 'Savings'], ['PURCHASE', 'Purchase'], ['BUSINESS', 'Business'], ['HEALTH', 'Health'],
    ['LEARNING', 'Learning'], ['PERSONAL', 'Personal'], ['CUSTOM', 'Other'],
]);
/** Any words of their own, kept in the case they were typed. */
const category = z.string()
    .transform((value) => {
        const name = value.trim().replace(/\s+/g, ' ');
        return FORMER_CATEGORIES.get(name) ?? name;
    })
    .pipe(z.string().min(1, 'Give the category a name').max(60, 'Keep the category to 60 characters'));
const trackingMode = z.enum(['FINANCIAL', 'METRIC', 'MILESTONE']);
const metricUnit = z.string().trim().min(1, 'Say what you are counting').max(40);
const metricDirection = z.enum(['INCREASE', 'DECREASE']);

/** The money side of a goal. The rest of the target (name, period, person) comes from the goal. */
const targetFields = z.strictObject({
    amount: positive,
    /** Left out: BOOKS for a business goal, MANUAL for anything else. */
    source: z.enum(['BOOKS', 'MANUAL']).optional(),
    metric: z.enum(['MONEY_IN', 'NET']).default('MONEY_IN'),
    workingDays: z.array(z.number().int().min(1).max(7)).min(1, 'Pick at least one day').max(7)
        .refine((days) => new Set(days).size === days.length, 'Each day only once')
        .default([1, 2, 3, 4, 5, 6, 7]),
    cashbookIds: z.array(z.string().uuid()).max(200).default([]),
    openingAmount: decimal.default('0'),
    openingDate: isoDate.optional(),
    remindToRecord: z.boolean().default(false),
});

export const createGoalSchema = z.object({
    title,
    trackingMode,
    category: category.default('Other'),
    description: text(2000).optional(),
    /** Defaults to today, in the workspace's timezone. */
    startDate: isoDate.optional(),
    targetDate: isoDate.nullable().optional(),
    why: text(1000).optional(),
    obstacle: text(1000).optional(),
    obstaclePlan: text(1000).optional(),
    assigneeId: z.string().uuid().nullable().default(null),
    linkedProjectId: z.string().uuid().nullable().default(null),
    alertsEnabled: z.boolean().default(true),
    emailAlerts: z.boolean().default(false),
    milestones: z.array(milestoneTitle).max(50, 'Start with at most 50 steps').default([]),
    /** Checkpoints at 25, 50, 75 and 100%. */
    autoGenerateQuartiles: z.boolean().default(false),
    metricUnit: metricUnit.optional(),
    metricStartValue: decimal.optional(),
    metricTargetValue: decimal.optional(),
    metricDirection: metricDirection.optional(),
    target: targetFields.optional(),
}).refine((dto) => dto.trackingMode !== 'FINANCIAL' || dto.target !== undefined, {
    path: ['target'],
    message: 'Say how much this goal needs',
});

export const updateGoalSchema = z.strictObject({
    title: title.optional(),
    category: category.optional(),
    description: text(2000).optional(),
    startDate: isoDate.optional(),
    targetDate: isoDate.nullable().optional(),
    why: text(1000).optional(),
    obstacle: text(1000).optional(),
    obstaclePlan: text(1000).optional(),
    assigneeId: z.string().uuid().nullable().optional(),
    linkedProjectId: z.string().uuid().nullable().optional(),
    alertsEnabled: z.boolean().optional(),
    emailAlerts: z.boolean().optional(),
    /** Archiving has its own endpoint, because it must say what happens to the targets. */
    status: z.enum(['ACTIVE', 'PAUSED', 'COMPLETED']).optional(),
    /** Back from money, once no target is linked. Adding a target is the way there. */
    trackingMode: z.enum(['METRIC', 'MILESTONE']).optional(),
    metricUnit: metricUnit.optional(),
    metricStartValue: decimal.optional(),
    metricTargetValue: decimal.optional(),
    metricDirection: metricDirection.optional(),
    /** Passed on to the target, while the goal has exactly one. */
    target: z.strictObject({
        amount: positive.optional(),
        openingAmount: decimal.optional(),
        openingDate: isoDate.optional(),
        /** Books only, as is `cashbookIds`. */
        metric: z.enum(['MONEY_IN', 'NET']).optional(),
        /** Empty means every book in the workspace. */
        cashbookIds: z.array(z.string().uuid()).max(200).optional(),
    }).refine((dto) => Object.keys(dto).length > 0, 'Nothing to change').optional(),
}).refine((dto) => Object.keys(dto).length > 0, 'Nothing to change');

export const goalListQuerySchema = z.object({
    status: z.enum(['active', 'paused', 'completed', 'archived', 'all']).default('active'),
    category: category.optional(),
    trackingMode: trackingMode.optional(),
    /** "me" = assigned to the viewer; "business" = assigned to nobody. */
    assignee: z.union([z.literal('me'), z.literal('business'), z.string().uuid()]).optional(),
    cashbookId: bookFilterSchema.optional(),
    limit: z.coerce.number().int().min(1).max(100).default(50),
});

/** A request with no body at all takes the defaults. */
const optionalBody = <T extends z.ZodType>(schema: T) => z.preprocess((body) => body ?? {}, schema);

/** Strict, so a misspelt choice is refused instead of quietly becoming the default. */
export const linkedTargetsActionSchema = optionalBody(z.strictObject({
    linkedTargetsAction: z.enum(['KEEP_UNLINKED', 'ARCHIVE_TARGETS']).default('KEEP_UNLINKED'),
}));

export const restoreGoalSchema = optionalBody(z.strictObject({
    restoreLinkedTargets: z.boolean().default(false),
}));

export const addGoalTargetSchema = z.strictObject({
    existingTargetId: z.string().uuid().optional(),
    target: targetFields.extend({
        /** Defaults to the goal's title. */
        name: title.optional(),
        /** Defaults to today, or the goal's start if that is later. */
        startDate: isoDate.optional(),
        /** Defaults to the goal's target date. */
        endDate: isoDate.optional(),
    }).optional(),
}).refine(
    (dto) => (dto.existingTargetId === undefined) !== (dto.target === undefined),
    'Choose an existing target or describe a new one',
);

export const createMilestoneSchema = z.object({
    title: milestoneTitle,
    /** Makes it a checkpoint that ticks itself. */
    autoThresholdPercent: z.number().int().min(1).max(100).optional(),
});

export const updateMilestoneSchema = z.strictObject({
    title: milestoneTitle.optional(),
    completed: z.boolean().optional(),
    /** The position to move it to, from 0. */
    sortOrder: z.number().int().min(0).max(1000).optional(),
}).refine((dto) => Object.keys(dto).length > 0, 'Nothing to change');

const note = z.string().trim().max(280, 'Keep the note under 280 characters').nullable();
const checkInKind = z.enum(['ADDITION', 'REDUCTION']);

export const createCheckInSchema = z.object({
    date: isoDate,
    kind: checkInKind.default('ADDITION'),
    value: positive,
    note: note.optional(),
});

export const updateCheckInSchema = z.strictObject({
    date: isoDate.optional(),
    kind: checkInKind.optional(),
    value: positive.optional(),
    note: note.optional(),
}).refine((dto) => Object.keys(dto).length > 0, 'Nothing to change');

export const checkInListQuerySchema = z.object({
    limit: z.coerce.number().int().min(1).max(200).default(50),
    /** The id of the last check-in of the previous page. */
    cursor: z.string().uuid().optional(),
});

export type CreateGoalDto = z.infer<typeof createGoalSchema>;
export type UpdateGoalDto = z.infer<typeof updateGoalSchema>;
export type GoalListQuery = z.infer<typeof goalListQuerySchema>;
export type LinkedTargetsAction = z.infer<typeof linkedTargetsActionSchema>['linkedTargetsAction'];
export type AddGoalTargetDto = z.infer<typeof addGoalTargetSchema>;
export type CreateMilestoneDto = z.infer<typeof createMilestoneSchema>;
export type UpdateMilestoneDto = z.infer<typeof updateMilestoneSchema>;
export type CreateCheckInDto = z.infer<typeof createCheckInSchema>;
export type UpdateCheckInDto = z.infer<typeof updateCheckInSchema>;
export type CheckInListQuery = z.infer<typeof checkInListQuerySchema>;
