import { z } from 'zod';

export const updateProfileSchema = z.object({
    firstName: z.string().min(1).max(100).optional(),
    lastName: z.string().min(1).max(100).optional(),
});

export const userLookupQuerySchema = z.object({
    email: z.string().email('A valid email is required'),
});

export type UpdateProfileDto = z.infer<typeof updateProfileSchema>;
