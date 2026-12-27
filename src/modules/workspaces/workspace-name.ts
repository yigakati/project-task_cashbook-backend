import { Prisma } from '@prisma/client';
import { StatusCodes } from 'http-status-codes';
import { DetailedAppError } from '../../core/errors/AppError';

/**
 * One owner cannot hold two ACTIVE business workspaces with the same name,
 * compared trimmed, whitespace-collapsed and ignoring case. The partial
 * expression index of migration 0044 enforces it; the check below only
 * turns the common case into a clear answer before anything is written.
 * Deleted workspaces free their name, and another account may use it.
 */
export const BUSINESS_NAME_INDEX = 'workspaces_owner_business_name_active_key';

type Db = Pick<Prisma.TransactionClient, '$queryRaw'>;

export function duplicateWorkspaceNameError(name: string): DetailedAppError {
    return new DetailedAppError(
        `You already have a business workspace named "${name}".`,
        StatusCodes.CONFLICT,
        'DUPLICATE_WORKSPACE_NAME',
        { name },
    );
}

/** The same clash met while handing a workspace over: the name is the recipient's, not the caller's. */
export function newOwnerHasWorkspaceNameError(name: string): DetailedAppError {
    return new DetailedAppError(
        `The selected member already owns a business workspace named "${name}". `
        + 'Rename this workspace before transferring ownership.',
        StatusCodes.CONFLICT,
        'DUPLICATE_WORKSPACE_NAME',
        { name },
    );
}

/**
 * Whether `ownerId` already has an active business workspace named `name`
 * (already normalized), other than `exceptWorkspaceId` — a rename may change
 * only the case of its own name.
 */
export async function isBusinessNameTaken(
    db: Db,
    ownerId: string,
    name: string,
    exceptWorkspaceId?: string,
): Promise<boolean> {
    const except = exceptWorkspaceId ? Prisma.sql`AND id <> ${exceptWorkspaceId}::uuid` : Prisma.empty;
    // Same expression as the index ('\\s+' reaches Postgres as '\s+').
    const taken = await db.$queryRaw<Array<{ id: string }>>`
        SELECT id FROM workspaces
        WHERE owner_id = ${ownerId}::uuid
          AND type = 'BUSINESS'
          AND is_active = true
          AND lower(btrim(regexp_replace(name, '\\s+', ' ', 'g'))) = lower(${name})
          ${except}
        LIMIT 1`;
    return taken.length > 0;
}

/** Refuses a create or rename with 409 DUPLICATE_WORKSPACE_NAME when the name is taken. */
export async function assertBusinessNameAvailable(
    db: Db,
    ownerId: string,
    name: string,
    exceptWorkspaceId?: string,
): Promise<void> {
    if (await isBusinessNameTaken(db, ownerId, name, exceptWorkspaceId)) {
        throw duplicateWorkspaceNameError(name);
    }
}

/**
 * Whether `error` is the unique index refusing a name (two creates, renames
 * or transfers racing past the check). The workspaces table has no other
 * unique key they can break, so a P2002 without a target counts too.
 */
export function isBusinessNameConflict(error: unknown): boolean {
    if (error instanceof Prisma.PrismaClientKnownRequestError) {
        if (error.code === 'P2002') {
            const target = error.meta?.target;
            if (target === undefined || target === null) return true;
            const text = Array.isArray(target) ? target.join(',') : String(target);
            return text.includes(BUSINESS_NAME_INDEX) || text.includes('name');
        }
        if (error.code === 'P2010') {
            return String(error.meta?.code ?? '') === '23505' && String(error.meta?.message ?? '').includes(BUSINESS_NAME_INDEX);
        }
    }
    return false;
}
