/**
 * Landlord access after the housing/inventory permission split.
 *
 * housingWorkspace() is the single gate every landlord-side housing service
 * goes through, and rental-issues reuses it for item rentals too. These tests
 * revoke one permission pair from a role at a time and check the other module
 * is unaffected — the Phase 0 acceptance criterion "disabling VIEW_INVENTORY
 * on a test role no longer blocks /housing, and vice versa".
 *
 * Unit test: the transaction client is a stub, no database is touched.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { Prisma } from '@prisma/client';
import { WorkspaceRole } from '../../core/types';
import {
    WORKSPACE_PERMISSION_MATRIX,
    WorkspacePermission as P,
} from '../../core/types/workspace-permissions';
import { housingWorkspace } from './housing-access';

const OWNER_ID = '00000000-0000-4000-8000-000000000001';
const USER_ID = '00000000-0000-4000-8000-000000000002';
const WORKSPACE_ID = '00000000-0000-4000-8000-0000000000aa';

function txFor(role: WorkspaceRole) {
    return {
        user: { findFirst: async () => ({ id: USER_ID }) },
        workspace: {
            findUnique: async () => ({
                id: WORKSPACE_ID,
                isActive: true,
                type: 'BUSINESS',
                ownerId: OWNER_ID,
                members: [{ userId: USER_ID, role }],
            }),
        },
    } as unknown as Prisma.TransactionClient;
}

const revoked: Array<[WorkspaceRole, P]> = [];
function revoke(role: WorkspaceRole, ...permissions: P[]) {
    for (const permission of permissions) {
        if (WORKSPACE_PERMISSION_MATRIX[role].delete(permission)) revoked.push([role, permission]);
    }
}
afterEach(() => {
    for (const [role, permission] of revoked.splice(0)) {
        WORKSPACE_PERMISSION_MATRIX[role].add(permission);
    }
});

describe('housingWorkspace', () => {
    it('lets an accountant read and manage housing by default', async () => {
        const tx = txFor(WorkspaceRole.ACCOUNTANT);
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID)).resolves.toBeTruthy();
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID, true)).resolves.toBeTruthy();
    });

    it('keeps housing open when the inventory pair is revoked', async () => {
        revoke(WorkspaceRole.ACCOUNTANT, P.VIEW_INVENTORY, P.MANAGE_INVENTORY);
        const tx = txFor(WorkspaceRole.ACCOUNTANT);
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID)).resolves.toBeTruthy();
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID, true)).resolves.toBeTruthy();
        // ...while the item-rental side of rental-issues is closed.
        await expect(
            housingWorkspace(tx, WORKSPACE_ID, USER_ID, true, 'INVENTORY'),
        ).rejects.toMatchObject({ statusCode: 403 });
    });

    it('closes housing when the housing pair is revoked, leaving item rentals open', async () => {
        revoke(WorkspaceRole.ACCOUNTANT, P.VIEW_HOUSING, P.MANAGE_HOUSING);
        const tx = txFor(WorkspaceRole.ACCOUNTANT);
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID)).rejects.toMatchObject({
            statusCode: 403,
        });
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID, true)).rejects.toMatchObject({
            statusCode: 403,
        });
        await expect(
            housingWorkspace(tx, WORKSPACE_ID, USER_ID, true, 'INVENTORY'),
        ).resolves.toBeTruthy();
    });

    it('separates read from write', async () => {
        revoke(WorkspaceRole.ACCOUNTANT, P.MANAGE_HOUSING);
        const tx = txFor(WorkspaceRole.ACCOUNTANT);
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID)).resolves.toBeTruthy();
        await expect(housingWorkspace(tx, WORKSPACE_ID, USER_ID, true)).rejects.toMatchObject({
            statusCode: 403,
        });
    });

    it('still refuses a plain member', async () => {
        await expect(
            housingWorkspace(txFor(WorkspaceRole.MEMBER), WORKSPACE_ID, USER_ID),
        ).rejects.toMatchObject({ statusCode: 403 });
    });
});

describe('route wiring', () => {
    // The routes file is declarative; reading it is the cheapest way to catch a
    // future edit that puts the landlord router back on the inventory pair.
    const source = (file: string) => readFileSync(join(__dirname, file), 'utf8');

    it('guards the landlord housing router with the housing pair only', () => {
        const routes = source('housing.routes.ts');
        expect(routes).toContain('WorkspacePermission.VIEW_HOUSING');
        expect(routes).toContain('WorkspacePermission.MANAGE_HOUSING');
        expect(routes).not.toMatch(/WorkspacePermission\.(VIEW|MANAGE)_INVENTORY/);
    });

    it('sends item-rental issues through the inventory pair', () => {
        const issues = readFileSync(
            join(__dirname, '../rental-issues/rental-issues.service.ts'),
            'utf8',
        );
        expect(issues).toMatch(/target\.tenancyId \? 'HOUSING' : 'INVENTORY'/);
    });
});
