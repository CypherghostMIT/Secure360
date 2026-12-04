import type { UserRole } from '@secure360/shared';
import { type AuditActor, appendAudit } from '../../platform/audit';
import type { DbClient } from '../../platform/db/prisma-client';
import type { TenantRunner } from '../../platform/db/tenant';

/** L2 Table 10: the notification worker e-mails the user and forces logout on rt:user:{id}. */
export const TOKEN_REUSE_EVENT_TYPE = 'auth.token_reuse_detected';

/** Who the rotated (or reused) token belongs to, read under the row lock of auth_rotate_refresh_token. */
export interface TokenOwner {
  readonly userId: string;
  readonly organizationId: string;
  readonly role: UserRole;
  readonly sessionVersion: number;
  readonly mustChangePassword: boolean;
}

export type RotationOutcome =
  { readonly kind: 'invalid' } | { readonly kind: 'rotated' | 'reuse'; readonly owner: TokenOwner };

interface RotationRow {
  outcome: 'rotated' | 'reuse' | 'invalid';
  user_id: string | null;
  organization_id: string | null;
  role: UserRole | null;
  session_version: number | null;
  must_change_password: boolean | null;
}

function toOutcome(row: RotationRow | undefined): RotationOutcome {
  if (row === undefined || row.outcome === 'invalid') return { kind: 'invalid' };
  if (row.user_id === null || row.organization_id === null || row.role === null) {
    throw new Error('auth_rotate_refresh_token returned no owner');
  }
  return {
    kind: row.outcome,
    owner: {
      userId: row.user_id,
      organizationId: row.organization_id,
      role: row.role,
      sessionVersion: row.session_version ?? 0,
      mustChangePassword: row.must_change_password ?? true,
    },
  };
}

/** Data access for POST /v1/auth/refresh (migration 20261204130000). */
export function createRefreshRepository(db: DbClient, runTenant: TenantRunner) {
  return {
    /** One call, one transaction: rotates a current token, or revokes every session of its owner on reuse. */
    async rotate(
      tokenHash: Uint8Array,
      next: { readonly id: string; readonly tokenHash: Uint8Array },
    ): Promise<RotationOutcome> {
      const rows = await db.$queryRaw<RotationRow[]>`
        SELECT * FROM public.auth_rotate_refresh_token(
          ${Buffer.from(tokenHash)}, ${next.id}::uuid, ${Buffer.from(next.tokenHash)})`;
      return toOutcome(rows[0]);
    },

    /**
     * The alert must not be lost (it e-mails the user), so unlike other audit events it is awaited, and written with
     * the domain event in one tenant transaction, as the victim: the outbox insert policy needs a user.
     */
    async recordReuse(actor: AuditActor): Promise<void> {
      const { userId, orgId } = actor.tenant;
      await runTenant(actor.tenant, async (tx) => {
        await appendAudit(tx, actor, {
          action: 'auth.refresh.reuse_detected',
          entity: 'user',
          entityId: userId,
        });
        await tx.outboxEvent.createMany({
          data: [
            {
              eventType: TOKEN_REUSE_EVENT_TYPE,
              aggregateId: userId,
              organizationId: orgId,
              payload: { userId, organizationId: orgId, occurredAt: new Date().toISOString() },
            },
          ],
        });
      });
    },
  };
}

export type RefreshRepository = ReturnType<typeof createRefreshRepository>;
