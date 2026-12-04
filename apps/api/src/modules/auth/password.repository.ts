import type { UserRole } from '@secure360/shared';
import { type AuditActor, appendAudit } from '../../platform/audit';
import type { DbClient } from '../../platform/db/prisma-client';
import type { TenantContext, TenantRunner } from '../../platform/db/tenant';

/** L2 Table 10: the notification worker sends the single-use link in the user's language. */
export const PASSWORD_RESET_EVENT_TYPE = 'user.password_reset_requested';

export interface ResetTokenState {
  readonly userId: string;
  readonly isUsable: boolean;
}

export interface PasswordOwner {
  readonly userId: string;
  readonly organizationId: string;
  readonly role: UserRole;
  readonly sessionVersion: number;
}

interface ResetRow {
  user_id: string;
  organization_id: string;
  role: UserRole;
  session_version: number;
}

export interface NewResetToken {
  readonly id: string;
  readonly tokenHash: Uint8Array;
  readonly tokenEnc: Uint8Array;
}

/**
 * The token row (expiry from the database clock: chk_password_reset_tokens_expires_at), the e-mail event and the
 * audit row in one transaction as the user: all three exist, or none. The event carries the token encrypted for the
 * worker, never in clear in the outbox.
 */
async function insertResetToken(
  runTenant: TenantRunner,
  actor: AuditActor,
  token: NewResetToken,
): Promise<void> {
  const { userId, orgId } = actor.tenant;
  await runTenant(actor.tenant, async (tx) => {
    await tx.$executeRaw`
      INSERT INTO public.password_reset_tokens (id, user_id, organization_id, token_hash, expires_at)
      VALUES (${token.id}::uuid, ${userId}::uuid, ${orgId}::uuid, ${Buffer.from(token.tokenHash)},
              now() + interval '1 hour')`;
    await tx.outboxEvent.createMany({
      data: [
        {
          eventType: PASSWORD_RESET_EVENT_TYPE,
          aggregateId: userId,
          organizationId: orgId,
          payload: {
            userId,
            organizationId: orgId,
            tokenEnc: Buffer.from(token.tokenEnc).toString('base64'),
            occurredAt: new Date().toISOString(),
          },
        },
      ],
    });
    await appendAudit(tx, actor, {
      action: 'user.password_reset.requested',
      entity: 'user',
      entityId: userId,
    });
  });
}

/** Password reset, change and logout (migration 20261204150000). */
export function createPasswordRepository(db: DbClient, runTenant: TenantRunner) {
  return {
    createResetToken: (actor: AuditActor, token: NewResetToken) =>
      insertResetToken(runTenant, actor, token),

    async findResetToken(tokenHash: Uint8Array): Promise<ResetTokenState | undefined> {
      const rows = await db.$queryRaw<{ user_id: string; is_usable: boolean }[]>`
        SELECT * FROM public.auth_find_password_reset_token(${Buffer.from(tokenHash)})`;
      const row = rows[0];
      return row === undefined ? undefined : { userId: row.user_id, isUsable: row.is_usable };
    },

    /** Spends the token and sets the password under one row lock; undefined when the token is no longer usable. */
    async resetPassword(
      tokenHash: Uint8Array,
      passwordHash: string,
    ): Promise<PasswordOwner | undefined> {
      const rows = await db.$queryRaw<ResetRow[]>`
        SELECT * FROM public.auth_reset_password(${Buffer.from(tokenHash)}, ${passwordHash})`;
      const row = rows[0];
      return row === undefined
        ? undefined
        : {
            userId: row.user_id,
            organizationId: row.organization_id,
            role: row.role,
            sessionVersion: row.session_version,
          };
    },

    /** The caller's own password; returns the new session version, or undefined if the account is inactive. */
    async changePassword(tenant: TenantContext, passwordHash: string): Promise<number | undefined> {
      const rows = await runTenant(
        tenant,
        (tx) => tx.$queryRaw<{ session_version: number }[]>`
          SELECT * FROM public.auth_change_password(${tenant.userId}::uuid, ${passwordHash})`,
      );
      return rows[0]?.session_version;
    },

    /**
     * Logout: deletes the whole family of the presented refresh token, through RLS (refresh_tokens_own), so only the
     * caller's own tokens can go. A token of another user, or an unknown one, deletes nothing.
     */
    async deleteRefreshFamily(tenant: TenantContext, tokenHash: Uint8Array): Promise<number> {
      return runTenant(
        tenant,
        (tx) => tx.$executeRaw`
          DELETE FROM public.refresh_tokens
           WHERE family_id IN (SELECT family_id FROM public.refresh_tokens WHERE token_hash = ${Buffer.from(tokenHash)})`,
      );
    },
  };
}

export type PasswordRepository = ReturnType<typeof createPasswordRepository>;
