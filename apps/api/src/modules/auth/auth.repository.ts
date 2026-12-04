import type { UserRole } from '@secure360/shared';
import type { DbClient } from '../../platform/db/prisma-client';
import type { TenantContext, TenantRunner } from '../../platform/db/tenant';

/** What login and verify-2fa need about a user: the columns of auth_find_user_by_email / _by_id, nothing more. */
export interface LoginUserRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly role: UserRole;
  readonly passwordHash: string;
  readonly totpSecretEnc: Uint8Array | null;
  readonly totpLastStep: number | null;
  readonly is2faEnabled: boolean;
  readonly mustChangePassword: boolean;
  readonly isActive: boolean;
  readonly sessionVersion: number;
  readonly isOrganizationActive: boolean;
}

interface LoginUserRow {
  id: string;
  organization_id: string;
  role: UserRole;
  password_hash: string;
  totp_secret_enc: Uint8Array | null;
  totp_last_step: bigint | null;
  is_2fa_enabled: boolean;
  must_change_password: boolean;
  is_active: boolean;
  session_version: number;
  organization_is_active: boolean;
}

function toRecord(row: LoginUserRow | undefined): LoginUserRecord | undefined {
  if (row === undefined) return undefined;
  return {
    id: row.id,
    organizationId: row.organization_id,
    role: row.role,
    passwordHash: row.password_hash,
    totpSecretEnc: row.totp_secret_enc,
    // A time step (seconds / 30) stays far below 2^53 for millions of years.
    totpLastStep: row.totp_last_step === null ? null : Number(row.totp_last_step),
    is2faEnabled: row.is_2fa_enabled,
    mustChangePassword: row.must_change_password,
    isActive: row.is_active,
    sessionVersion: row.session_version,
    isOrganizationActive: row.organization_is_active,
  };
}

export interface NewRefreshToken {
  readonly id: string;
  readonly familyId: string;
  readonly tokenHash: Uint8Array;
}

export interface SessionRecordRow {
  readonly sessionVersion: number;
  readonly isActive: boolean;
}

/**
 * Data access for login and verify-2fa. Before authentication there is no tenant context, so the lookups and the
 * two credential writes go through the SECURITY DEFINER functions of migrations 20261019120100 and 20261204120000;
 * everything else runs inside withTenant() as the user who just proved their identity.
 */
export function createAuthRepository(db: DbClient, runTenant: TenantRunner) {
  return {
    async findUserByEmail(email: string): Promise<LoginUserRecord | undefined> {
      const rows = await db.$queryRaw<
        LoginUserRow[]
      >`SELECT * FROM public.auth_find_user_by_email(${email})`;
      return toRecord(rows[0]);
    },

    async findUserById(userId: string): Promise<LoginUserRecord | undefined> {
      const rows = await db.$queryRaw<
        LoginUserRow[]
      >`SELECT * FROM public.auth_find_user_by_id(${userId}::uuid)`;
      return toRecord(rows[0]);
    },

    /** Atomic check-and-set of totp_last_step: false when the step is not greater (replay) or the user is inactive. */
    async acceptTotpStep(userId: string, step: number): Promise<boolean> {
      const rows = await db.$queryRaw<{ accepted: boolean }[]>`
        SELECT public.auth_accept_totp_step(${userId}::uuid, ${BigInt(step)}) AS accepted`;
      return rows[0]?.accepted === true;
    },

    async recordLogin(userId: string): Promise<void> {
      // $executeRaw: the function returns void, which $queryRaw cannot decode.
      await db.$executeRaw`SELECT public.auth_record_login(${userId}::uuid)`;
    },

    /**
     * Inserts a refresh token as its owner (refresh_tokens_own). The expiry comes from the database clock, the same
     * clock as created_at, so chk_refresh_tokens_expires_at (7 days) can never fail on application clock skew.
     */
    async createRefreshToken(tenant: TenantContext, token: NewRefreshToken): Promise<Date> {
      const rows = await runTenant(
        tenant,
        (tx) =>
          tx.$queryRaw<{ expires_at: Date }[]>`
          INSERT INTO public.refresh_tokens (id, user_id, organization_id, family_id, token_hash, expires_at)
          VALUES (${token.id}::uuid, ${tenant.userId}::uuid, ${tenant.orgId}::uuid, ${token.familyId}::uuid,
                  ${Buffer.from(token.tokenHash)}, now() + interval '168 hours')
          RETURNING expires_at`,
      );
      const expiresAt = rows[0]?.expires_at;
      if (expiresAt === undefined) throw new Error('refresh token insert returned no row');
      return expiresAt;
    },

    /** The caller's own row, seen through RLS: what authenticate needs on a session-version cache miss. */
    async findSessionRecord(tenant: TenantContext): Promise<SessionRecordRow | undefined> {
      const row = await runTenant(tenant, (tx) =>
        tx.user.findUnique({
          where: { id: tenant.userId },
          select: { sessionVersion: true, isActive: true },
        }),
      );
      return row ?? undefined;
    },
  };
}

export type AuthRepository = ReturnType<typeof createAuthRepository>;
