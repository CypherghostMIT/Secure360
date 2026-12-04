import type { TenantContext, TenantRunner } from '../../platform/db/tenant';

type FlagRows = { ok: boolean }[];
const isTrue = (rows: FlagRows): boolean => rows[0]?.ok === true;

/**
 * 2FA enrolment writes (migration 20261204140000). Each runs inside the caller's tenant transaction, and each
 * function checks the user id against that context: a request can only change its own account.
 */
export function createTwoFactorRepository(runTenant: TenantRunner) {
  return {
    /** The label the authenticator app shows; read through RLS (users_select: own row). */
    async findEmail(tenant: TenantContext): Promise<string | undefined> {
      const row = await runTenant(tenant, (tx) =>
        tx.user.findUnique({ where: { id: tenant.userId }, select: { email: true } }),
      );
      return row?.email;
    },

    async storeSecret(tenant: TenantContext, secretEnc: Uint8Array): Promise<boolean> {
      const rows = await runTenant(
        tenant,
        (tx) => tx.$queryRaw<FlagRows>`
          SELECT public.auth_store_totp_secret(${tenant.userId}::uuid, ${Buffer.from(secretEnc)}) AS ok`,
      );
      return isTrue(rows);
    },

    async enable(tenant: TenantContext, step: number): Promise<boolean> {
      const rows = await runTenant(
        tenant,
        (tx) => tx.$queryRaw<FlagRows>`
          SELECT public.auth_enable_totp(${tenant.userId}::uuid, ${BigInt(step)}) AS ok`,
      );
      return isTrue(rows);
    },

    async disable(tenant: TenantContext): Promise<boolean> {
      const rows = await runTenant(
        tenant,
        (tx) =>
          tx.$queryRaw<FlagRows>`SELECT public.auth_disable_totp(${tenant.userId}::uuid) AS ok`,
      );
      return isTrue(rows);
    },
  };
}

export type TwoFactorRepository = ReturnType<typeof createTwoFactorRepository>;
