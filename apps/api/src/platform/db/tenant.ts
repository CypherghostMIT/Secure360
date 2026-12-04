import { UserRoleSchema, UuidSchema } from '@secure360/shared';
import { z } from 'zod';
import type { Prisma } from '../../generated/prisma/client';
import type { DbClient } from './prisma-client';

/** Who the request acts as: the three settings every RLS policy reads (L2 §7.4). */
export const TenantContextSchema = z
  .object({ orgId: UuidSchema, userId: UuidSchema, role: UserRoleSchema })
  .strict();

export type TenantContext = z.infer<typeof TenantContextSchema>;
export type TenantTx = Prisma.TransactionClient;

export interface TenantTxOptions {
  /** Prisma's interactive-transaction limits (ms). Defaults: maxWait 2000, timeout 5000. */
  readonly maxWait?: number;
  readonly timeout?: number;
}

/**
 * Runs `fn` in one transaction whose RLS context is `ctx` (AGENTS.md rule 2).
 *
 * set_config(..., true) is transaction-local: the settings vanish at COMMIT or ROLLBACK, so a pooled connection
 * never carries one user's tenant into the next request. The context is validated before it reaches the database:
 * a malformed id would make every policy raise on its uuid cast, and an unknown role would silently match no policy;
 * both are programming errors, so they throw instead of running the query with a half-set context.
 */
export async function withTenant<T>(
  db: DbClient,
  ctx: TenantContext,
  fn: (tx: TenantTx) => Promise<T>,
  options: TenantTxOptions = {},
): Promise<T> {
  const parsed = TenantContextSchema.safeParse(ctx);
  if (!parsed.success) throw new TypeError('withTenant needs a valid tenant context');
  const { orgId, userId, role } = parsed.data;
  return db.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.org_id', ${orgId}, true),
                                set_config('app.user_id', ${userId}, true),
                                set_config('app.role', ${role}, true)`;
    return fn(tx);
  }, options);
}

/** Binds withTenant to the process's client, so repositories receive a runner and never the raw client. */
export type TenantRunner = <T>(
  ctx: TenantContext,
  fn: (tx: TenantTx) => Promise<T>,
  options?: TenantTxOptions,
) => Promise<T>;

export function createTenantRunner(db: DbClient): TenantRunner {
  return (ctx, fn, options) => withTenant(db, ctx, fn, options);
}
