import { type RequestHandler, Router } from 'express';
import { tenantContext } from '../../http/tenant-context';
import { validate } from '../../http/validate';
import {
  disableTwoFactorSchemas,
  enableTwoFactorSchemas,
  twoFactorSetupSchemas,
} from './auth.schema';
import type { createTwoFactorController } from './two-factor.controller';

/** What every signed-in route mounts before validate (Figure F04: authenticate → rateLimit → validate). */
export interface SignedInGuards {
  readonly authenticate: RequestHandler;
  readonly userRateLimit: RequestHandler;
}

/** 2FA enrolment of the signed-in user, at the L2 Table 6 paths. */
export function createTwoFactorRouter(
  controller: ReturnType<typeof createTwoFactorController>,
  guards: SignedInGuards,
): Router {
  const router = Router();
  const before = [guards.authenticate, guards.userRateLimit];
  router.post(
    '/v1/users/me/2fa/setup',
    ...before,
    validate(twoFactorSetupSchemas),
    tenantContext,
    controller.setup,
  );
  router.post(
    '/v1/users/me/enable-2fa',
    ...before,
    validate(enableTwoFactorSchemas),
    tenantContext,
    controller.enable,
  );
  router.post(
    '/v1/users/me/disable-2fa',
    ...before,
    validate(disableTwoFactorSchemas),
    tenantContext,
    controller.disable,
  );
  return router;
}
