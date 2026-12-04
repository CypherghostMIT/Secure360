import { type RequestHandler, Router } from 'express';
import { tenantContext } from '../../http/tenant-context';
import { validate } from '../../http/validate';
import {
  changePasswordSchemas,
  forgotPasswordSchemas,
  logoutSchemas,
  resetPasswordSchemas,
} from './auth.schema';
import type { createPasswordController } from './password.controller';
import type { SignedInGuards } from './two-factor.router';

/** Logout and password routes at the L2 Table 6 paths. */
export function createPasswordRouter(
  controller: ReturnType<typeof createPasswordController>,
  guards: SignedInGuards & {
    /** password.forgot: 3 per hour per e-mail, flagged rather than refused (same generic answer). */
    readonly forgotRateLimit: RequestHandler;
  },
): Router {
  const router = Router();
  const signedIn = [guards.authenticate, guards.userRateLimit];
  router.post(
    '/v1/auth/forgot-password',
    guards.forgotRateLimit,
    validate(forgotPasswordSchemas),
    controller.forgotPassword,
  );
  // No rate limit: the 256-bit single-use token cannot be guessed and lives one hour.
  router.post('/v1/auth/reset-password', validate(resetPasswordSchemas), controller.resetPassword);
  router.post(
    '/v1/auth/logout',
    ...signedIn,
    validate(logoutSchemas),
    tenantContext,
    controller.logout,
  );
  router.post(
    '/v1/users/me/change-password',
    ...signedIn,
    validate(changePasswordSchemas),
    tenantContext,
    controller.changePassword,
  );
  return router;
}
