import { Router } from 'express';
import { validate } from '../../http/validate';
import type { createAuthController } from './auth.controller';
import { loginSchemas, verifyTwoFactorSchemas } from './auth.schema';

/**
 * Public routes (L2 Table 6). Per-IP limits on /v1/auth/* are Nginx's (L2 Table 5); the per-account lock is applied
 * by the service, which must see the e-mail and the outcome.
 */
export function createAuthRouter(controller: ReturnType<typeof createAuthController>): Router {
  const router = Router();
  router.post('/v1/auth/login', validate(loginSchemas), controller.login);
  router.post('/v1/auth/verify-2fa', validate(verifyTwoFactorSchemas), controller.verifyTwoFactor);
  return router;
}
