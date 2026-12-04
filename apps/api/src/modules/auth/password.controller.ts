import type { AcknowledgedResponseSchema } from '@secure360/shared';
import type { Request, RequestHandler, Response } from 'express';
import { toSuccessEnvelope } from '../../http/respond';
import { tenantOf } from '../../http/tenant-context';
import { validatedOf } from '../../http/validate';
import { deliverSession, metaOf, noStore } from './auth.http';
import {
  changePasswordSchemas,
  forgotPasswordSchemas,
  logoutSchemas,
  resetPasswordSchemas,
} from './auth.schema';
import type { PasswordService } from './password.service';
import { clearRefreshCookie, isWebClient, readRefreshCookie } from './refresh-cookie';
import type { RefreshService } from './refresh.service';

const acknowledge = (res: Response): void => {
  noStore(res).json(toSuccessEnvelope<typeof AcknowledgedResponseSchema>({}));
};

// The access token's jti, which authenticate stored on the request (task 11).
function accessTokenIdOf(req: Request): string {
  const jti = req.context?.tokenId;
  if (jti === undefined) throw new TypeError('authenticate is not mounted on this route');
  return jti;
}

export function createPasswordController(passwords: PasswordService, sessions: RefreshService) {
  const forgotPassword: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, forgotPasswordSchemas);
    await passwords.forgotPassword(body.email, req.context?.rateLimited === true, metaOf(req));
    acknowledge(res);
  };

  const resetPassword: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, resetPasswordSchemas);
    await passwords.resetPassword(body.token, body.newPassword, metaOf(req));
    acknowledge(res);
  };

  const changePassword: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, changePasswordSchemas);
    const session = await passwords.changePassword(
      tenantOf(req),
      { current: body.currentPassword, next: body.newPassword },
      metaOf(req),
    );
    deliverSession(res, session, isWebClient(req));
  };

  // The refresh token is optional: logout still ends the access token when the client lost it.
  const logout: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, logoutSchemas);
    const isWeb = isWebClient(req);
    const refreshToken = body.refreshToken ?? (isWeb ? readRefreshCookie(req) : undefined);
    await sessions.logout(tenantOf(req), accessTokenIdOf(req), refreshToken, metaOf(req));
    if (isWeb) clearRefreshCookie(res);
    acknowledge(res);
  };

  return { forgotPassword, resetPassword, changePassword, logout };
}
