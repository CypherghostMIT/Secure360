import type { LoginResponseSchema } from '@secure360/shared';
import type { Request, RequestHandler, Response } from 'express';
import { unauthenticated } from '../../http/app-error';
import { extractBearerToken } from '../../http/authenticate';
import { toSuccessEnvelope } from '../../http/respond';
import { validatedOf } from '../../http/validate';
import { toLoginResponse } from './auth.dto';
import { loginSchemas, refreshSchemas, verifyTwoFactorSchemas } from './auth.schema';
import { deliverSession, metaOf, noStore } from './auth.http';
import type { AuthService, LoginResult } from './auth.service';
import { clearRefreshCookie, isWebClient, readRefreshCookie } from './refresh-cookie';
import type { RefreshService } from './refresh.service';

/** Mobile keeps the refresh token from the body (SecureStore); the web gets it as a cookie only. */

function deliverLogin(req: Request, res: Response, result: LoginResult): void {
  if (result.kind === 'session') return deliverSession(res, result.session, isWebClient(req));
  noStore(res).json(
    toSuccessEnvelope<typeof LoginResponseSchema>(
      toLoginResponse(result, { isRefreshTokenInBody: false }),
    ),
  );
}

// A body token is the mobile path. Otherwise the cookie, and only with the web header: a cross-site form post
// carries the cookie (if SameSite ever failed) but can never carry the header.
function refreshTokenOf(
  req: Request,
  bodyToken: string | undefined,
): { token: string; isWeb: boolean } {
  if (bodyToken !== undefined) return { token: bodyToken, isWeb: false };
  const cookieToken = isWebClient(req) ? readRefreshCookie(req) : undefined;
  if (cookieToken === undefined) throw unauthenticated();
  return { token: cookieToken, isWeb: true };
}

export function createAuthController(service: AuthService, refreshService: RefreshService) {
  const login: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, loginSchemas);
    deliverLogin(req, res, await service.login(body, metaOf(req)));
  };

  // The MFA token travels like an access token (L2 §8.2), never in the body or the URL.
  const verifyTwoFactor: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, verifyTwoFactorSchemas);
    const bearer = extractBearerToken(req);
    if ('failure' in bearer) throw unauthenticated();
    const session = await service.verifyTwoFactor(bearer.token, body.code, metaOf(req));
    deliverSession(res, session, isWebClient(req));
  };

  const refresh: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, refreshSchemas);
    const { token, isWeb } = refreshTokenOf(req, body.refreshToken);
    try {
      deliverSession(res, await refreshService.refresh(token, metaOf(req)), isWeb);
    } catch (error) {
      // A refused cookie is dead (revoked, expired or reused): drop it so the dashboard goes to the login page.
      if (isWeb) clearRefreshCookie(res);
      throw error;
    }
  };

  return { login, verifyTwoFactor, refresh };
}
