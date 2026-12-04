import type { LoginResponse, SessionResponse } from '@secure360/shared';
import type { IssuedSession, LoginResult } from './auth.service';

/** The web gets its refresh token as an HttpOnly cookie, so the body leaves it out (L2 §8.2). */
export interface SessionDelivery {
  readonly isRefreshTokenInBody: boolean;
}

export function toSessionResponse(
  session: IssuedSession,
  delivery: SessionDelivery,
): SessionResponse {
  return {
    accessToken: session.accessToken,
    ...(delivery.isRefreshTokenInBody && { refreshToken: session.refreshToken }),
    expiresIn: session.expiresIn,
    mustChangePassword: session.mustChangePassword,
  };
}

export function toLoginResponse(result: LoginResult, delivery: SessionDelivery): LoginResponse {
  return result.kind === 'mfa'
    ? { mfaRequired: true, mfaToken: result.mfaToken }
    : toSessionResponse(result.session, delivery);
}
