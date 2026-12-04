import type { LoginResponse, SessionResponse } from '@secure360/shared';
import type { IssuedSession, LoginResult } from './auth.service';

export function toSessionResponse(session: IssuedSession): SessionResponse {
  return {
    accessToken: session.accessToken,
    refreshToken: session.refreshToken,
    expiresIn: session.expiresIn,
    mustChangePassword: session.mustChangePassword,
  };
}

export function toLoginResponse(result: LoginResult): LoginResponse {
  return result.kind === 'mfa'
    ? { mfaRequired: true, mfaToken: result.mfaToken }
    : toSessionResponse(result.session);
}
