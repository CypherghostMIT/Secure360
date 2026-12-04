import type { SessionResponseSchema } from '@secure360/shared';
import type { Request, Response } from 'express';
import { toSuccessEnvelope } from '../../http/respond';
import { toSessionResponse } from './auth.dto';
import type { IssuedSession, RequestMeta } from './auth.service';
import { setRefreshCookie } from './refresh-cookie';

/** Who is calling, for audit events only. */
export const metaOf = (req: Request): RequestMeta => ({
  requestId: req.context?.requestId ?? 'unknown',
  ...(req.ip !== undefined && { ip: req.ip }),
});

// Responses that carry tokens or secrets must never be stored by a cache or a proxy (RFC 6749 §5.1).
export const noStore = (res: Response): Response => res.set('Cache-Control', 'no-store');

/** Mobile keeps the refresh token from the body (SecureStore); the web gets it as a cookie only. */
export function deliverSession(res: Response, session: IssuedSession, isWeb: boolean): void {
  if (isWeb) setRefreshCookie(res, session.refreshToken);
  const data = toSessionResponse(session, { isRefreshTokenInBody: !isWeb });
  noStore(res).json(toSuccessEnvelope<typeof SessionResponseSchema>(data));
}
