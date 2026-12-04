import { OpaqueTokenSchema } from '@secure360/shared';
import type { Request, Response } from 'express';

/**
 * Web delivery of the refresh token (L2 §8.2, §13.3): an HttpOnly, Secure, SameSite=Strict cookie that scripts
 * cannot read. The __Secure- prefix makes browsers refuse it without Secure.
 */
export const REFRESH_COOKIE_NAME = '__Secure-refresh_token';

// The browser path of the dashboard's same-origin API (L2 §4.4: /api/v1, proxied by Nginx). L2 scopes the cookie to
// the refresh path; it covers /api/v1/auth so that logout (task 14) can revoke this device's token too. Every other
// route still never sees it.
export const REFRESH_COOKIE_PATH = '/api/v1/auth';
const REFRESH_COOKIE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

// The dashboard sends this header on its auth calls. A cross-site page cannot add it without a CORS preflight, which
// the API never grants (no CORS), so it is the CSRF guard L2 §13.3 asks for on top of SameSite=Strict.
const WEB_CLIENT_HEADER = 'X-Requested-With';
const WEB_CLIENT_VALUE = 'XMLHttpRequest';

export const isWebClient = (req: Request): boolean =>
  req.get(WEB_CLIENT_HEADER) === WEB_CLIENT_VALUE;

/** The cookie's value when it is a well-formed opaque token; anything else counts as no cookie. */
export function readRefreshCookie(req: Request): string | undefined {
  for (const pair of (req.get('Cookie') ?? '').split(';')) {
    const separator = pair.indexOf('=');
    if (separator > 0 && pair.slice(0, separator).trim() === REFRESH_COOKIE_NAME) {
      const parsed = OpaqueTokenSchema.safeParse(pair.slice(separator + 1).trim());
      return parsed.success ? parsed.data : undefined;
    }
  }
  return undefined;
}

const cookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: REFRESH_COOKIE_PATH,
} as const;

export function setRefreshCookie(res: Response, token: string): void {
  res.cookie(REFRESH_COOKIE_NAME, token, { ...cookieOptions, maxAge: REFRESH_COOKIE_MAX_AGE_MS });
}

export function clearRefreshCookie(res: Response): void {
  res.clearCookie(REFRESH_COOKIE_NAME, cookieOptions);
}
