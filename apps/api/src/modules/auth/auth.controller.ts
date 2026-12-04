import type { LoginResponseSchema, SessionResponseSchema } from '@secure360/shared';
import type { Request, RequestHandler, Response } from 'express';
import { unauthenticated } from '../../http/app-error';
import { extractBearerToken } from '../../http/authenticate';
import { toSuccessEnvelope } from '../../http/respond';
import { validatedOf } from '../../http/validate';
import { toLoginResponse, toSessionResponse } from './auth.dto';
import { loginSchemas, verifyTwoFactorSchemas } from './auth.schema';
import type { AuthService, RequestMeta } from './auth.service';

const metaOf = (req: Request): RequestMeta => ({
  requestId: req.context?.requestId ?? 'unknown',
  ...(req.ip !== undefined && { ip: req.ip }),
});

// Responses that carry tokens must never be stored by a cache or a proxy (RFC 6749 §5.1).
const noStore = (res: Response): Response => res.set('Cache-Control', 'no-store');

export function createAuthController(service: AuthService) {
  const login: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, loginSchemas);
    const result = await service.login(body, metaOf(req));
    noStore(res).json(toSuccessEnvelope<typeof LoginResponseSchema>(toLoginResponse(result)));
  };

  // The MFA token travels like an access token (L2 §8.2), never in the body or the URL.
  const verifyTwoFactor: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, verifyTwoFactorSchemas);
    const bearer = extractBearerToken(req);
    if ('failure' in bearer) throw unauthenticated();
    const session = await service.verifyTwoFactor(bearer.token, body.code, metaOf(req));
    noStore(res).json(toSuccessEnvelope<typeof SessionResponseSchema>(toSessionResponse(session)));
  };

  return { login, verifyTwoFactor };
}
