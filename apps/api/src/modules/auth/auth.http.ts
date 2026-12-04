import type { Request, Response } from 'express';
import type { RequestMeta } from './auth.service';

/** Who is calling, for audit events only. */
export const metaOf = (req: Request): RequestMeta => ({
  requestId: req.context?.requestId ?? 'unknown',
  ...(req.ip !== undefined && { ip: req.ip }),
});

// Responses that carry tokens or secrets must never be stored by a cache or a proxy (RFC 6749 §5.1).
export const noStore = (res: Response): Response => res.set('Cache-Control', 'no-store');
