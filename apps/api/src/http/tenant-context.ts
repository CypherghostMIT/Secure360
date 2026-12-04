import type { Request, RequestHandler } from 'express';
import type { TenantContext } from '../platform/db/tenant';
import { unauthenticated } from './app-error';

/**
 * Last middleware before the controller (Figure F04: authenticate → rateLimit → validate → idempotency →
 * tenantContext). Copies the identity that authenticate proved into req.tenant, frozen, so a controller hands the
 * service one immutable value and never rebuilds it from client input. Fails closed: a route that forgot
 * authenticate gets UNAUTHENTICATED, never a query with an empty context.
 */
export const tenantContext: RequestHandler = (req, _res, next) => {
  const { orgId, userId, role } = req.context ?? {};
  if (orgId === undefined || userId === undefined || role === undefined) {
    next(unauthenticated());
    return;
  }
  req.tenant = Object.freeze({ orgId, userId, role });
  next();
};

/** The tenant of an authenticated request; throws if tenantContext was not mounted (a wiring bug, so a 500). */
export function tenantOf(req: Request): TenantContext {
  if (req.tenant === undefined) throw new TypeError('tenantContext is not mounted on this route');
  return req.tenant;
}
