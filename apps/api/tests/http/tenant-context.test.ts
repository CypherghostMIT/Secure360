import { Router } from 'express';
import request from 'supertest';
import { tenantContext, tenantOf } from '../../src/http/tenant-context';
import { buildTestApp, errorOf } from '../helpers/test-app';

const ORG = '10000000-0000-4000-8000-00000000000a';
const USER = '20000000-0000-4000-8000-0000000000a1';

type Identity = { userId?: string; orgId?: string; role?: 'USER' };

// Stands in for authenticate: copies a fixed identity into req.context.
function fakeAuthenticate(identity: Identity) {
  const router = Router();
  router.use((req, _res, next) => {
    Object.assign(req.context ?? {}, identity);
    next();
  });
  return router;
}

function setup(identity: Identity, mountTenant = true) {
  const router = Router();
  const middleware = mountTenant ? [tenantContext] : [];
  router.get('/me', ...middleware, (req, res) => {
    const tenant = tenantOf(req);
    res.json({ tenant, isFrozen: Object.isFrozen(tenant) });
  });
  return buildTestApp([fakeAuthenticate(identity), router]).app;
}

describe('tenantContext', () => {
  it('exposes the authenticated identity as a frozen tenant', async () => {
    const res = await request(setup({ userId: USER, orgId: ORG, role: 'USER' })).get('/me');

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      tenant: { orgId: ORG, userId: USER, role: 'USER' },
      isFrozen: true,
    });
  });

  it.each<[string, Identity]>([
    ['no identity at all', {}],
    ['no organisation', { userId: USER, role: 'USER' }],
    ['no user', { orgId: ORG, role: 'USER' }],
    ['no role', { userId: USER, orgId: ORG }],
  ])('fails closed with UNAUTHENTICATED when there is %s', async (_label, identity) => {
    const res = await request(setup(identity)).get('/me');

    expect(res.status).toBe(401);
    expect(errorOf(res).code).toBe('UNAUTHENTICATED');
  });

  it('turns a route without tenantContext into a 500, never an empty tenant', async () => {
    const res = await request(setup({ userId: USER, orgId: ORG, role: 'USER' }, false)).get('/me');

    expect(res.status).toBe(500);
  });
});
