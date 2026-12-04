import type { DbClient } from '../../src/platform/db/prisma-client';
import { createTenantRunner, withTenant } from '../../src/platform/db/tenant';
import { connectAs } from './helpers/db';
import { CONTEXT, INCIDENT, ORG, USER } from './setup/fixtures';

let app: DbClient;

beforeAll(() => {
  app = connectAs('app');
});

afterAll(async () => {
  await app.$disconnect();
});

interface Settings {
  org: string | null;
  usr: string | null;
  role: string | null;
}

const readSettings = (db: Pick<DbClient, '$queryRaw'>) =>
  db.$queryRaw<Settings[]>`SELECT NULLIF(current_setting('app.org_id', true), '') AS org,
                                  NULLIF(current_setting('app.user_id', true), '') AS usr,
                                  NULLIF(current_setting('app.role', true), '') AS role`.then(
    (rows) => rows[0],
  );

describe('withTenant (task 8)', () => {
  it('sets the three RLS settings inside the transaction', async () => {
    const settings = await withTenant(app, CONTEXT.aUser1, (tx) => readSettings(tx));

    expect(settings).toEqual({ org: ORG.a, usr: USER.aUser1, role: 'USER' });
  });

  it('leaves nothing behind on the pooled connection after COMMIT or ROLLBACK', async () => {
    // A pool of one connection would be ideal; many sequential reads on the shared pool reuse its connections.
    await withTenant(app, CONTEXT.admin, (tx) => readSettings(tx));
    await expect(
      withTenant(app, CONTEXT.admin, () => Promise.reject(new Error('rollback'))),
    ).rejects.toThrow('rollback');
    for (let i = 0; i < 10; i += 1) {
      expect(await readSettings(app)).toEqual({ org: null, usr: null, role: null });
    }
  });

  it('applies RLS: a USER sees only their own incidents, another tenant sees none of them', async () => {
    const own = await withTenant(app, CONTEXT.aUser1, (tx) =>
      tx.incident.findMany({ select: { reporterId: true } }),
    );
    const other = await withTenant(app, CONTEXT.bManager, (tx) =>
      tx.incident.findUnique({ where: { id: INCIDENT.a1 }, select: { id: true } }),
    );

    expect(own.length).toBeGreaterThan(0);
    expect(own.every((row) => row.reporterId === USER.aUser1)).toBe(true);
    expect(other).toBeNull();
  });

  it('keeps concurrent tenants apart', async () => {
    const runs = Array.from({ length: 20 }, (_, i) =>
      i % 2 === 0 ? CONTEXT.aUser1 : CONTEXT.bUser,
    );
    const results = await Promise.all(
      runs.map((ctx) =>
        withTenant(app, ctx, async (tx) => ({ ctx, settings: await readSettings(tx) })),
      ),
    );

    for (const { ctx, settings } of results) expect(settings?.usr).toBe(ctx.userId);
  });

  it.each([
    ['a malformed organisation id', { ...CONTEXT.aUser1, orgId: 'not-a-uuid' }],
    ['an unknown role', { ...CONTEXT.aUser1, role: 'ROOT' }],
    ['an extra field', { ...CONTEXT.aUser1, isStaff: true }],
  ])('refuses %s before touching the database', async (_label, ctx) => {
    let isCalled = false;
    const run = withTenant(app, ctx as never, () => {
      isCalled = true;
      return Promise.resolve();
    });

    await expect(run).rejects.toThrow(TypeError);
    expect(isCalled).toBe(false);
  });

  it('createTenantRunner binds the client', async () => {
    const run = createTenantRunner(app);

    expect(await run(CONTEXT.technician, (tx) => readSettings(tx))).toEqual({
      org: ORG.sfc,
      usr: USER.technician,
      role: 'TECHNICIAN',
    });
  });
});
