import { AUDIT_EVENT_TYPE, appendAudit, createAuditRecorder } from '../../src/platform/audit';
import type { DbClient } from '../../src/platform/db/prisma-client';
import { createTenantRunner } from '../../src/platform/db/tenant';
import { captureLogger } from '../helpers/log-capture';
import { connectAs, inRolledBackTenant, withTenant } from './helpers/db';
import { CONTEXT, INCIDENT } from './setup/fixtures';

let app: DbClient;
let worker: DbClient;
let superuser: DbClient;

beforeAll(() => {
  app = connectAs('app');
  worker = connectAs('worker');
  superuser = connectAs('superuser');
});

// The rows this suite commits would change the pending-outbox count other suites assert on the shared seed.
afterAll(async () => {
  await superuser.$executeRaw`DELETE FROM public.outbox_events
                               WHERE event_type = ${AUDIT_EVENT_TYPE}
                                 AND payload->>'requestId' LIKE '60000000-0000-4000-8000-%'`;
  await Promise.all([app.$disconnect(), worker.$disconnect(), superuser.$disconnect()]);
});

const requestIdFor = (n: number) => `60000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

// The worker (relay) is the only role that can read the outbox.
const findByRequestId = (requestId: string) =>
  worker.outboxEvent.findMany({
    where: { eventType: AUDIT_EVENT_TYPE, payload: { path: ['requestId'], equals: requestId } },
  });

async function waitForRow(requestId: string) {
  for (let i = 0; i < 50; i += 1) {
    const rows = await findByRequestId(requestId);
    if (rows.length > 0) return rows;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return [];
}

describe('audit outbox (task 16)', () => {
  it('appendAudit writes inside the caller transaction as s360_app under RLS', async () => {
    const requestId = requestIdFor(1);
    await withTenant(app, CONTEXT.aUser1, (tx) =>
      appendAudit(
        tx,
        { tenant: CONTEXT.aUser1, requestId },
        {
          action: 'incident.created.success',
          entity: 'incident',
          entityId: INCIDENT.a1,
        },
      ),
    );

    const rows = await findByRequestId(requestId);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      organizationId: CONTEXT.aUser1.orgId,
      aggregateId: INCIDENT.a1,
      publishedAt: null,
    });
    expect(rows[0]?.payload).toMatchObject({
      userId: CONTEXT.aUser1.userId,
      action: 'incident.created.success',
    });
  });

  it('appendAudit rolls back with the change it describes', async () => {
    const requestId = requestIdFor(2);
    await inRolledBackTenant(app, CONTEXT.aUser1, (tx) =>
      appendAudit(
        tx,
        { tenant: CONTEXT.aUser1, requestId },
        { action: 'incident.created.success' },
      ),
    );

    expect(await findByRequestId(requestId)).toHaveLength(0);
  });

  it('the fire-and-forget recorder eventually writes the row', async () => {
    const requestId = requestIdFor(3);
    const record = createAuditRecorder(createTenantRunner(app), captureLogger().logger);

    record({ tenant: CONTEXT.technician, requestId }, { action: 'incident.assigned.success' });

    expect(await waitForRow(requestId)).toHaveLength(1);
  });

  it('RLS refuses an outbox row without a tenant context (fail closed)', async () => {
    const insert = inRolledBackTenant(app, null, (tx) =>
      tx.outboxEvent.createMany({ data: [{ eventType: AUDIT_EVENT_TYPE, payload: {} }] }),
    );

    await expect(insert).rejects.toThrow(/row-level security/);
  });
});
