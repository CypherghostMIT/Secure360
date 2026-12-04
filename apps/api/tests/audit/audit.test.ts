import { AUDIT_EVENT_TYPE, createAuditRecorder, type AuditActor } from '../../src/platform/audit';
import type { TenantRunner } from '../../src/platform/db/tenant';
import { captureLogger } from '../helpers/log-capture';

const actor: AuditActor = {
  tenant: {
    orgId: '10000000-0000-4000-8000-00000000000a',
    userId: '20000000-0000-4000-8000-0000000000a1',
    role: 'USER',
  },
  requestId: '50000000-0000-4000-8000-000000000001',
  ip: '203.0.113.7',
};
const INCIDENT = '30000000-0000-4000-8000-0000000000a1';

type Row = {
  eventType: string;
  organizationId: string;
  aggregateId: string | null;
  payload: Record<string, unknown>;
};

// A runner that records what would be inserted, or fails like a database outage.
function fakeRunner(behaviour: 'ok' | 'fail' = 'ok') {
  const rows: Row[] = [];
  const contexts: unknown[] = [];
  const run = ((ctx: unknown, fn: (tx: unknown) => Promise<unknown>) => {
    contexts.push(ctx);
    if (behaviour === 'fail') return Promise.reject(new Error('db down: secret detail'));
    const tx = {
      outboxEvent: {
        createMany: ({ data }: { data: Row[] }) => {
          rows.push(...data);
          return Promise.resolve({ count: data.length });
        },
      },
    };
    return fn(tx);
  }) as unknown as TenantRunner;
  return { run, rows, contexts };
}

const flush = () => new Promise((resolve) => setImmediate(resolve));

describe('createAuditRecorder', () => {
  it('writes an audit.write outbox row in the actor tenant without the request waiting', async () => {
    const { run, rows, contexts } = fakeRunner();
    const record = createAuditRecorder(run, captureLogger().logger);

    const result = record(actor, {
      action: 'incident.status.changed',
      entity: 'incident',
      entityId: INCIDENT,
      details: { from: 'NEW', to: 'IN_PROGRESS' },
    });
    expect(result).toBeUndefined();
    await flush();

    expect(contexts).toEqual([actor.tenant]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      eventType: AUDIT_EVENT_TYPE,
      organizationId: actor.tenant.orgId,
      aggregateId: INCIDENT,
      payload: {
        action: 'incident.status.changed',
        entity: 'incident',
        entityId: INCIDENT,
        details: { from: 'NEW', to: 'IN_PROGRESS' },
        userId: actor.tenant.userId,
        organizationId: actor.tenant.orgId,
        requestId: actor.requestId,
        ip: actor.ip,
      },
    });
    expect(typeof rows[0]?.payload['occurredAt']).toBe('string');
  });

  it('never rejects when the database fails, and logs the action only', async () => {
    const { run } = fakeRunner('fail');
    const captured = captureLogger();
    const record = createAuditRecorder(run, captured.logger);

    expect(() => record(actor, { action: 'auth.logout.success' })).not.toThrow();
    await flush();

    const line = captured.lines().find((l) => l.msg === 'audit.enqueue.failure');
    expect(line).toMatchObject({
      level: 'error',
      action: 'auth.logout.success',
      requestId: actor.requestId,
    });
    expect(captured.raw()).not.toContain('secret detail');
  });

  it.each([
    ['an action that is not noun.verb.outcome', { action: 'login' }],
    ['an upper-case action', { action: 'Auth.Login.Success' }],
    ['a bad entity name', { action: 'incident.created.success', entity: 'Incident' }],
    ['a malformed entity id', { action: 'incident.created.success', entityId: 'x' }],
    ['an unknown field', { action: 'incident.created.success', userId: 'forged' }],
    ['a nested detail value', { action: 'incident.created.success', details: { meta: { a: 1 } } }],
  ])('throws at the call site for %s', (_label, event) => {
    const { run, rows } = fakeRunner();
    const record = createAuditRecorder(run, captureLogger().logger);

    expect(() => record(actor, event as never)).toThrow(TypeError);
    expect(rows).toHaveLength(0);
  });

  it.each([
    'password',
    'newPassword',
    'password_hash',
    'refreshToken',
    'totpSecret',
    'otp',
    'code',
    'email',
    'phone',
    'body',
    'message',
    'firstName',
    'Authorization',
  ])('refuses the sensitive detail key %s', (key) => {
    const record = createAuditRecorder(fakeRunner().run, captureLogger().logger);

    expect(() =>
      record(actor, { action: 'user.updated.success', details: { [key]: 'x' } }),
    ).toThrow(TypeError);
  });

  it.each(['categoryCode', 'errorCode', 'status', 'severity', 'role'])(
    'allows the ordinary detail key %s',
    (key) => {
      const record = createAuditRecorder(fakeRunner().run, captureLogger().logger);

      expect(() =>
        record(actor, { action: 'incident.updated.success', details: { [key]: 'x' } }),
      ).not.toThrow();
    },
  );
});
