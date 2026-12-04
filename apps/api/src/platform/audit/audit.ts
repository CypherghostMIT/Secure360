import { UuidSchema } from '@secure360/shared';
import { z } from 'zod';
import type { TenantContext, TenantRunner, TenantTx } from '../db/tenant';
import type { Logger } from '../observability/logger';

/** Outbox event the audit.write consumer turns into an audit_logs row (L2 §6.2). */
export const AUDIT_EVENT_TYPE = 'audit.write';

// Same grammar as chk_audit_logs_action and chk_audit_logs_entity, so a bad name fails here, not in the consumer.
const ACTION = /^[a-z][a-z_]*\.[a-z][a-z_]*\.[a-z][a-z_]*$/;
const ENTITY = /^[a-z][a-z_]{0,49}$/;

// AGENTS.md rule 10: an audit row never holds a secret, personal data or message content. Keys are compared after
// lower-casing and removing _ and -. Words that are always sensitive match anywhere (password_hash, refreshToken);
// short generic words match the whole key only, so categoryCode or errorCode stay allowed but code does not.
const SENSITIVE_WORDS = [
  'password',
  'token',
  'secret',
  'totp',
  'otp',
  'email',
  'phone',
  'authorization',
  'cookie',
];
const SENSITIVE_KEYS = new Set([
  'code',
  'body',
  'content',
  'message',
  'description',
  'name',
  'firstname',
  'lastname',
]);

const normaliseKey = (key: string): string => key.toLowerCase().replace(/[_-]/g, '');
function isForbiddenKey(key: string): boolean {
  const normalised = normaliseKey(key);
  return (
    SENSITIVE_KEYS.has(normalised) || SENSITIVE_WORDS.some((word) => normalised.includes(word))
  );
}

// Scalars only: a nested object could smuggle any field past the key check.
const DetailValue = z.union([z.string().max(200), z.number(), z.boolean(), z.null()]);

export const AuditEventSchema = z
  .object({
    action: z.string().max(100).regex(ACTION),
    entity: z.string().regex(ENTITY).optional(),
    entityId: UuidSchema.optional(),
    details: z
      .record(z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,49}$/), DetailValue)
      .refine(
        (details) => !Object.keys(details).some(isForbiddenKey),
        'audit.details.forbidden_key',
      )
      .refine((details) => Object.keys(details).length <= 20, 'audit.details.too_many_keys')
      .optional(),
  })
  .strict();

export type AuditEvent = z.input<typeof AuditEventSchema>;

/** Who did it, taken from the authenticated request (never from client input). */
export interface AuditActor {
  readonly tenant: TenantContext;
  readonly requestId: string;
  readonly ip?: string;
}

function toOutboxRow(actor: AuditActor, event: AuditEvent) {
  const parsed = AuditEventSchema.safeParse(event);
  // A bad event is a programming error: it throws at the call site, in tests, instead of vanishing in a log.
  if (!parsed.success)
    throw new TypeError(`Invalid audit event: ${parsed.error.issues[0]?.message ?? ''}`);
  const { action, entity, entityId, details } = parsed.data;
  return {
    eventType: AUDIT_EVENT_TYPE,
    aggregateId: entityId ?? null,
    organizationId: actor.tenant.orgId,
    payload: {
      action,
      entity: entity ?? null,
      entityId: entityId ?? null,
      details: details ?? null,
      userId: actor.tenant.userId,
      organizationId: actor.tenant.orgId,
      requestId: actor.requestId,
      ip: actor.ip ?? null,
      occurredAt: new Date().toISOString(),
    },
  };
}

/**
 * Appends the audit event inside the caller's tenant transaction: use it when the event must exist if and only if
 * the change it describes was committed (incident.created.success). createMany because s360_app has no SELECT on
 * outbox_events, so INSERT ... RETURNING would be refused.
 */
export async function appendAudit(
  tx: TenantTx,
  actor: AuditActor,
  event: AuditEvent,
): Promise<void> {
  await tx.outboxEvent.createMany({ data: [toOutboxRow(actor, event)] });
}

export type AuditRecorder = (actor: AuditActor, event: AuditEvent) => void;

/**
 * Fire-and-forget audit (AGENTS.md rule 10): validates synchronously, then writes in its own tenant transaction
 * that the request never waits for. A failure is logged with the action only and never reaches the user.
 */
export function createAuditRecorder(runTenant: TenantRunner, logger: Logger): AuditRecorder {
  const log = logger.child({ module: 'audit' });
  return (actor, event) => {
    const row = toOutboxRow(actor, event);
    void runTenant(actor.tenant, (tx) => tx.outboxEvent.createMany({ data: [row] })).catch(() => {
      log.error(
        { action: row.payload.action, requestId: actor.requestId },
        'audit.enqueue.failure',
      );
    });
  };
}
