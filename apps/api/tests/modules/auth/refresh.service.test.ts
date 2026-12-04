import { AppError } from '../../../src/http/app-error';
import { RefreshService, type RequestMeta } from '../../../src/modules/auth';
import type {
  RefreshRepository,
  RotationOutcome,
  TokenOwner,
} from '../../../src/modules/auth/refresh.repository';
import type { AuditActor, AuditEvent } from '../../../src/platform/audit';
import { verifyAccessToken } from '../../../src/platform/auth';
import { hashToken } from '../../../src/platform/crypto';
import { jwtKeyring as buildJwtKeyring, randomKey } from '../../helpers/keys';

const OLD_TOKEN = 'a'.repeat(43);
const meta: RequestMeta = { requestId: '50000000-0000-4000-8000-000000000002', ip: '203.0.113.9' };
const owner: TokenOwner = {
  userId: '20000000-0000-4000-8000-0000000000a1',
  organizationId: '10000000-0000-4000-8000-00000000000a',
  role: 'MANAGER',
  sessionVersion: 3,
  mustChangePassword: false,
};

const codeOf = (e: unknown) => (e instanceof AppError ? e.code : e);

function setup(kind: RotationOutcome['kind']) {
  const nowMs = Date.UTC(2026, 11, 4, 12, 0, 0);
  const jwtKeyring = buildJwtKeyring(new Map([[1, randomKey()]]), 1);
  const calls = {
    rotate: [] as { hash: Buffer; nextHash: Buffer }[],
    reuse: [] as AuditActor[],
    denied: [] as [string, number][],
    deleted: [] as Buffer[],
    audits: [] as AuditEvent[],
    cache: [] as [string, number][],
  };
  const repo: RefreshRepository = {
    rotate: (hash, next) => {
      calls.rotate.push({ hash: Buffer.from(hash), nextHash: Buffer.from(next.tokenHash) });
      const sessionVersion = kind === 'reuse' ? owner.sessionVersion + 1 : owner.sessionVersion;
      return Promise.resolve(
        kind === 'invalid' ? { kind } : { kind, owner: { ...owner, sessionVersion } },
      );
    },
    recordReuse: (actor) => (calls.reuse.push(actor), Promise.resolve()),
  };
  const service = new RefreshService({
    repo,
    jwtKeyring,
    audit: (_actor, event) => calls.audits.push(event),
    sessionVersionCache: { write: (id, sv) => (calls.cache.push([id, sv]), Promise.resolve()) },
    denyList: { deny: (jti, s) => (calls.denied.push([jti, s]), Promise.resolve()) },
    sessions: {
      deleteRefreshFamily: (_t, hash) => (
        calls.deleted.push(Buffer.from(hash)),
        Promise.resolve(1)
      ),
    },
    now: () => nowMs,
  });
  return { service, calls, jwtKeyring, nowMs };
}

describe('RefreshService.refresh (task 13)', () => {
  it('rotates: looks up the hash, stores only the hash of the new token, signs an access token for the owner', async () => {
    const { service, calls, jwtKeyring, nowMs } = setup('rotated');

    const session = await service.refresh(OLD_TOKEN, meta);

    expect(calls.rotate[0]?.hash).toEqual(hashToken(OLD_TOKEN));
    expect(calls.rotate[0]?.nextHash).toEqual(hashToken(session.refreshToken));
    expect(session.refreshToken).not.toBe(OLD_TOKEN);
    expect(verifyAccessToken(jwtKeyring, session.accessToken, nowMs)).toMatchObject({
      sub: owner.userId,
      org: owner.organizationId,
      role: 'MANAGER',
      sv: 3,
    });
    expect(session).toMatchObject({ expiresIn: 3600, mustChangePassword: false });
    expect(calls.audits.map((e) => e.action)).toEqual(['auth.refresh.success']);
    expect(calls.reuse).toEqual([]);
  });

  it('refuses an unknown, revoked or expired token with 401 and writes nothing', async () => {
    const { service, calls } = setup('invalid');

    await expect(service.refresh(OLD_TOKEN, meta).catch(codeOf)).resolves.toBe('UNAUTHENTICATED');
    expect(calls.cache).toEqual([]);
    expect(calls.audits).toEqual([]);
  });

  it('on reuse: caches the bumped session version, records the alert as the victim and answers TOKEN_REUSE_DETECTED', async () => {
    const { service, calls } = setup('reuse');

    await expect(service.refresh(OLD_TOKEN, meta).catch(codeOf)).resolves.toBe(
      'TOKEN_REUSE_DETECTED',
    );
    expect(calls.cache).toEqual([[owner.userId, 4]]);
    expect(calls.reuse).toEqual([
      {
        tenant: { orgId: owner.organizationId, userId: owner.userId, role: 'MANAGER' },
        requestId: meta.requestId,
        ip: meta.ip,
      },
    ]);
    expect(calls.audits).toEqual([]);
  });

  it('logout deletes the family of the presented token and deny-lists the access token for its hour', async () => {
    const { service, calls } = setup('rotated');
    const tenant = { orgId: owner.organizationId, userId: owner.userId, role: owner.role };

    await service.logout(tenant, 'jti-1', OLD_TOKEN, meta);
    await service.logout(tenant, 'jti-2', undefined, meta);

    expect(calls.deleted).toEqual([hashToken(OLD_TOKEN)]);
    expect(calls.denied).toEqual([
      ['jti-1', 3600],
      ['jti-2', 3600],
    ]);
    expect(calls.audits.map((e) => e.action)).toEqual([
      'auth.logout.success',
      'auth.logout.success',
    ]);
  });
});
