import request from 'supertest';
import { ErrorResponseSchema, SessionResponseSchema, successResponse } from '@secure360/shared';
import { createApp } from '../../src/app';
import {
  createAuthModule,
  REFRESH_COOKIE_NAME,
  TOKEN_REUSE_EVENT_TYPE,
} from '../../src/modules/auth';
import { createAuditRecorder } from '../../src/platform/audit';
import { verifyAccessToken } from '../../src/platform/auth';
import { MemoryRateLimitStore } from '../../src/platform/cache/memory-store';
import { RateLimiter } from '../../src/platform/cache/rate-limiter';
import { hashPassword, hashToken } from '../../src/platform/crypto';
import type { DbClient } from '../../src/platform/db/prisma-client';
import { createTenantRunner } from '../../src/platform/db/tenant';
import { captureLogger } from '../helpers/log-capture';
import { jwtKeyring as buildJwtKeyring, randomKey, testKeyring } from '../helpers/keys';
import { connectAs } from './helpers/db';

// A dedicated organisation: reuse detection bumps session versions, which the shared seed must keep.
const ORG_R = '10000000-0000-4000-8000-00000000000d';
const user = (n: number, name: string) => ({
  id: `20000000-0000-4000-8000-0000000000d${n}`,
  email: `${name}@org-r.test`,
});
const MOBILE = user(1, 'mobile');
const WEB = user(2, 'web');
const RACE = user(3, 'race');
const STALE = user(4, 'stale');
const USERS = [MOBILE, WEB, RACE, STALE];
const PASSWORD = 'Correct-Horse-9';
const WEB_HEADER = ['X-Requested-With', 'XMLHttpRequest'] as const;

const jwtKeyring = buildJwtKeyring(new Map([[1, randomKey()]]), 1);
const cacheWrites: [string, number][] = [];
let superuser: DbClient;
let app: DbClient;
let http: ReturnType<typeof createApp>;

beforeAll(async () => {
  superuser = connectAs('superuser');
  app = connectAs('app');
  await superuser.organization.create({
    data: {
      id: ORG_R,
      name: 'Organisation R',
      type: 'COMPANY',
      sector: 'Test',
      city: 'Douala',
      contactEmail: 'contact@org-r.test',
      subscriptionPlan: 'STANDARD',
    },
  });
  const passwordHash = await hashPassword(PASSWORD);
  await superuser.user.createMany({
    data: USERS.map((u) => ({
      ...u,
      organizationId: ORG_R,
      role: 'USER' as const,
      firstName: 'Test',
      lastName: 'User',
      passwordHash,
    })),
  });
  const logger = captureLogger().logger;
  const runTenant = createTenantRunner(app);
  const auth = createAuthModule({
    repo: [app, runTenant],
    limiter: new RateLimiter({ fallback: new MemoryRateLimitStore(), logger }),
    jwtKeyring,
    dataKeyring: testKeyring(),
    rateLimitHmacKey: randomKey(),
    audit: createAuditRecorder(runTenant, logger),
    sessionVersionCache: { write: (id, sv) => (cacheWrites.push([id, sv]), Promise.resolve()) },
    sessionState: { read: () => Promise.resolve('unavailable' as const) },
    denyList: { deny: () => Promise.resolve() },
    commonPasswords: { isCommon: () => false },
  });
  http = createApp({ trustProxy: 0 }, { logger, routers: auth.routers });
});

afterAll(async () => {
  await superuser.$executeRaw`DELETE FROM public.refresh_tokens WHERE organization_id = ${ORG_R}::uuid`;
  await superuser.$executeRaw`DELETE FROM public.outbox_events WHERE organization_id = ${ORG_R}::uuid`;
  await superuser.user.deleteMany({ where: { organizationId: ORG_R } });
  await superuser.organization.delete({ where: { id: ORG_R } });
  await Promise.all([superuser.$disconnect(), app.$disconnect()]);
});

const sessionOf = (body: unknown) => successResponse(SessionResponseSchema).parse(body).data;
const errorCodeOf = (body: unknown) => ErrorResponseSchema.parse(body).error.code;
const login = (email: string) =>
  request(http).post('/v1/auth/login').send({ email, password: PASSWORD });
const loginWeb = (email: string) =>
  request(http)
    .post('/v1/auth/login')
    .set(...WEB_HEADER)
    .send({ email, password: PASSWORD });
const refreshMobile = (refreshToken: string) =>
  request(http).post('/v1/auth/refresh').send({ refreshToken });
const refreshWeb = (token: string) =>
  request(http)
    .post('/v1/auth/refresh')
    .set(...WEB_HEADER)
    .set('Cookie', `${REFRESH_COOKIE_NAME}=${token}`)
    .send({});

async function mobileToken(email: string): Promise<string> {
  const issued = sessionOf((await login(email)).body).refreshToken;
  if (issued === undefined) throw new Error('mobile login returned no refresh token');
  return issued;
}

function cookieOf(res: request.Response): string | undefined {
  const raw = res.headers['set-cookie'] as unknown as string[] | undefined;
  return raw?.find((c) => c.startsWith(`${REFRESH_COOKIE_NAME}=`));
}
const cookieValue = (cookie: string | undefined) => cookie?.split(';')[0]?.split('=')[1] ?? '';

const sessionVersionOf = async (id: string) =>
  (await superuser.user.findUniqueOrThrow({ where: { id }, select: { sessionVersion: true } }))
    .sessionVersion;

describe('POST /v1/auth/refresh, mobile (task 13)', () => {
  it('rotates within the family, then treats the old token as stolen: every session revoked, sv bumped, alert queued', async () => {
    const first = await mobileToken(MOBILE.email);
    const svBefore = await sessionVersionOf(MOBILE.id);

    const rotated = await refreshMobile(first);
    expect(rotated.status).toBe(200);
    expect(rotated.headers['cache-control']).toBe('no-store');
    const second = sessionOf(rotated.body);
    expect(verifyAccessToken(jwtKeyring, second.accessToken).sub).toBe(MOBILE.id);
    const rows = await superuser.$queryRaw<{ same_family: boolean; replaced: boolean }[]>`
      SELECT o.family_id = n.family_id AS same_family, o.replaced_by = n.id AS replaced
        FROM public.refresh_tokens o, public.refresh_tokens n
       WHERE o.token_hash = ${hashToken(first)} AND n.token_hash = ${hashToken(second.refreshToken ?? '')}`;
    expect(rows).toEqual([{ same_family: true, replaced: true }]);

    const reused = await refreshMobile(first);
    expect(reused.status).toBe(401);
    expect(errorCodeOf(reused.body)).toBe('TOKEN_REUSE_DETECTED');
    expect(await sessionVersionOf(MOBILE.id)).toBe(svBefore + 1);
    expect(cacheWrites).toContainEqual([MOBILE.id, svBefore + 1]);
    const live = await superuser.refreshToken.count({
      where: { userId: MOBILE.id, revokedAt: null },
    });
    expect(live).toBe(0);
    const events = await superuser.$queryRaw<{ event_type: string }[]>`
      SELECT event_type FROM public.outbox_events
       WHERE aggregate_id = ${MOBILE.id}::uuid AND (event_type = ${TOKEN_REUSE_EVENT_TYPE}
          OR payload->>'action' = 'auth.refresh.reuse_detected') ORDER BY id`;
    expect(events.map((e) => e.event_type)).toEqual(['audit.write', TOKEN_REUSE_EVENT_TYPE]);

    // The thief's (or the victim's) newer token died with the family: a plain 401, no second alert.
    const afterRevocation = await refreshMobile(second.refreshToken ?? '');
    expect(errorCodeOf(afterRevocation.body)).toBe('UNAUTHENTICATED');
    expect(await sessionVersionOf(MOBILE.id)).toBe(svBefore + 1);
  });

  it('lets only one of two concurrent refreshes with the same token win; the other is a reuse', async () => {
    const token = await mobileToken(RACE.email);

    const results = await Promise.all([refreshMobile(token), refreshMobile(token)]);

    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
    expect(errorCodeOf(results.find((r) => r.status === 401)?.body)).toBe('TOKEN_REUSE_DETECTED');
  });

  it('refuses an expired token without treating it as reuse, and an unknown one', async () => {
    const token = await mobileToken(STALE.email);
    await superuser.$executeRaw`UPDATE public.refresh_tokens
         SET created_at = now() - interval '8 days', expires_at = now() - interval '1 day'
       WHERE token_hash = ${hashToken(token)}`;
    const svBefore = await sessionVersionOf(STALE.id);

    const expired = await refreshMobile(token);
    const unknown = await refreshMobile('b'.repeat(43));

    expect(errorCodeOf(expired.body)).toBe('UNAUTHENTICATED');
    expect(errorCodeOf(unknown.body)).toBe('UNAUTHENTICATED');
    expect(await sessionVersionOf(STALE.id)).toBe(svBefore);
  });

  it('rejects unknown body fields (.strict)', async () => {
    const res = await request(http)
      .post('/v1/auth/refresh')
      .send({ refreshToken: 'c'.repeat(43), userId: MOBILE.id });

    expect(res.status).toBe(400);
  });
});

describe('POST /v1/auth/refresh, web dashboard (task 13)', () => {
  it('delivers the refresh token only as a Secure HttpOnly SameSite=Strict cookie, and rotates it', async () => {
    const res = await loginWeb(WEB.email);

    expect(res.status).toBe(200);
    expect(sessionOf(res.body).refreshToken).toBeUndefined();
    const cookie = cookieOf(res);
    expect(cookie).toMatch(/; Max-Age=604800;/);
    expect(cookie).toMatch(/; Path=\/api\/v1\/auth;/);
    expect(cookie).toMatch(/; HttpOnly; Secure; SameSite=Strict$/);

    const rotated = await refreshWeb(cookieValue(cookie));
    expect(rotated.status).toBe(200);
    expect(sessionOf(rotated.body).refreshToken).toBeUndefined();
    expect(cookieValue(cookieOf(rotated))).not.toBe(cookieValue(cookie));
  });

  it('refuses the cookie without the web header (CSRF guard) and leaves it usable', async () => {
    const token = cookieValue(cookieOf(await loginWeb(WEB.email)));

    const forged = await request(http)
      .post('/v1/auth/refresh')
      .set('Cookie', `${REFRESH_COOKIE_NAME}=${token}`)
      .send({});
    expect(forged.status).toBe(401);

    expect((await refreshWeb(token)).status).toBe(200);
  });

  it('clears the cookie when the refresh is refused', async () => {
    const res = await refreshWeb('d'.repeat(43));

    expect(res.status).toBe(401);
    expect(cookieOf(res)).toMatch(
      /^__Secure-refresh_token=; Path=\/api\/v1\/auth; Expires=Thu, 01 Jan 1970/,
    );
  });
});

describe('auth_rotate_refresh_token (SECURITY DEFINER)', () => {
  it('needs no tenant context and answers invalid for an unknown hash', async () => {
    const rows = await app.$queryRaw<{ outcome: string; user_id: string | null }[]>`
      SELECT outcome, user_id FROM public.auth_rotate_refresh_token(
        ${hashToken('e'.repeat(43))}, gen_random_uuid(), ${hashToken('f'.repeat(43))})`;

    expect(rows).toEqual([{ outcome: 'invalid', user_id: null }]);
  });

  it('cannot be called by the worker role', async () => {
    const worker = connectAs('worker');
    try {
      await expect(
        worker.$queryRaw`SELECT * FROM public.auth_rotate_refresh_token(${hashToken('g'.repeat(43))}, gen_random_uuid(), ${hashToken('h'.repeat(43))})`,
      ).rejects.toThrow(/permission denied/);
    } finally {
      await worker.$disconnect();
    }
  });
});
