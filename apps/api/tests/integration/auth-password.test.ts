import request from 'supertest';
import { ErrorResponseSchema, SessionResponseSchema, successResponse } from '@secure360/shared';
import { createApp } from '../../src/app';
import {
  createAuthModule,
  PASSWORD_RESET_EVENT_TYPE,
  REFRESH_COOKIE_NAME,
  RESET_TOKEN_AAD,
} from '../../src/modules/auth';
import { createAuditRecorder } from '../../src/platform/audit';
import { loadCommonPasswords } from '../../src/platform/auth';
import { MemoryRateLimitStore } from '../../src/platform/cache/memory-store';
import { RateLimiter } from '../../src/platform/cache/rate-limiter';
import { aadFor, decrypt, hashPassword, hashToken } from '../../src/platform/crypto';
import type { DbClient } from '../../src/platform/db/prisma-client';
import { createTenantRunner } from '../../src/platform/db/tenant';
import { captureLogger } from '../helpers/log-capture';
import { jwtKeyring as buildJwtKeyring, randomKey, testKeyring } from '../helpers/keys';
import { connectAs, withTenant } from './helpers/db';

// A dedicated organisation: these flows change passwords and session versions.
const ORG_P = '10000000-0000-4000-8000-00000000000f';
const user = (n: number, name: string) => ({
  id: `20000000-0000-4000-8000-0000000000f${n}`,
  email: `${name}@org-p.test`,
});
const RESET = user(1, 'reset');
const CHANGE = user(2, 'change');
const LOGOUT = user(3, 'logout');
const THROTTLED = user(4, 'throttled');
const PASSWORD = 'Correct-Horse-9';
const NEW_PASSWORD = 'Correct-Horse-10';

const dataKeyring = testKeyring();
const denied: string[] = [];
let superuser: DbClient;
let app: DbClient;
let http: ReturnType<typeof createApp>;

beforeAll(async () => {
  superuser = connectAs('superuser');
  app = connectAs('app');
  await superuser.organization.create({
    data: {
      id: ORG_P,
      name: 'Organisation P',
      type: 'COMPANY',
      sector: 'Test',
      city: 'Garoua',
      contactEmail: 'contact@org-p.test',
      subscriptionPlan: 'STANDARD',
    },
  });
  const passwordHash = await hashPassword(PASSWORD);
  await superuser.user.createMany({
    data: [RESET, CHANGE, LOGOUT, THROTTLED].map((u) => ({
      ...u,
      organizationId: ORG_P,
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
    jwtKeyring: buildJwtKeyring(new Map([[1, randomKey()]]), 1),
    dataKeyring,
    rateLimitHmacKey: randomKey(),
    audit: createAuditRecorder(runTenant, logger),
    sessionVersionCache: { write: () => Promise.resolve() },
    sessionState: { read: () => Promise.resolve('unavailable' as const) },
    denyList: { deny: (jti) => (denied.push(jti), Promise.resolve()) },
    commonPasswords: loadCommonPasswords(),
  });
  http = createApp({ trustProxy: 0 }, { logger, routers: auth.routers });
});

afterAll(async () => {
  await superuser.$executeRaw`DELETE FROM public.refresh_tokens WHERE organization_id = ${ORG_P}::uuid`;
  await superuser.$executeRaw`DELETE FROM public.password_reset_tokens WHERE organization_id = ${ORG_P}::uuid`;
  await superuser.$executeRaw`DELETE FROM public.outbox_events WHERE organization_id = ${ORG_P}::uuid`;
  await superuser.user.deleteMany({ where: { organizationId: ORG_P } });
  await superuser.organization.delete({ where: { id: ORG_P } });
  await Promise.all([superuser.$disconnect(), app.$disconnect()]);
});

const errorOf = (body: unknown) => ErrorResponseSchema.parse(body).error;
const sessionOf = (body: unknown) => successResponse(SessionResponseSchema).parse(body).data;
const login = (email: string, password = PASSWORD) =>
  request(http).post('/v1/auth/login').send({ email, password });
const forgot = (email: string) => request(http).post('/v1/auth/forgot-password').send({ email });
const reset = (token: string, newPassword: string) =>
  request(http).post('/v1/auth/reset-password').send({ token, newPassword });
const sessionVersionOf = async (id: string) =>
  (await superuser.user.findUniqueOrThrow({ where: { id }, select: { sessionVersion: true } }))
    .sessionVersion;

/** What the notification worker will do: decrypt the newest link token queued for the user. */
async function latestResetToken(userId: string): Promise<string> {
  const rows = await superuser.$queryRaw<{ token_enc: string }[]>`
    SELECT payload->>'tokenEnc' AS token_enc FROM public.outbox_events
     WHERE event_type = ${PASSWORD_RESET_EVENT_TYPE} AND aggregate_id = ${userId}::uuid
     ORDER BY id DESC LIMIT 1`;
  const enc = Buffer.from(rows[0]?.token_enc ?? '', 'base64');
  return decrypt(dataKeyring, enc, aadFor(RESET_TOKEN_AAD, userId)).toString('utf8');
}

const resetTokenCount = (userId: string) =>
  superuser.passwordResetToken.count({ where: { userId } });

describe('forgot-password and reset-password (task 14)', () => {
  it('answers a known and an unknown e-mail identically, and queues an encrypted link only for the known one', async () => {
    const known = await forgot(RESET.email);
    const unknown = await forgot('nobody@org-p.test');

    expect(known.status).toBe(200);
    expect(unknown.status).toBe(200);
    expect(known.body).toEqual(unknown.body);
    expect(await resetTokenCount(RESET.id)).toBe(1);
    const token = await latestResetToken(RESET.id);
    const row = await superuser.$queryRaw<{ ok: boolean }[]>`
      SELECT expires_at = created_at + interval '1 hour' AS ok FROM public.password_reset_tokens
       WHERE token_hash = ${hashToken(token)}`;
    expect(row).toEqual([{ ok: true }]);
  });

  it('sends nothing after 3 requests in an hour for one e-mail, with the same answer', async () => {
    const answers = [];
    for (let i = 0; i < 4; i += 1) answers.push((await forgot(THROTTLED.email)).status);

    expect(answers).toEqual([200, 200, 200, 200]);
    expect(await resetTokenCount(THROTTLED.id)).toBe(3);
  });

  it('refuses a common or unchanged password, then resets once, ending every session', async () => {
    const mobile = sessionOf((await login(RESET.email)).body);
    const svBefore = await sessionVersionOf(RESET.id);
    await forgot(RESET.email);
    const token = await latestResetToken(RESET.id);

    const common = await reset(token, 'Password2024');
    expect(errorOf(common.body).details).toEqual([
      { path: 'body.newPassword', code: 'password_too_common' },
    ]);
    expect(errorOf((await reset(token, PASSWORD)).body).details).toEqual([
      { path: 'body.newPassword', code: 'password_reused' },
    ]);

    expect((await reset(token, NEW_PASSWORD)).status).toBe(200);
    expect((await login(RESET.email, NEW_PASSWORD)).status).toBe(200);
    expect((await login(RESET.email)).status).toBe(401);
    expect(await sessionVersionOf(RESET.id)).toBeGreaterThan(svBefore);
    const refreshed = await request(http)
      .post('/v1/auth/refresh')
      .send({ refreshToken: mobile.refreshToken });
    expect(refreshed.status).toBe(401);
    // Single use, and the earlier link of the first test died with it.
    expect(errorOf((await reset(token, 'Another-Pass-77')).body).code).toBe('UNAUTHENTICATED');
  });

  it('refuses an expired link and an unknown one', async () => {
    await forgot(CHANGE.email);
    const token = await latestResetToken(CHANGE.id);
    await superuser.$executeRaw`UPDATE public.password_reset_tokens
         SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'
       WHERE token_hash = ${hashToken(token)}`;

    expect((await reset(token, NEW_PASSWORD)).status).toBe(401);
    expect((await reset('z'.repeat(43), NEW_PASSWORD)).status).toBe(401);
  });
});

describe('change-password (task 14)', () => {
  it('needs the current password, ends the other sessions and opens a new one', async () => {
    const other = sessionOf((await login(CHANGE.email)).body);
    const current = sessionOf((await login(CHANGE.email)).body);
    const change = (currentPassword: string, newPassword: string) =>
      request(http)
        .post('/v1/users/me/change-password')
        .set('Authorization', `Bearer ${current.accessToken}`)
        .send({ currentPassword, newPassword });

    expect(errorOf((await change('Wrong-pass-1', NEW_PASSWORD)).body).code).toBe('UNAUTHENTICATED');
    const changed = await change(PASSWORD, NEW_PASSWORD);

    expect(changed.status).toBe(200);
    expect(sessionOf(changed.body).mustChangePassword).toBe(false);
    const stillOpen = await request(http)
      .post('/v1/auth/refresh')
      .send({ refreshToken: sessionOf(changed.body).refreshToken });
    expect(stillOpen.status).toBe(200);
    const ended = await request(http)
      .post('/v1/auth/refresh')
      .send({ refreshToken: other.refreshToken });
    expect(ended.status).toBe(401);
  });

  it('refuses without an access token', async () => {
    const res = await request(http)
      .post('/v1/users/me/change-password')
      .send({ currentPassword: PASSWORD, newPassword: NEW_PASSWORD });

    expect(res.status).toBe(401);
  });

  it("auth_change_password cannot change another user's password", async () => {
    const ctx = { orgId: ORG_P, userId: LOGOUT.id, role: 'USER' as const };
    const rows = await withTenant(
      app,
      ctx,
      (tx) => tx.$queryRaw`SELECT * FROM public.auth_change_password(${CHANGE.id}::uuid, ${'x'})`,
    );

    expect(rows).toEqual([]);
  });
});

describe('logout (task 14)', () => {
  it('deletes this device family, deny-lists the access token and leaves other devices signed in', async () => {
    const phone = sessionOf((await login(LOGOUT.email)).body);
    const tablet = sessionOf((await login(LOGOUT.email)).body);

    const res = await request(http)
      .post('/v1/auth/logout')
      .set('Authorization', `Bearer ${phone.accessToken}`)
      .send({ refreshToken: phone.refreshToken });

    expect(res.status).toBe(200);
    expect(denied).toHaveLength(1);
    expect(
      (await request(http).post('/v1/auth/refresh').send({ refreshToken: phone.refreshToken }))
        .status,
    ).toBe(401);
    expect(
      (await request(http).post('/v1/auth/refresh').send({ refreshToken: tablet.refreshToken }))
        .status,
    ).toBe(200);
  });

  it("cannot delete another user's tokens", async () => {
    const victim = sessionOf((await login(CHANGE.email, NEW_PASSWORD)).body);
    const attacker = sessionOf((await login(LOGOUT.email)).body);

    await request(http)
      .post('/v1/auth/logout')
      .set('Authorization', `Bearer ${attacker.accessToken}`)
      .send({ refreshToken: victim.refreshToken });

    expect(
      (await request(http).post('/v1/auth/refresh').send({ refreshToken: victim.refreshToken }))
        .status,
    ).toBe(200);
  });

  it('clears the web cookie', async () => {
    const token = sessionOf((await login(LOGOUT.email)).body).accessToken;

    const res = await request(http)
      .post('/v1/auth/logout')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Requested-With', 'XMLHttpRequest')
      .send({});

    expect(res.status).toBe(200);
    const cookies = res.headers['set-cookie'] as unknown as string[];
    expect(cookies.find((c) => c.startsWith(`${REFRESH_COOKIE_NAME}=;`))).toBeDefined();
  });
});
