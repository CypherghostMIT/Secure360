import { generateSecret, generateSync } from 'otplib';
import request from 'supertest';
import {
  ErrorResponseSchema,
  MfaChallengeResponseSchema,
  SessionResponseSchema,
  successResponse,
} from '@secure360/shared';
import { createApp } from '../../src/app';
import { createAuthModule } from '../../src/modules/auth';
import { createAuditRecorder } from '../../src/platform/audit';
import { verifyAccessToken } from '../../src/platform/auth';
import { MemoryRateLimitStore } from '../../src/platform/cache/memory-store';
import { RateLimiter } from '../../src/platform/cache/rate-limiter';
import { aadFor, encrypt, hashPassword, hashToken } from '../../src/platform/crypto';
import type { DbClient } from '../../src/platform/db/prisma-client';
import { createTenantRunner } from '../../src/platform/db/tenant';
import { captureLogger } from '../helpers/log-capture';
import { jwtKeyring as buildJwtKeyring, randomKey, testKeyring } from '../helpers/keys';
import { connectAs } from './helpers/db';

// A dedicated organisation, created and removed by this suite, so the shared seed keeps its session versions.
const ORG_L = '10000000-0000-4000-8000-00000000000c';
const PLAIN = { id: '20000000-0000-4000-8000-0000000000c1', email: 'plain@org-l.test' };
const TWO_FA = { id: '20000000-0000-4000-8000-0000000000c2', email: 'twofa@org-l.test' };
const INACTIVE = { id: '20000000-0000-4000-8000-0000000000c3', email: 'gone@org-l.test' };
const PASSWORD = 'Correct-Horse-9';

const jwtKeyring = buildJwtKeyring(new Map([[1, randomKey()]]), 1);
const dataKeyring = testKeyring();
const totpSecret = generateSecret();

let superuser: DbClient;
let app: DbClient;
let http: ReturnType<typeof createApp>;

async function createUsers(): Promise<void> {
  const passwordHash = await hashPassword(PASSWORD);
  await superuser.organization.create({
    data: {
      id: ORG_L,
      name: 'Organisation L',
      type: 'COMPANY',
      sector: 'Test',
      city: 'Yaoundé',
      contactEmail: 'contact@org-l.test',
      subscriptionPlan: 'STANDARD',
    },
  });
  await superuser.user.createMany({
    data: [PLAIN, TWO_FA, INACTIVE].map((u) => ({
      ...u,
      organizationId: ORG_L,
      role: 'USER' as const,
      firstName: 'Test',
      lastName: 'User',
      passwordHash,
    })),
  });
  const secretEnc = encrypt(
    dataKeyring,
    Buffer.from(totpSecret),
    aadFor('users.totp_secret', TWO_FA.id),
  );
  await superuser.$executeRaw`UPDATE public.users SET is_2fa_enabled = true, totp_secret_enc = ${secretEnc}
                               WHERE id = ${TWO_FA.id}::uuid`;
  // The users guard lets only an ADMIN deactivate an account, even for the superuser.
  await superuser.$transaction([
    superuser.$executeRaw`SELECT set_config('app.role', 'ADMIN', true)`,
    superuser.$executeRaw`UPDATE public.users SET is_active = false WHERE id = ${INACTIVE.id}::uuid`,
  ]);
}

beforeAll(async () => {
  superuser = connectAs('superuser');
  app = connectAs('app');
  await createUsers();
  const logger = captureLogger().logger;
  const runTenant = createTenantRunner(app);
  const auth = createAuthModule({
    repo: [app, runTenant],
    limiter: new RateLimiter({ fallback: new MemoryRateLimitStore(), logger }),
    jwtKeyring,
    dataKeyring,
    rateLimitHmacKey: randomKey(),
    audit: createAuditRecorder(runTenant, logger),
    sessionVersionCache: { write: () => Promise.resolve() },
    sessionState: { read: () => Promise.resolve('unavailable' as const) },
    denyList: { deny: () => Promise.resolve() },
    commonPasswords: { isCommon: () => false },
  });
  http = createApp({ trustProxy: 0 }, { logger, routers: auth.routers });
});

afterAll(async () => {
  const ids = [PLAIN.id, TWO_FA.id, INACTIVE.id];
  await superuser.$executeRaw`DELETE FROM public.refresh_tokens WHERE organization_id = ${ORG_L}::uuid`;
  await superuser.$executeRaw`DELETE FROM public.outbox_events WHERE organization_id = ${ORG_L}::uuid`;
  await superuser.user.deleteMany({ where: { id: { in: ids } } });
  await superuser.organization.delete({ where: { id: ORG_L } });
  await Promise.all([superuser.$disconnect(), app.$disconnect()]);
});

const login = (email: string, password = PASSWORD) =>
  request(http).post('/v1/auth/login').send({ email, password });
const sessionOf = (body: unknown) => successResponse(SessionResponseSchema).parse(body).data;
const errorCodeOf = (body: unknown) => ErrorResponseSchema.parse(body).error.code;
const totpCode = () => generateSync({ secret: totpSecret });
const currentStep = () => BigInt(Math.floor(Date.now() / 1000 / 30));

async function waitForAudit(action: string, userId: string) {
  for (let i = 0; i < 50; i += 1) {
    const found = await superuser.$queryRaw<{ n: bigint }[]>`
      SELECT count(*) AS n FROM public.outbox_events
       WHERE payload->>'action' = ${action} AND payload->>'userId' = ${userId}`;
    if ((found[0]?.n ?? 0n) > 0n) return true;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return false;
}

describe('POST /v1/auth/login (task 12)', () => {
  it('opens a session and stores only the hash of the refresh token, expiring in 7 days by the DB clock', async () => {
    const res = await login(PLAIN.email.toUpperCase());

    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    const session = sessionOf(res.body);
    expect(verifyAccessToken(jwtKeyring, session.accessToken)).toMatchObject({
      sub: PLAIN.id,
      org: ORG_L,
    });
    expect(session.mustChangePassword).toBe(true);
    const rows = await superuser.$queryRaw<{ ok: boolean }[]>`
      SELECT expires_at = created_at + interval '168 hours' AS ok FROM public.refresh_tokens
       WHERE token_hash = ${hashToken(session.refreshToken ?? '')}`;
    expect(rows).toEqual([{ ok: true }]);
    const user = await superuser.user.findUnique({
      where: { id: PLAIN.id },
      select: { lastLoginAt: true },
    });
    expect(user?.lastLoginAt).toBeInstanceOf(Date);
    expect(await waitForAudit('auth.login.success', PLAIN.id)).toBe(true);
  });

  it('answers a wrong password, an unknown e-mail and a deactivated user with the same 401', async () => {
    const responses = [
      await login(PLAIN.email, 'Wrong-pass-1'),
      await login('nobody@org-l.test'),
      await login(INACTIVE.email),
    ];

    for (const res of responses) {
      expect(res.status).toBe(401);
      expect(errorCodeOf(res.body)).toBe('UNAUTHENTICATED');
    }
    expect(await waitForAudit('auth.login.failure', PLAIN.id)).toBe(true);
  });

  it('rejects unknown fields (.strict) before any lookup', async () => {
    const res = await request(http)
      .post('/v1/auth/login')
      .send({ email: PLAIN.email, password: PASSWORD, role: 'ADMIN' });

    expect(res.status).toBe(400);
    expect(errorCodeOf(res.body)).toBe('VALIDATION_ERROR');
  });
});

describe('POST /v1/auth/verify-2fa (task 12)', () => {
  async function mfaToken(): Promise<string> {
    const res = await login(TWO_FA.email);
    expect(res.status).toBe(200);
    return successResponse(MfaChallengeResponseSchema).parse(res.body).data.mfaToken;
  }

  it('turns the MFA token and a valid code into a session, then refuses the replayed code', async () => {
    // The stored step is the one the code was made in, which may already be the previous step when checked.
    const stepBefore = currentStep();
    const code = totpCode();
    const codeSteps = [stepBefore, currentStep()];
    const res = await request(http)
      .post('/v1/auth/verify-2fa')
      .set('Authorization', `Bearer ${await mfaToken()}`)
      .send({ code });

    expect(res.status).toBe(200);
    expect(verifyAccessToken(jwtKeyring, sessionOf(res.body).accessToken).sub).toBe(TWO_FA.id);
    const user = await superuser.user.findUnique({
      where: { id: TWO_FA.id },
      select: { totpLastStep: true },
    });
    expect(codeSteps).toContain(user?.totpLastStep);

    const replay = await request(http)
      .post('/v1/auth/verify-2fa')
      .set('Authorization', `Bearer ${await mfaToken()}`)
      .send({ code });
    expect(replay.status).toBe(401);
  });

  it('refuses a request without the MFA token, and never takes it from the body', async () => {
    const res = await request(http)
      .post('/v1/auth/verify-2fa')
      .send({ code: totpCode(), mfaToken: await mfaToken() });

    expect(res.status).toBe(400);
    const noHeader = await request(http).post('/v1/auth/verify-2fa').send({ code: totpCode() });
    expect(noHeader.status).toBe(401);
  });
});

describe('auth_accept_totp_step and auth_record_login (SECURITY DEFINER)', () => {
  const accept = (userId: string, step: bigint) =>
    app.$queryRaw<
      { ok: boolean }[]
    >`SELECT public.auth_accept_totp_step(${userId}::uuid, ${step}) AS ok`.then(
      (rows) => rows[0]?.ok,
    );

  it('accepts only increasing steps, for active users', async () => {
    const base = BigInt(Math.floor(Date.now() / 1000 / 30)) + 1000n;

    expect(await accept(PLAIN.id, base)).toBe(true);
    expect(await accept(PLAIN.id, base)).toBe(false);
    expect(await accept(PLAIN.id, base - 1n)).toBe(false);
    expect(await accept(PLAIN.id, base + 1n)).toBe(true);
    expect(await accept(INACTIVE.id, base)).toBe(false);
    expect(await accept(PLAIN.id, 0n)).toBe(false);
  });

  it('finds a user by id with only the login fields', async () => {
    const rows = await app.$queryRaw<
      Record<string, unknown>[]
    >`SELECT * FROM public.auth_find_user_by_id(${PLAIN.id}::uuid)`;

    expect(rows).toHaveLength(1);
    expect(Object.keys(rows[0] ?? {})).not.toEqual(expect.arrayContaining(['email']));
    expect(Object.keys(rows[0] ?? {})).not.toContain('first_name');
  });
});
