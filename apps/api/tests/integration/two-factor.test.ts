import { generateSync } from 'otplib';
import request from 'supertest';
import {
  ErrorResponseSchema,
  LoginResponseSchema,
  SessionResponseSchema,
  successResponse,
  TwoFactorSetupResponseSchema,
  TwoFactorStatusResponseSchema,
} from '@secure360/shared';
import { createApp } from '../../src/app';
import { createAuthModule } from '../../src/modules/auth';
import { createAuditRecorder } from '../../src/platform/audit';
import { MemoryRateLimitStore } from '../../src/platform/cache/memory-store';
import { RateLimiter } from '../../src/platform/cache/rate-limiter';
import { hashPassword } from '../../src/platform/crypto';
import type { DbClient } from '../../src/platform/db/prisma-client';
import { createTenantRunner } from '../../src/platform/db/tenant';
import { captureLogger } from '../helpers/log-capture';
import { jwtKeyring as buildJwtKeyring, randomKey, testKeyring } from '../helpers/keys';
import { connectAs, withTenant } from './helpers/db';

// A dedicated organisation: enrolment writes credential columns the shared seed must keep as they are.
const ORG_T = '10000000-0000-4000-8000-00000000000e';
const OWNER = { id: '20000000-0000-4000-8000-0000000000e1', email: 'owner@org-t.test' };
const OTHER = { id: '20000000-0000-4000-8000-0000000000e2', email: 'other@org-t.test' };
const PASSWORD = 'Correct-Horse-9';

let superuser: DbClient;
let app: DbClient;
let http: ReturnType<typeof createApp>;

beforeAll(async () => {
  superuser = connectAs('superuser');
  app = connectAs('app');
  await superuser.organization.create({
    data: {
      id: ORG_T,
      name: 'Organisation T',
      type: 'COMPANY',
      sector: 'Test',
      city: 'Bafoussam',
      contactEmail: 'contact@org-t.test',
      subscriptionPlan: 'STANDARD',
    },
  });
  const passwordHash = await hashPassword(PASSWORD);
  await superuser.user.createMany({
    data: [OWNER, OTHER].map((u) => ({
      ...u,
      organizationId: ORG_T,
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
    dataKeyring: testKeyring(),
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
  await superuser.$executeRaw`DELETE FROM public.refresh_tokens WHERE organization_id = ${ORG_T}::uuid`;
  await superuser.$executeRaw`DELETE FROM public.outbox_events WHERE organization_id = ${ORG_T}::uuid`;
  await superuser.user.deleteMany({ where: { organizationId: ORG_T } });
  await superuser.organization.delete({ where: { id: ORG_T } });
  await Promise.all([superuser.$disconnect(), app.$disconnect()]);
});

const errorCodeOf = (body: unknown) => ErrorResponseSchema.parse(body).error.code;
const login = (email: string) =>
  request(http).post('/v1/auth/login').send({ email, password: PASSWORD });

async function accessTokenOf(email: string): Promise<string> {
  return successResponse(SessionResponseSchema).parse((await login(email)).body).data.accessToken;
}

const post = (path: string, token: string, body?: object) => {
  const req = request(http).post(path).set('Authorization', `Bearer ${token}`);
  return body === undefined ? req : req.send(body);
};

describe('2FA enrolment (task 15)', () => {
  it('setup → enable → login asks for 2FA → disable with the password → login opens a session again', async () => {
    const token = await accessTokenOf(OWNER.email);

    const setupRes = await post('/v1/users/me/2fa/setup', token);
    expect(setupRes.status).toBe(200);
    expect(setupRes.headers['cache-control']).toBe('no-store');
    const { secret } = successResponse(TwoFactorSetupResponseSchema).parse(setupRes.body).data;
    const stored = await superuser.user.findUniqueOrThrow({
      where: { id: OWNER.id },
      select: { totpSecretEnc: true, is2faEnabled: true },
    });
    expect(stored.is2faEnabled).toBe(false);
    expect(Buffer.from(stored.totpSecretEnc ?? []).includes(secret)).toBe(false);

    expect((await post('/v1/users/me/enable-2fa', token, { code: '000000' })).status).toBe(401);
    const enabled = await post('/v1/users/me/enable-2fa', token, {
      code: generateSync({ secret }),
    });
    expect(enabled.status).toBe(200);
    expect(successResponse(TwoFactorStatusResponseSchema).parse(enabled.body).data).toEqual({
      is2faEnabled: true,
    });
    const challenge = successResponse(LoginResponseSchema).parse((await login(OWNER.email)).body);
    expect(challenge.data).toHaveProperty('mfaRequired', true);
    expect((await post('/v1/users/me/2fa/setup', token)).status).toBe(409);

    const wrong = await post('/v1/users/me/disable-2fa', token, { password: 'Wrong-pass-1' });
    expect(errorCodeOf(wrong.body)).toBe('UNAUTHENTICATED');
    const disabled = await post('/v1/users/me/disable-2fa', token, { password: PASSWORD });
    expect(disabled.status).toBe(200);
    const after = await superuser.user.findUniqueOrThrow({
      where: { id: OWNER.id },
      select: { totpSecretEnc: true, is2faEnabled: true, totpLastStep: true },
    });
    expect(after).toMatchObject({ is2faEnabled: false, totpSecretEnc: null });
    expect(after.totpLastStep).not.toBeNull();
    const relogin = successResponse(LoginResponseSchema).parse((await login(OWNER.email)).body);
    expect(relogin.data).toHaveProperty('accessToken');
  });

  it('refuses every route without an access token, and unknown body fields', async () => {
    expect((await request(http).post('/v1/users/me/2fa/setup')).status).toBe(401);
    expect(
      (await request(http).post('/v1/users/me/enable-2fa').send({ code: '123456' })).status,
    ).toBe(401);
    const token = await accessTokenOf(OTHER.email);
    const extra = await post('/v1/users/me/disable-2fa', token, {
      password: PASSWORD,
      userId: OWNER.id,
    });
    expect(extra.status).toBe(400);
    expect((await post('/v1/users/me/2fa/setup', token, { userId: OWNER.id })).status).toBe(400);
  });
});

describe('2FA definer functions act on the caller only', () => {
  it("cannot store a secret, enable or disable 2FA on another user's account", async () => {
    const ctx = { orgId: ORG_T, userId: OTHER.id, role: 'USER' as const };

    const results = await withTenant(
      app,
      ctx,
      (tx) =>
        tx.$queryRaw<{ stored: boolean; enabled: boolean; disabled: boolean }[]>`
        SELECT public.auth_store_totp_secret(${OWNER.id}::uuid, ${Buffer.from('x')}) AS stored,
               public.auth_enable_totp(${OWNER.id}::uuid, 99999999) AS enabled,
               public.auth_disable_totp(${OWNER.id}::uuid) AS disabled`,
    );

    expect(results).toEqual([{ stored: false, enabled: false, disabled: false }]);
  });

  it('does nothing without a tenant context', async () => {
    const rows = await app.$queryRaw<{ stored: boolean }[]>`
      SELECT public.auth_store_totp_secret(${OTHER.id}::uuid, ${Buffer.from('x')}) AS stored`;

    expect(rows).toEqual([{ stored: false }]);
  });
});
