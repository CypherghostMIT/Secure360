import { generateSync } from 'otplib';
import { AppError } from '../../../src/http/app-error';
import { type RequestMeta, TwoFactorService } from '../../../src/modules/auth';
import type { LoginUserRecord } from '../../../src/modules/auth/auth.repository';
import type { TwoFactorRepository } from '../../../src/modules/auth/two-factor.repository';
import type { AuditEvent } from '../../../src/platform/audit';
import { MemoryRateLimitStore } from '../../../src/platform/cache/memory-store';
import { RateLimiter } from '../../../src/platform/cache/rate-limiter';
import { aadFor, decrypt, hashPassword } from '../../../src/platform/crypto';
import type { TenantContext } from '../../../src/platform/db/tenant';
import { captureLogger } from '../../helpers/log-capture';
import { testKeyring } from '../../helpers/keys';

const PASSWORD = 'Correct-Horse-9';
const tenant: TenantContext = {
  orgId: '10000000-0000-4000-8000-00000000000a',
  userId: '20000000-0000-4000-8000-0000000000a1',
  role: 'USER',
};
const meta: RequestMeta = { requestId: '50000000-0000-4000-8000-000000000003' };
const codeOf = (e: unknown) => (e instanceof AppError ? e.code : e);

let passwordHash: string;
beforeAll(async () => {
  passwordHash = await hashPassword(PASSWORD);
});

function setup() {
  const nowMs = Date.UTC(2026, 11, 4, 12, 0, 10);
  const dataKeyring = testKeyring();
  const user: { -readonly [K in keyof LoginUserRecord]: LoginUserRecord[K] } = {
    id: tenant.userId,
    organizationId: tenant.orgId,
    role: 'USER',
    passwordHash,
    totpSecretEnc: null,
    totpLastStep: null,
    is2faEnabled: false,
    mustChangePassword: false,
    isActive: true,
    sessionVersion: 1,
    isOrganizationActive: true,
  };
  const repo: TwoFactorRepository = {
    findEmail: () => Promise.resolve('a.user1@org-a.test'),
    storeSecret: (_t, enc) => ((user.totpSecretEnc = enc), Promise.resolve(true)),
    enable: (_t, step) => {
      user.is2faEnabled = true;
      user.totpLastStep = step;
      return Promise.resolve(true);
    },
    disable: () => (
      (user.is2faEnabled = false),
      (user.totpSecretEnc = null),
      Promise.resolve(true)
    ),
  };
  const audits: AuditEvent[] = [];
  const service = new TwoFactorService({
    repo,
    credentials: { findUserById: () => Promise.resolve(user) },
    limiter: new RateLimiter({
      fallback: new MemoryRateLimitStore(),
      logger: captureLogger().logger,
      now: () => nowMs,
    }),
    dataKeyring,
    audit: (_actor, event) => audits.push(event),
    now: () => nowMs,
  });
  const codeFor = (secret: string) => generateSync({ secret, epoch: Math.floor(nowMs / 1000) });
  return { service, user, audits, dataKeyring, codeFor };
}

describe('TwoFactorService (task 15)', () => {
  it('setup stores the secret encrypted for this user only, and returns it once with its otpauth URI', async () => {
    const { service, user, dataKeyring } = setup();

    const result = await service.setup(tenant, meta);

    expect(result.otpauthUri).toMatch(/^otpauth:\/\/totp\/Secure360:a\.user1%40org-a\.test\?/);
    expect(result.otpauthUri).toContain(`secret=${result.secret}`);
    expect(Buffer.from(user.totpSecretEnc ?? []).toString('utf8')).not.toContain(result.secret);
    const aad = aadFor('users.totp_secret', tenant.userId);
    expect(decrypt(dataKeyring, user.totpSecretEnc ?? new Uint8Array(), aad).toString()).toBe(
      result.secret,
    );
    expect(user.is2faEnabled).toBe(false);
  });

  it('enable accepts a code from the scanned secret, refuses a wrong one, and locks after 5 failures', async () => {
    const { service, user, audits, codeFor } = setup();
    const { secret } = await service.setup(tenant, meta);

    for (let i = 0; i < 5; i += 1) {
      await expect(service.enable(tenant, '000000', meta).catch(codeOf)).resolves.toBe(
        'UNAUTHENTICATED',
      );
    }
    await expect(service.enable(tenant, codeFor(secret), meta).catch(codeOf)).resolves.toBe(
      'RATE_LIMITED',
    );
    expect(user.is2faEnabled).toBe(false);
    expect(audits.filter((a) => a.action === 'auth.totp_enable.failure')).toHaveLength(5);
  });

  it('enables 2FA, then refuses a second setup or enable with CONFLICT', async () => {
    const { service, user, codeFor } = setup();
    const { secret } = await service.setup(tenant, meta);

    await service.enable(tenant, codeFor(secret), meta);

    expect(user.is2faEnabled).toBe(true);
    await expect(service.setup(tenant, meta).catch(codeOf)).resolves.toBe('CONFLICT');
    await expect(service.enable(tenant, codeFor(secret), meta).catch(codeOf)).resolves.toBe(
      'CONFLICT',
    );
  });

  it('refuses enable before any setup', async () => {
    const { service } = setup();

    await expect(service.enable(tenant, '123456', meta).catch(codeOf)).resolves.toBe('CONFLICT');
  });

  it('disable needs the current password and erases the secret', async () => {
    const { service, user, audits, codeFor } = setup();
    await service.enable(tenant, codeFor((await service.setup(tenant, meta)).secret), meta);

    await expect(service.disable(tenant, 'Wrong-pass-1', meta).catch(codeOf)).resolves.toBe(
      'UNAUTHENTICATED',
    );
    expect(user.is2faEnabled).toBe(true);
    await service.disable(tenant, PASSWORD, meta);

    expect(user).toMatchObject({ is2faEnabled: false, totpSecretEnc: null });
    expect(audits.map((a) => a.action)).toContain('auth.totp_disable.success');
    await expect(service.disable(tenant, PASSWORD, meta).catch(codeOf)).resolves.toBe('CONFLICT');
  });

  it('ends the request when the account was deactivated after the token was issued', async () => {
    const { service, user } = setup();
    user.isActive = false;

    await expect(service.setup(tenant, meta).catch(codeOf)).resolves.toBe('UNAUTHENTICATED');
  });
});
