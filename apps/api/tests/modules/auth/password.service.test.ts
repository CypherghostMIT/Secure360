import { AppError } from '../../../src/http/app-error';
import { PasswordService, type RequestMeta } from '../../../src/modules/auth';
import type { LoginUserRecord } from '../../../src/modules/auth/auth.repository';
import type { PasswordRepository } from '../../../src/modules/auth/password.repository';
import type { AuditEvent } from '../../../src/platform/audit';
import { loadCommonPasswords } from '../../../src/platform/auth';
import { MemoryRateLimitStore } from '../../../src/platform/cache/memory-store';
import { RateLimiter } from '../../../src/platform/cache/rate-limiter';
import { hashPassword, verifyPassword } from '../../../src/platform/crypto';
import { captureLogger } from '../../helpers/log-capture';
import { testKeyring } from '../../helpers/keys';

const PASSWORD = 'Correct-Horse-9';
const NEW_PASSWORD = 'Correct-Horse-10';
const EMAIL = 'a.user1@org-a.test';
const tenant = {
  orgId: '10000000-0000-4000-8000-00000000000a',
  userId: '20000000-0000-4000-8000-0000000000a1',
  role: 'USER' as const,
};
const meta: RequestMeta = { requestId: '50000000-0000-4000-8000-000000000004' };
const codeOf = (e: unknown) => (e instanceof AppError ? e.code : e);
const detailsOf = (e: unknown) => (e instanceof AppError ? e.details : e);

let passwordHash: string;
beforeAll(async () => {
  passwordHash = await hashPassword(PASSWORD);
});

function setup(overrides: Partial<LoginUserRecord> = {}) {
  const user: LoginUserRecord = {
    id: tenant.userId,
    organizationId: tenant.orgId,
    role: 'USER',
    passwordHash,
    totpSecretEnc: null,
    totpLastStep: null,
    is2faEnabled: false,
    mustChangePassword: true,
    isActive: true,
    sessionVersion: 2,
    isOrganizationActive: true,
    ...overrides,
  };
  const calls = { created: 0, changedHash: '', opened: [] as LoginUserRecord[] };
  const repo = {
    createResetToken: () => ((calls.created += 1), Promise.resolve()),
    changePassword: (_t: unknown, hash: string) => ((calls.changedHash = hash), Promise.resolve(3)),
  } as unknown as PasswordRepository;
  const audits: AuditEvent[] = [];
  const service = new PasswordService({
    repo,
    credentials: {
      findUserByEmail: (email) => Promise.resolve(email === EMAIL ? user : undefined),
      findUserById: () => Promise.resolve(user),
    },
    sessions: {
      openSession: (u) => (
        calls.opened.push(u),
        Promise.resolve({
          accessToken: 'a',
          refreshToken: 'r',
          expiresIn: 3600,
          mustChangePassword: false,
        })
      ),
    },
    limiter: new RateLimiter({
      fallback: new MemoryRateLimitStore(),
      logger: captureLogger().logger,
    }),
    dataKeyring: testKeyring(),
    audit: (_actor, event) => audits.push(event),
    sessionVersionCache: { write: () => Promise.resolve() },
    commonPasswords: loadCommonPasswords(),
  });
  return { service, calls, audits };
}

describe('PasswordService (task 14)', () => {
  it('forgot-password queues a link for an active account only, and nothing when throttled', async () => {
    const active = setup();
    await active.service.forgotPassword(EMAIL, false, meta);
    await active.service.forgotPassword('nobody@org-a.test', false, meta);
    await active.service.forgotPassword(EMAIL, true, meta);
    expect(active.calls.created).toBe(1);

    const inactive = setup({ isActive: false });
    await inactive.service.forgotPassword(EMAIL, false, meta);
    expect(inactive.calls.created).toBe(0);
  });

  it('change-password stores a bcrypt hash of the new password and opens a session at the new version', async () => {
    const { service, calls, audits } = setup();

    await service.changePassword(tenant, { current: PASSWORD, next: NEW_PASSWORD }, meta);

    expect(await verifyPassword(NEW_PASSWORD, calls.changedHash)).toBe(true);
    expect(calls.opened[0]).toMatchObject({ sessionVersion: 3, mustChangePassword: false });
    expect(audits).toEqual([]);
  });

  it('change-password refuses a common or unchanged new password with a field-level code', async () => {
    const { service } = setup();

    const common = await service
      .changePassword(tenant, { current: PASSWORD, next: 'Azerty2026!' }, meta)
      .catch(detailsOf);
    const reused = await service
      .changePassword(tenant, { current: PASSWORD, next: PASSWORD }, meta)
      .catch(detailsOf);

    expect(common).toEqual([{ path: 'body.newPassword', code: 'password_too_common' }]);
    expect(reused).toEqual([{ path: 'body.newPassword', code: 'password_reused' }]);
  });

  it('change-password locks after 5 wrong current passwords', async () => {
    const { service, audits } = setup();
    const attempt = (current: string) =>
      service.changePassword(tenant, { current, next: NEW_PASSWORD }, meta).catch(codeOf);

    for (let i = 0; i < 5; i += 1)
      await expect(attempt('Wrong-pass-1')).resolves.toBe('UNAUTHENTICATED');

    await expect(attempt(PASSWORD)).resolves.toBe('RATE_LIMITED');
    expect(audits.filter((a) => a.action === 'user.password_change.failure')).toHaveLength(5);
  });
});
