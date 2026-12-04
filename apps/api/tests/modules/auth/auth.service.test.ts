import { generateSecret, generateSync } from 'otplib';
import { AppError } from '../../../src/http/app-error';
import { AuthService, type RequestMeta } from '../../../src/modules/auth';
import type { AuthRepository, LoginUserRecord } from '../../../src/modules/auth/auth.repository';
import type { AuditActor, AuditEvent } from '../../../src/platform/audit';
import { signAccessToken, signMfaToken, verifyAccessToken } from '../../../src/platform/auth';
import { MemoryRateLimitStore } from '../../../src/platform/cache/memory-store';
import { RateLimiter } from '../../../src/platform/cache/rate-limiter';
import { aadFor, encrypt, hashPassword, hashToken } from '../../../src/platform/crypto';
import { captureLogger } from '../../helpers/log-capture';
import { jwtKeyring as buildJwtKeyring, randomKey, testKeyring } from '../../helpers/keys';

const PASSWORD = 'Correct-Horse-9';
const EMAIL = 'a.user1@org-a.test';
const USER_ID = '20000000-0000-4000-8000-0000000000a1';
const ORG_ID = '10000000-0000-4000-8000-00000000000a';
const meta: RequestMeta = { requestId: '50000000-0000-4000-8000-000000000001', ip: '203.0.113.7' };

let passwordHash: string;
beforeAll(async () => {
  passwordHash = await hashPassword(PASSWORD);
});

const codeOf = (e: unknown) => (e instanceof AppError ? e.code : e);

function setup(overrides: Partial<LoginUserRecord> = {}) {
  let nowMs = Date.UTC(2026, 11, 4, 12, 0, 10);
  const jwtKeyring = buildJwtKeyring(new Map([[1, randomKey()]]), 1);
  const dataKeyring = testKeyring();
  const totpSecret = generateSecret();
  // Mutable copy: a test changes the account between two calls, as an ADMIN would.
  const user: { -readonly [K in keyof LoginUserRecord]: LoginUserRecord[K] } = {
    id: USER_ID,
    organizationId: ORG_ID,
    role: 'USER',
    passwordHash,
    totpSecretEnc: null,
    totpLastStep: null,
    is2faEnabled: false,
    mustChangePassword: false,
    isActive: true,
    sessionVersion: 4,
    isOrganizationActive: true,
    ...overrides,
  };
  if (user.is2faEnabled && overrides.totpSecretEnc === undefined) {
    user.totpSecretEnc = encrypt(
      dataKeyring,
      Buffer.from(totpSecret),
      aadFor('users.totp_secret', USER_ID),
    );
  }
  const state = { lastStep: user.totpLastStep, refreshHashes: [] as Buffer[], logins: 0 };
  const repo = {
    findUserByEmail: (email: string) => Promise.resolve(email === EMAIL ? user : undefined),
    findUserById: (id: string) => Promise.resolve(id === USER_ID ? user : undefined),
    acceptTotpStep: (_id: string, step: number) => {
      const isAccepted = state.lastStep === null || step > state.lastStep;
      if (isAccepted) state.lastStep = step;
      return Promise.resolve(isAccepted);
    },
    recordLogin: () => ((state.logins += 1), Promise.resolve()),
    createRefreshToken: (_t: unknown, token: { tokenHash: Uint8Array }) => {
      state.refreshHashes.push(Buffer.from(token.tokenHash));
      return Promise.resolve(new Date(nowMs + 7 * 86_400_000));
    },
    findSessionRecord: () => Promise.resolve({ sessionVersion: 5, isActive: true }),
  } as unknown as AuthRepository;
  const audits: { actor: AuditActor; event: AuditEvent }[] = [];
  const cacheWrites: [string, number][] = [];
  const service = new AuthService({
    repo,
    limiter: new RateLimiter({
      fallback: new MemoryRateLimitStore(),
      logger: captureLogger().logger,
      now: () => nowMs,
    }),
    jwtKeyring,
    dataKeyring,
    rateLimitHmacKey: randomKey(),
    audit: (actor, event) => audits.push({ actor, event }),
    sessionVersionCache: { write: (id, sv) => (cacheWrites.push([id, sv]), Promise.resolve()) },
    now: () => nowMs,
  });
  const code = () => generateSync({ secret: totpSecret, epoch: Math.floor(nowMs / 1000) });
  const advance = (ms: number) => (nowMs += ms);
  const actions = () => audits.map((a) => a.event.action);
  return {
    service,
    user,
    state,
    audits,
    actions,
    cacheWrites,
    jwtKeyring,
    code,
    advance,
    now: () => nowMs,
  };
}

async function failure(promise: Promise<unknown>) {
  try {
    await promise;
  } catch (error) {
    return codeOf(error);
  }
  throw new Error('expected a failure');
}

describe('AuthService.login', () => {
  it('opens a session without 2FA: access token, stored refresh hash, last login, cache, audit', async () => {
    const t = setup();

    const result = await t.service.login({ email: EMAIL, password: PASSWORD }, meta);

    if (result.kind !== 'session') throw new Error('expected a session');
    const claims = verifyAccessToken(t.jwtKeyring, result.session.accessToken, t.now());
    expect(claims).toMatchObject({ sub: USER_ID, org: ORG_ID, role: 'USER', sv: 4 });
    expect(result.session.expiresIn).toBe(3600);
    expect(t.state.refreshHashes).toEqual([hashToken(result.session.refreshToken)]);
    expect(t.state.logins).toBe(1);
    expect(t.cacheWrites).toEqual([[USER_ID, 4]]);
    expect(t.actions()).toEqual(['auth.login.success']);
    expect(t.audits[0]?.actor).toEqual({
      tenant: { orgId: ORG_ID, userId: USER_ID, role: 'USER' },
      requestId: meta.requestId,
      ip: meta.ip,
    });
  });

  it('passes mustChangePassword to the client (first login)', async () => {
    const t = setup({ mustChangePassword: true });

    const result = await t.service.login({ email: EMAIL, password: PASSWORD }, meta);

    expect(result.kind === 'session' && result.session.mustChangePassword).toBe(true);
  });

  it('answers a wrong password and an unknown e-mail the same way', async () => {
    const t = setup();

    expect(await failure(t.service.login({ email: EMAIL, password: 'Wrong-pass-1' }, meta))).toBe(
      'UNAUTHENTICATED',
    );
    expect(
      await failure(t.service.login({ email: 'nobody@org-a.test', password: PASSWORD }, meta)),
    ).toBe('UNAUTHENTICATED');
    // Only the known account gets an audit row; nothing is attributed to an unknown e-mail.
    expect(t.actions()).toEqual(['auth.login.failure']);
  });

  it.each([
    ['a deactivated user', { isActive: false }],
    ['a deactivated organisation', { isOrganizationActive: false }],
  ])('refuses %s even with the right password, without saying why', async (_label, overrides) => {
    const t = setup(overrides);

    expect(await failure(t.service.login({ email: EMAIL, password: PASSWORD }, meta))).toBe(
      'UNAUTHENTICATED',
    );
    expect(t.state.refreshHashes).toHaveLength(0);
  });

  it('locks the account for 15 minutes after 5 failures, even for the right password (L2 Table 5)', async () => {
    const t = setup();
    for (let i = 0; i < 5; i += 1) {
      await failure(t.service.login({ email: EMAIL, password: 'Wrong-pass-1' }, meta));
    }

    expect(await failure(t.service.login({ email: EMAIL, password: PASSWORD }, meta))).toBe(
      'RATE_LIMITED',
    );
    expect(t.actions()).toContain('auth.login.locked');
    t.advance(15 * 60 * 1000 + 1000);
    expect((await t.service.login({ email: EMAIL, password: PASSWORD }, meta)).kind).toBe(
      'session',
    );
  });

  it('locks an unknown e-mail the same way, so the lock reveals nothing', async () => {
    const t = setup();
    for (let i = 0; i < 5; i += 1) {
      await failure(t.service.login({ email: 'nobody@org-a.test', password: 'x' }, meta));
    }

    expect(
      await failure(t.service.login({ email: 'nobody@org-a.test', password: 'x' }, meta)),
    ).toBe('RATE_LIMITED');
  });

  it('resets the failure count after a successful login', async () => {
    const t = setup();
    for (let i = 0; i < 4; i += 1)
      await failure(t.service.login({ email: EMAIL, password: 'bad' }, meta));
    await t.service.login({ email: EMAIL, password: PASSWORD }, meta);
    for (let i = 0; i < 4; i += 1)
      await failure(t.service.login({ email: EMAIL, password: 'bad' }, meta));

    expect((await t.service.login({ email: EMAIL, password: PASSWORD }, meta)).kind).toBe(
      'session',
    );
  });

  it('returns only an MFA token when 2FA is enabled: no session, no refresh token', async () => {
    const t = setup({ is2faEnabled: true });

    const result = await t.service.login({ email: EMAIL, password: PASSWORD }, meta);

    expect(result.kind).toBe('mfa');
    expect(t.state.refreshHashes).toHaveLength(0);
    expect(t.state.logins).toBe(0);
  });
});

describe('AuthService.verifyTwoFactor', () => {
  async function mfaTokenOf(t: ReturnType<typeof setup>) {
    const result = await t.service.login({ email: EMAIL, password: PASSWORD }, meta);
    if (result.kind !== 'mfa') throw new Error('expected an MFA challenge');
    return result.mfaToken;
  }

  it('opens a session with a valid code', async () => {
    const t = setup({ is2faEnabled: true });
    const session = await t.service.verifyTwoFactor(await mfaTokenOf(t), t.code(), meta);

    expect(verifyAccessToken(t.jwtKeyring, session.accessToken, t.now()).sub).toBe(USER_ID);
    expect(t.actions()).toEqual(['auth.mfa.success']);
  });

  it('accepts an MFA token once only', async () => {
    const t = setup({ is2faEnabled: true });
    const token = await mfaTokenOf(t);
    await t.service.verifyTwoFactor(token, t.code(), meta);
    t.advance(30_000);

    expect(await failure(t.service.verifyTwoFactor(token, t.code(), meta))).toBe('UNAUTHENTICATED');
  });

  it('refuses a replayed code, even with a new MFA token', async () => {
    const t = setup({ is2faEnabled: true });
    const code = t.code();
    await t.service.verifyTwoFactor(await mfaTokenOf(t), code, meta);

    expect(await failure(t.service.verifyTwoFactor(await mfaTokenOf(t), code, meta))).toBe(
      'UNAUTHENTICATED',
    );
  });

  it('locks 2FA per account after 5 wrong codes, across MFA tokens', async () => {
    const t = setup({ is2faEnabled: true });
    for (let i = 0; i < 5; i += 1) {
      await failure(t.service.verifyTwoFactor(await mfaTokenOf(t), '000000', meta));
    }

    expect(await failure(t.service.verifyTwoFactor(await mfaTokenOf(t), t.code(), meta))).toBe(
      'RATE_LIMITED',
    );
    expect(t.actions().filter((a) => a === 'auth.mfa.failure')).toHaveLength(5);
    expect(t.actions()).toContain('auth.mfa.locked');
  });

  it('refuses an access token, an expired MFA token and garbage', async () => {
    const t = setup({ is2faEnabled: true });
    const access = signAccessToken(
      t.jwtKeyring,
      { userId: USER_ID, orgId: ORG_ID, role: 'USER', sessionVersion: 4 },
      t.now(),
    );
    const expired = signMfaToken(t.jwtKeyring, USER_ID, t.now()).token;
    t.advance(5 * 60 * 1000 + 10_000);

    for (const token of [access, expired, 'not.a.token']) {
      expect(await failure(t.service.verifyTwoFactor(token, t.code(), meta))).toBe(
        'UNAUTHENTICATED',
      );
    }
  });

  it('refuses a user whose 2FA was disabled after the MFA token was issued', async () => {
    const t = setup({ is2faEnabled: true });
    const token = await mfaTokenOf(t);
    t.user.is2faEnabled = false;

    expect(await failure(t.service.verifyTwoFactor(token, t.code(), meta))).toBe('UNAUTHENTICATED');
  });
});

describe('AuthService.loadSessionVersion', () => {
  it('reads the row and writes the cache back', async () => {
    const t = setup();
    const claims = verifyAccessToken(
      t.jwtKeyring,
      signAccessToken(
        t.jwtKeyring,
        { userId: USER_ID, orgId: ORG_ID, role: 'USER', sessionVersion: 4 },
        t.now(),
      ),
      t.now(),
    );

    expect(await t.service.loadSessionVersion(claims)).toEqual({
      sessionVersion: 5,
      isActive: true,
    });
    expect(t.cacheWrites).toEqual([[USER_ID, 5]]);
  });
});
