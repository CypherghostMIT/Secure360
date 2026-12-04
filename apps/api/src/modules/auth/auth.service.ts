import type { KeyObject } from 'node:crypto';
import type { LoginInput } from '@secure360/shared';
import { rateLimited, unauthenticated } from '../../http/app-error';
import type { AuditRecorder } from '../../platform/audit';
import {
  ACCESS_TOKEN_TTL_SECONDS,
  type AccessTokenClaims,
  type SessionRecord,
  type SessionVersionCache,
  signAccessToken,
  signMfaToken,
  TokenError,
  verifyMfaToken,
  verifyTotpCode,
} from '../../platform/auth';
import { hashEmailKey, RATE_LIMIT_POLICIES } from '../../platform/cache/rate-limit-policies';
import type { RateLimiter } from '../../platform/cache/rate-limiter';
import type { RateLimitDecision } from '../../platform/cache/sliding-window';
import {
  aadFor,
  decrypt,
  generateOpaqueToken,
  hashToken,
  type Keyring,
  newId,
  verifyPassword,
} from '../../platform/crypto';
import type { TenantContext } from '../../platform/db/tenant';
import type { AuthRepository, LoginUserRecord } from './auth.repository';

export interface AuthServiceDeps {
  readonly repo: AuthRepository;
  readonly limiter: RateLimiter;
  readonly jwtKeyring: Keyring;
  readonly dataKeyring: Keyring;
  readonly rateLimitHmacKey: KeyObject;
  readonly audit: AuditRecorder;
  readonly sessionVersionCache: SessionVersionCache;
  readonly now?: () => number;
}

/** Who is calling, from the request: for audit events only. */
export interface RequestMeta {
  readonly requestId: string;
  readonly ip?: string;
}

export interface IssuedSession {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly expiresIn: number;
  readonly mustChangePassword: boolean;
}

export type LoginResult =
  | { readonly kind: 'session'; readonly session: IssuedSession }
  | { readonly kind: 'mfa'; readonly mfaToken: string };

const { loginFailed, mfaFailed, mfaTokenUsed } = RATE_LIMIT_POLICIES;

// The failure that reaches the limit is still counted (allowed) and starts the 15-minute block: that is the moment
// the lock is applied and audited, once.
const isLockApplied = (decision: RateLimitDecision): boolean =>
  decision.allowed && decision.remaining === 0;

const tenantOf = (user: LoginUserRecord): TenantContext => ({
  orgId: user.organizationId,
  userId: user.id,
  role: user.role,
});

// A deactivated user or organisation gets the same answer as a wrong password: no hint that the account exists.
const canSignIn = (user: LoginUserRecord | undefined): user is LoginUserRecord =>
  user !== undefined && user.isActive && user.isOrganizationActive;

/** Login and 2FA verification (L2 §8.2, Figure F13). Plain data in and out; never imports Express. */
export class AuthService {
  private readonly now: () => number;

  constructor(private readonly deps: AuthServiceDeps) {
    this.now = deps.now ?? Date.now;
  }

  async login(input: LoginInput, meta: RequestMeta): Promise<LoginResult> {
    const { limiter, repo } = this.deps;
    const lockKey = hashEmailKey(input.email, this.deps.rateLimitHmacKey);
    // Peek before bcrypt: a locked account costs no hashing, and the answer is the same whether it exists or not.
    const lock = await limiter.peek(loginFailed, lockKey);
    if (!lock.allowed) throw rateLimited(lock.retryAfterMs / 1000);
    const user = await repo.findUserByEmail(input.email);
    // Runs even for an unknown e-mail (dummy hash), so timing does not reveal which accounts exist.
    const isPasswordValid = await verifyPassword(input.password, user?.passwordHash ?? null);
    if (!isPasswordValid || !canSignIn(user)) return this.failLogin(user, lockKey, meta);
    await limiter.reset(loginFailed, lockKey);
    if (user.is2faEnabled) {
      return {
        kind: 'mfa',
        mfaToken: signMfaToken(this.deps.jwtKeyring, user.id, this.now()).token,
      };
    }
    return { kind: 'session', session: await this.openSession(user, meta, 'auth.login.success') };
  }

  async verifyTwoFactor(mfaToken: string, code: string, meta: RequestMeta): Promise<IssuedSession> {
    const { limiter, repo } = this.deps;
    const { userId, jti } = this.readMfaSubject(mfaToken);
    const lock = await limiter.peek(mfaFailed, userId);
    if (!lock.allowed) throw rateLimited(lock.retryAfterMs / 1000);
    const user = await repo.findUserById(userId);
    if (!canSignIn(user) || !user.is2faEnabled || user.totpSecretEnc === null)
      throw unauthenticated();
    const step = verifyTotpCode(this.decryptTotpSecret(user.id, user.totpSecretEnc), code, {
      nowMs: this.now(),
      ...(user.totpLastStep !== null && { afterStep: user.totpLastStep }),
    });
    if (step === undefined) return this.failTwoFactor(user, meta);
    // One session per MFA token, whatever the code: a second use is refused before any write.
    if (!(await limiter.consume(mfaTokenUsed, jti)).allowed) throw unauthenticated();
    // The database has the last word on replay: two concurrent requests with one code cannot both pass.
    if (!(await repo.acceptTotpStep(user.id, step))) return this.failTwoFactor(user, meta);
    await limiter.reset(mfaFailed, user.id);
    return this.openSession(user, meta, 'auth.mfa.success');
  }

  /** authenticate's cache-miss loader (task 11): the caller's own row through RLS, written back to the cache. */
  readonly loadSessionVersion = async (claims: AccessTokenClaims): Promise<SessionRecord> => {
    const row = await this.deps.repo.findSessionRecord({
      orgId: claims.org,
      userId: claims.sub,
      role: claims.role,
    });
    if (row === undefined) return 'not_found';
    await this.deps.sessionVersionCache.write(claims.sub, row.sessionVersion);
    return row;
  };

  private record(user: LoginUserRecord, meta: RequestMeta, action: string): void {
    const actor = { tenant: tenantOf(user), requestId: meta.requestId };
    this.deps.audit(meta.ip === undefined ? actor : { ...actor, ip: meta.ip }, {
      action,
      entity: 'user',
      entityId: user.id,
    });
  }

  // Unknown e-mails count against their own key too, so the lock reveals nothing about which accounts exist.
  private async failLogin(
    user: LoginUserRecord | undefined,
    lockKey: string,
    meta: RequestMeta,
  ): Promise<never> {
    const decision = await this.deps.limiter.consume(loginFailed, lockKey);
    // An unknown e-mail has no user to attribute an audit row to (outbox_events needs app_user_id): logs only.
    if (user !== undefined) {
      this.record(user, meta, 'auth.login.failure');
      if (isLockApplied(decision)) this.record(user, meta, 'auth.login.locked');
    }
    throw unauthenticated();
  }

  private async failTwoFactor(user: LoginUserRecord, meta: RequestMeta): Promise<never> {
    const decision = await this.deps.limiter.consume(mfaFailed, user.id);
    this.record(user, meta, 'auth.mfa.failure');
    if (isLockApplied(decision)) this.record(user, meta, 'auth.mfa.locked');
    throw unauthenticated();
  }

  private readMfaSubject(mfaToken: string): { userId: string; jti: string } {
    try {
      const claims = verifyMfaToken(this.deps.jwtKeyring, mfaToken, this.now());
      return { userId: claims.sub, jti: claims.jti };
    } catch (error) {
      // Expired or not, an MFA token cannot be refreshed: the user signs in again.
      if (error instanceof TokenError) throw unauthenticated();
      throw error;
    }
  }

  private decryptTotpSecret(userId: string, secretEnc: Uint8Array): string {
    return decrypt(this.deps.dataKeyring, secretEnc, aadFor('users.totp_secret', userId)).toString(
      'utf8',
    );
  }

  /** A new session (new refresh family) for a user who just proved who they are; also used by change-password. */
  async openSession(
    user: LoginUserRecord,
    meta: RequestMeta,
    action: string,
  ): Promise<IssuedSession> {
    const { repo, jwtKeyring, sessionVersionCache } = this.deps;
    const refreshToken = generateOpaqueToken();
    await repo.createRefreshToken(tenantOf(user), {
      id: newId(),
      familyId: newId(),
      tokenHash: hashToken(refreshToken),
    });
    await repo.recordLogin(user.id);
    // Warms the cache authenticate reads; set-if-greater, so it can never lower a newer value.
    await sessionVersionCache.write(user.id, user.sessionVersion);
    const subject = {
      userId: user.id,
      orgId: user.organizationId,
      role: user.role,
      sessionVersion: user.sessionVersion,
    };
    const accessToken = signAccessToken(jwtKeyring, subject, this.now());
    this.record(user, meta, action);
    return {
      accessToken,
      refreshToken,
      expiresIn: ACCESS_TOKEN_TTL_SECONDS,
      mustChangePassword: user.mustChangePassword,
    };
  }
}
