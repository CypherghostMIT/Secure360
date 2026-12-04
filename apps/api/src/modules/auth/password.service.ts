import { rateLimited, unauthenticated, validationError } from '../../http/app-error';
import type { AuditActor, AuditRecorder } from '../../platform/audit';
import type { CommonPasswordList, SessionVersionCache } from '../../platform/auth';
import { RATE_LIMIT_POLICIES } from '../../platform/cache/rate-limit-policies';
import type { RateLimiter } from '../../platform/cache/rate-limiter';
import {
  aadFor,
  encrypt,
  generateOpaqueToken,
  hashPassword,
  hashToken,
  type Keyring,
  newId,
  verifyPassword,
} from '../../platform/crypto';
import type { TenantContext } from '../../platform/db/tenant';
import type { AuthRepository, LoginUserRecord } from './auth.repository';
import type { AuthService, IssuedSession, RequestMeta } from './auth.service';
import type { PasswordRepository } from './password.repository';

export interface PasswordServiceDeps {
  readonly repo: PasswordRepository;
  readonly credentials: Pick<AuthRepository, 'findUserByEmail' | 'findUserById'>;
  readonly sessions: Pick<AuthService, 'openSession'>;
  readonly limiter: RateLimiter;
  readonly dataKeyring: Keyring;
  readonly audit: AuditRecorder;
  readonly sessionVersionCache: SessionVersionCache;
  readonly commonPasswords: CommonPasswordList;
}

const { passwordConfirmFailed } = RATE_LIMIT_POLICIES;
/** The worker decrypts the link token with the same data key and this label. */
export const RESET_TOKEN_AAD = 'outbox_events.reset_token';

const canSignIn = (user: LoginUserRecord | undefined): user is LoginUserRecord =>
  user !== undefined && user.isActive && user.isOrganizationActive;

const actorOf = (tenant: TenantContext, meta: RequestMeta): AuditActor => ({
  tenant,
  requestId: meta.requestId,
  ...(meta.ip !== undefined && { ip: meta.ip }),
});

/** forgot-password, reset-password and change-password (L2 §8.2, Table 6). Never imports Express. */
export class PasswordService {
  constructor(private readonly deps: PasswordServiceDeps) {}

  /**
   * Same answer whatever happens (L2 Table 5), so it says nothing about which e-mails have an account. A throttled
   * request (3 per hour per e-mail) is answered the same and sends nothing.
   */
  async forgotPassword(email: string, isThrottled: boolean, meta: RequestMeta): Promise<void> {
    if (isThrottled) return;
    const user = await this.deps.credentials.findUserByEmail(email);
    if (!canSignIn(user)) return;
    const token = generateOpaqueToken();
    await this.deps.repo.createResetToken(
      actorOf({ orgId: user.organizationId, userId: user.id, role: user.role }, meta),
      {
        id: newId(),
        tokenHash: hashToken(token),
        tokenEnc: encrypt(
          this.deps.dataKeyring,
          Buffer.from(token),
          aadFor(RESET_TOKEN_AAD, user.id),
        ),
      },
    );
  }

  /** Sets a new password from a reset link; every session of the user ends (refresh tokens and session version). */
  async resetPassword(token: string, newPassword: string, meta: RequestMeta): Promise<void> {
    const tokenHash = hashToken(token);
    const state = await this.deps.repo.findResetToken(tokenHash);
    if (state === undefined || !state.isUsable) throw unauthenticated();
    const user = await this.deps.credentials.findUserById(state.userId);
    if (!canSignIn(user)) throw unauthenticated();
    const passwordHash = await this.hashNewPassword(newPassword, user.passwordHash);
    // Rechecked under the row lock: two requests with one link cannot both set a password.
    const owner = await this.deps.repo.resetPassword(tokenHash, passwordHash);
    if (owner === undefined) throw unauthenticated();
    await this.deps.sessionVersionCache.write(owner.userId, owner.sessionVersion);
    const tenant = { orgId: owner.organizationId, userId: owner.userId, role: owner.role };
    this.deps.audit(actorOf(tenant, meta), {
      action: 'user.password_reset.success',
      entity: 'user',
      entityId: owner.userId,
    });
  }

  /**
   * The signed-in user's change (also the first-login change). Every other session ends; the caller gets a fresh one,
   * so the user is not sent back to the login screen right after choosing a password.
   */
  async changePassword(
    tenant: TenantContext,
    passwords: { readonly current: string; readonly next: string },
    meta: RequestMeta,
  ): Promise<IssuedSession> {
    const { limiter, credentials, repo } = this.deps;
    const lock = await limiter.peek(passwordConfirmFailed, tenant.userId);
    if (!lock.allowed) throw rateLimited(lock.retryAfterMs / 1000);
    const user = await credentials.findUserById(tenant.userId);
    if (!canSignIn(user)) throw unauthenticated();
    if (!(await verifyPassword(passwords.current, user.passwordHash))) {
      await limiter.consume(passwordConfirmFailed, tenant.userId);
      this.deps.audit(actorOf(tenant, meta), {
        action: 'user.password_change.failure',
        entity: 'user',
        entityId: user.id,
      });
      throw unauthenticated();
    }
    const passwordHash = await this.hashNewPassword(passwords.next, user.passwordHash);
    const sessionVersion = await repo.changePassword(tenant, passwordHash);
    if (sessionVersion === undefined) throw unauthenticated();
    await limiter.reset(passwordConfirmFailed, tenant.userId);
    const updated = { ...user, sessionVersion, mustChangePassword: false };
    return this.deps.sessions.openSession(updated, meta, 'user.password_change.success');
  }

  // The policy itself is the shared PasswordSchema; these two checks need the list and the stored hash.
  private async hashNewPassword(password: string, currentHash: string): Promise<string> {
    if (this.deps.commonPasswords.isCommon(password)) {
      throw validationError([{ path: 'body.newPassword', code: 'password_too_common' }]);
    }
    if (await verifyPassword(password, currentHash)) {
      throw validationError([{ path: 'body.newPassword', code: 'password_reused' }]);
    }
    return hashPassword(password);
  }
}
