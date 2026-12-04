import { conflict, rateLimited, unauthenticated } from '../../http/app-error';
import type { AuditActor, AuditRecorder } from '../../platform/audit';
import { createTotpEnrolment, verifyTotpCode } from '../../platform/auth';
import {
  RATE_LIMIT_POLICIES,
  type RateLimitPolicy,
} from '../../platform/cache/rate-limit-policies';
import type { RateLimiter } from '../../platform/cache/rate-limiter';
import { aadFor, decrypt, encrypt, type Keyring, verifyPassword } from '../../platform/crypto';
import type { TenantContext } from '../../platform/db/tenant';
import type { AuthRepository, LoginUserRecord } from './auth.repository';
import type { RequestMeta } from './auth.service';
import type { TwoFactorRepository } from './two-factor.repository';

export interface TwoFactorServiceDeps {
  readonly repo: TwoFactorRepository;
  /** The credential columns (hash, secret, last step) are not readable by s360_app: definer lookup by id. */
  readonly credentials: Pick<AuthRepository, 'findUserById'>;
  readonly limiter: RateLimiter;
  readonly dataKeyring: Keyring;
  readonly audit: AuditRecorder;
  readonly now?: () => number;
}

const { mfaFailed, passwordConfirmFailed } = RATE_LIMIT_POLICIES;
const SECRET_AAD = 'users.totp_secret';

/** 2FA enrolment for the signed-in user (L2 §8.2, Table 6). Plain data in and out; never imports Express. */
export class TwoFactorService {
  private readonly now: () => number;

  constructor(private readonly deps: TwoFactorServiceDeps) {
    this.now = deps.now ?? Date.now;
  }

  /** Stores a new secret, still inactive, and returns it once (L2 §8.2) for the QR code and manual entry. */
  async setup(
    tenant: TenantContext,
    meta: RequestMeta,
  ): Promise<{ secret: string; otpauthUri: string }> {
    const user = await this.activeUser(tenant);
    if (user.is2faEnabled) throw conflict();
    const email = await this.deps.repo.findEmail(tenant);
    if (email === undefined) throw unauthenticated();
    const enrolment = createTotpEnrolment(email);
    const secretEnc = encrypt(
      this.deps.dataKeyring,
      Buffer.from(enrolment.secret),
      aadFor(SECRET_AAD, user.id),
    );
    if (!(await this.deps.repo.storeSecret(tenant, secretEnc))) throw conflict();
    this.record(tenant, meta, 'auth.totp_setup.success');
    return enrolment;
  }

  /** Turns 2FA on once a code from the app proves the secret was scanned. Same budget as verify-2fa. */
  async enable(tenant: TenantContext, code: string, meta: RequestMeta): Promise<void> {
    await this.assertNotLocked(mfaFailed, tenant.userId);
    const user = await this.activeUser(tenant);
    if (user.is2faEnabled || user.totpSecretEnc === null) throw conflict();
    const secret = decrypt(this.deps.dataKeyring, user.totpSecretEnc, aadFor(SECRET_AAD, user.id));
    const step = verifyTotpCode(secret.toString('utf8'), code, {
      nowMs: this.now(),
      ...(user.totpLastStep !== null && { afterStep: user.totpLastStep }),
    });
    if (step === undefined || !(await this.deps.repo.enable(tenant, step))) {
      return this.fail(mfaFailed, tenant, meta, 'auth.totp_enable.failure');
    }
    await this.deps.limiter.reset(mfaFailed, tenant.userId);
    this.record(tenant, meta, 'auth.totp_enable.success');
  }

  /** Turns 2FA off and erases the secret; the current password confirms the owner is at the keyboard. */
  async disable(tenant: TenantContext, password: string, meta: RequestMeta): Promise<void> {
    await this.assertNotLocked(passwordConfirmFailed, tenant.userId);
    const user = await this.activeUser(tenant);
    if (!user.is2faEnabled) throw conflict();
    if (!(await verifyPassword(password, user.passwordHash))) {
      return this.fail(passwordConfirmFailed, tenant, meta, 'auth.totp_disable.failure');
    }
    if (!(await this.deps.repo.disable(tenant))) throw conflict();
    await this.deps.limiter.reset(passwordConfirmFailed, tenant.userId);
    this.record(tenant, meta, 'auth.totp_disable.success');
  }

  private async activeUser(tenant: TenantContext): Promise<LoginUserRecord> {
    const user = await this.deps.credentials.findUserById(tenant.userId);
    // authenticate already checked the session; a row gone or deactivated since then ends it here too.
    if (user === undefined || !user.isActive || !user.isOrganizationActive) throw unauthenticated();
    return user;
  }

  private async assertNotLocked(policy: RateLimitPolicy, userId: string): Promise<void> {
    const lock = await this.deps.limiter.peek(policy, userId);
    if (!lock.allowed) throw rateLimited(lock.retryAfterMs / 1000);
  }

  private async fail(
    policy: RateLimitPolicy,
    tenant: TenantContext,
    meta: RequestMeta,
    action: string,
  ): Promise<never> {
    await this.deps.limiter.consume(policy, tenant.userId);
    this.record(tenant, meta, action);
    throw unauthenticated();
  }

  private record(tenant: TenantContext, meta: RequestMeta, action: string): void {
    const actor: AuditActor = {
      tenant,
      requestId: meta.requestId,
      ...(meta.ip !== undefined && { ip: meta.ip }),
    };
    this.deps.audit(actor, { action, entity: 'user', entityId: tenant.userId });
  }
}
