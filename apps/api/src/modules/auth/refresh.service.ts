import { tokenReuseDetected, unauthenticated } from '../../http/app-error';
import type { AuditActor, AuditRecorder } from '../../platform/audit';
import {
  ACCESS_TOKEN_TTL_SECONDS,
  type DenyList,
  type SessionVersionCache,
  signAccessToken,
} from '../../platform/auth';
import { generateOpaqueToken, hashToken, type Keyring, newId } from '../../platform/crypto';
import type { TenantContext } from '../../platform/db/tenant';
import type { IssuedSession, RequestMeta } from './auth.service';
import type { PasswordRepository } from './password.repository';
import type { RefreshRepository, TokenOwner } from './refresh.repository';

export interface RefreshServiceDeps {
  readonly repo: RefreshRepository;
  readonly jwtKeyring: Keyring;
  readonly audit: AuditRecorder;
  readonly sessionVersionCache: SessionVersionCache;
  readonly denyList: DenyList;
  readonly sessions: Pick<PasswordRepository, 'deleteRefreshFamily'>;
  readonly now?: () => number;
}

const actorOf = (owner: TokenOwner, meta: RequestMeta): AuditActor => ({
  tenant: { orgId: owner.organizationId, userId: owner.userId, role: owner.role },
  requestId: meta.requestId,
  ...(meta.ip !== undefined && { ip: meta.ip }),
});

/** Refresh rotation with reuse detection (L2 §8.2, Figure F13). Plain data in and out; never imports Express. */
export class RefreshService {
  private readonly now: () => number;

  constructor(private readonly deps: RefreshServiceDeps) {
    this.now = deps.now ?? Date.now;
  }

  async refresh(refreshToken: string, meta: RequestMeta): Promise<IssuedSession> {
    const { repo, sessionVersionCache, jwtKeyring } = this.deps;
    const next = generateOpaqueToken();
    const outcome = await repo.rotate(hashToken(refreshToken), {
      id: newId(),
      tokenHash: hashToken(next),
    });
    if (outcome.kind === 'invalid') throw unauthenticated();
    const { owner } = outcome;
    const actor = actorOf(owner, meta);
    // On reuse this is the bumped version: every access token of the user fails its next request.
    await sessionVersionCache.write(owner.userId, owner.sessionVersion);
    if (outcome.kind === 'reuse') {
      await repo.recordReuse(actor);
      throw tokenReuseDetected();
    }
    const subject = {
      userId: owner.userId,
      orgId: owner.organizationId,
      role: owner.role,
      sessionVersion: owner.sessionVersion,
    };
    const accessToken = signAccessToken(jwtKeyring, subject, this.now());
    this.deps.audit(actor, {
      action: 'auth.refresh.success',
      entity: 'user',
      entityId: owner.userId,
    });
    return {
      accessToken,
      refreshToken: next,
      expiresIn: ACCESS_TOKEN_TTL_SECONDS,
      mustChangePassword: owner.mustChangePassword,
    };
  }

  /**
   * Ends this device's session: the refresh family of the presented token (if any) is deleted, and the access token
   * that made the call is deny-listed for the rest of its life. Other devices stay signed in.
   */
  async logout(
    tenant: TenantContext,
    accessTokenId: string,
    refreshToken: string | undefined,
    meta: RequestMeta,
  ): Promise<void> {
    if (refreshToken !== undefined) {
      await this.deps.sessions.deleteRefreshFamily(tenant, hashToken(refreshToken));
    }
    await this.deps.denyList.deny(accessTokenId, ACCESS_TOKEN_TTL_SECONDS);
    this.deps.audit(
      { tenant, requestId: meta.requestId, ...(meta.ip !== undefined && { ip: meta.ip }) },
      { action: 'auth.logout.success', entity: 'user', entityId: tenant.userId },
    );
  }
}
