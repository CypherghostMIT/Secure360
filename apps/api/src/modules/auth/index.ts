import type { RequestHandler, Router } from 'express';
import { createAuthenticate } from '../../http/authenticate';
import { createRateLimit } from '../../http/rate-limit';
import type { SessionStateReader, SessionVersionLoader } from '../../platform/auth';
import { RATE_LIMIT_POLICIES } from '../../platform/cache/rate-limit-policies';
import { createAuthController } from './auth.controller';
import { createAuthRepository } from './auth.repository';
import { createAuthRouter } from './auth.router';
import { AuthService, type AuthServiceDeps } from './auth.service';
import { createRefreshRepository } from './refresh.repository';
import { RefreshService } from './refresh.service';
import { createTwoFactorController } from './two-factor.controller';
import { createTwoFactorRepository } from './two-factor.repository';
import { createTwoFactorRouter } from './two-factor.router';
import { TwoFactorService } from './two-factor.service';

export type AuthModuleDeps = Omit<AuthServiceDeps, 'repo'> & {
  readonly repo: Parameters<typeof createAuthRepository>;
  /** Redis sv:{id} and deny:jti:{jti} for authenticate (task 11). */
  readonly sessionState: SessionStateReader;
};

export interface AuthModule {
  readonly routers: readonly Router[];
  /** For every module's signed-in routes: built here because it needs this module's session-version loader. */
  readonly authenticate: RequestHandler;
  readonly userRateLimit: RequestHandler;
  readonly loadSessionVersion: SessionVersionLoader;
}

/** Wires the auth module: public auth routes, 2FA enrolment, and the guards other modules mount. */
export function createAuthModule(deps: AuthModuleDeps): AuthModule {
  const [db, runTenant] = deps.repo;
  const authRepo = createAuthRepository(db, runTenant);
  const service = new AuthService({ ...deps, repo: authRepo });
  const refreshService = new RefreshService({
    ...deps,
    repo: createRefreshRepository(db, runTenant),
  });
  const twoFactorService = new TwoFactorService({
    ...deps,
    repo: createTwoFactorRepository(runTenant),
    credentials: authRepo,
  });
  const authenticate = createAuthenticate({
    keyring: deps.jwtKeyring,
    sessionState: deps.sessionState,
    loadSessionVersion: service.loadSessionVersion,
    ...(deps.now !== undefined && { now: deps.now }),
  });
  const userRateLimit = createRateLimit(deps.limiter)(
    RATE_LIMIT_POLICIES.apiUser,
    (req) => req.context?.userId,
  );
  const guards = { authenticate, userRateLimit };
  return {
    routers: [
      createAuthRouter(createAuthController(service, refreshService)),
      createTwoFactorRouter(createTwoFactorController(twoFactorService), guards),
    ],
    ...guards,
    loadSessionVersion: service.loadSessionVersion,
  };
}

export {
  AuthService,
  type IssuedSession,
  type LoginResult,
  type RequestMeta,
} from './auth.service';
export { createAuthRepository, type AuthRepository } from './auth.repository';
export { REFRESH_COOKIE_NAME, REFRESH_COOKIE_PATH } from './refresh-cookie';
export {
  createRefreshRepository,
  type RefreshRepository,
  TOKEN_REUSE_EVENT_TYPE,
} from './refresh.repository';
export { RefreshService } from './refresh.service';
export { TwoFactorService } from './two-factor.service';
