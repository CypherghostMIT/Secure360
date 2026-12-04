import type { RequestHandler, Router } from 'express';
import { createAuthenticate } from '../../http/authenticate';
import { createRateLimit, emailKey } from '../../http/rate-limit';
import type {
  CommonPasswordList,
  DenyList,
  SessionStateReader,
  SessionVersionLoader,
} from '../../platform/auth';
import { RATE_LIMIT_POLICIES } from '../../platform/cache/rate-limit-policies';
import { createAuthController } from './auth.controller';
import { createAuthRepository } from './auth.repository';
import { createAuthRouter } from './auth.router';
import { AuthService, type AuthServiceDeps } from './auth.service';
import { createPasswordController } from './password.controller';
import { createPasswordRepository } from './password.repository';
import { createPasswordRouter } from './password.router';
import { PasswordService } from './password.service';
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
  /** deny:jti:{jti} on logout. */
  readonly denyList: DenyList;
  readonly commonPasswords: CommonPasswordList;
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
  const passwordRepo = createPasswordRepository(db, runTenant);
  const service = new AuthService({ ...deps, repo: authRepo });
  const refreshService = new RefreshService({
    ...deps,
    repo: createRefreshRepository(db, runTenant),
    sessions: passwordRepo,
  });
  const twoFactorService = new TwoFactorService({
    ...deps,
    repo: createTwoFactorRepository(runTenant),
    credentials: authRepo,
  });
  const passwordService = new PasswordService({
    ...deps,
    repo: passwordRepo,
    credentials: authRepo,
    sessions: service,
  });
  const guards = createGuards(deps, service.loadSessionVersion);
  return {
    routers: [
      createAuthRouter(createAuthController(service, refreshService)),
      createTwoFactorRouter(createTwoFactorController(twoFactorService), guards),
      createPasswordRouter(createPasswordController(passwordService, refreshService), guards),
    ],
    authenticate: guards.authenticate,
    userRateLimit: guards.userRateLimit,
    loadSessionVersion: service.loadSessionVersion,
  };
}

function createGuards(deps: AuthModuleDeps, loadSessionVersion: SessionVersionLoader) {
  const rateLimit = createRateLimit(deps.limiter);
  return {
    authenticate: createAuthenticate({
      keyring: deps.jwtKeyring,
      sessionState: deps.sessionState,
      loadSessionVersion,
      ...(deps.now !== undefined && { now: deps.now }),
    }),
    userRateLimit: rateLimit(RATE_LIMIT_POLICIES.apiUser, (req) => req.context?.userId),
    forgotRateLimit: rateLimit(RATE_LIMIT_POLICIES.passwordForgot, (req) =>
      emailKey((req.body as { email?: unknown } | undefined)?.email, deps.rateLimitHmacKey),
    ),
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
export { PasswordService, RESET_TOKEN_AAD } from './password.service';
export { PASSWORD_RESET_EVENT_TYPE, createPasswordRepository } from './password.repository';
