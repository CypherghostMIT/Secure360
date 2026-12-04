import type { Router } from 'express';
import type { SessionVersionLoader } from '../../platform/auth';
import { createAuthController } from './auth.controller';
import { createAuthRepository } from './auth.repository';
import { createAuthRouter } from './auth.router';
import { AuthService, type AuthServiceDeps } from './auth.service';
import { createRefreshRepository } from './refresh.repository';
import { RefreshService } from './refresh.service';

export type AuthModuleDeps = Omit<AuthServiceDeps, 'repo'> & {
  readonly repo: Parameters<typeof createAuthRepository>;
};

/** Wires the auth module; main.api.ts mounts the router and hands loadSessionVersion to authenticate. */
export function createAuthModule(deps: AuthModuleDeps): {
  router: Router;
  loadSessionVersion: SessionVersionLoader;
} {
  const service = new AuthService({ ...deps, repo: createAuthRepository(...deps.repo) });
  const refreshService = new RefreshService({
    ...deps,
    repo: createRefreshRepository(...deps.repo),
  });
  return {
    router: createAuthRouter(createAuthController(service, refreshService)),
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
