import type { Router } from 'express';
import type { SessionVersionLoader } from '../../platform/auth';
import { createAuthController } from './auth.controller';
import { createAuthRepository } from './auth.repository';
import { createAuthRouter } from './auth.router';
import { AuthService, type AuthServiceDeps } from './auth.service';

export type AuthModuleDeps = Omit<AuthServiceDeps, 'repo'> & {
  readonly repo: Parameters<typeof createAuthRepository>;
};

/** Wires the auth module; main.api.ts mounts the router and hands loadSessionVersion to authenticate. */
export function createAuthModule(deps: AuthModuleDeps): {
  router: Router;
  loadSessionVersion: SessionVersionLoader;
} {
  const service = new AuthService({ ...deps, repo: createAuthRepository(...deps.repo) });
  return {
    router: createAuthRouter(createAuthController(service)),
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
