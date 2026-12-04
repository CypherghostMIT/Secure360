import type { Logger } from '../observability/logger';
import { denyListKey } from './session-state';

/** The one command the writer needs; an ioredis client satisfies it. */
export interface SetExClient {
  set(key: string, value: string, mode: 'EX', seconds: number): Promise<unknown>;
}

export interface DenyList {
  /** Refuses the access token with this jti for `seconds` (its remaining life at most). Never throws. */
  deny(jti: string, seconds: number): Promise<void>;
}

/**
 * Writes deny:jti:{jti}, which authenticate reads (task 11). Logout calls it so the access token stops at once
 * instead of living out its hour. If Redis is down the token stays valid until it expires (L2 §9.2 degraded mode);
 * the refresh token is already gone, so the session still ends within the hour.
 */
export function createDenyList(client: SetExClient, logger: Logger): DenyList {
  const log = logger.child({ module: 'auth' });
  return {
    async deny(jti, seconds) {
      try {
        await client.set(denyListKey(jti), '1', 'EX', Math.max(1, Math.ceil(seconds)));
      } catch {
        log.warn('auth.deny_list.write_failure');
      }
    },
  };
}
