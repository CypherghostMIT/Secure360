import type { Logger } from '../observability/logger';
import { sessionVersionKey } from './session-state';

// Longer than a refresh token's life: an entry outlives every session it describes, then Redis reclaims it.
const SESSION_VERSION_TTL_SECONDS = 8 * 24 * 60 * 60;

// Set-if-greater (L2 §8.2, Table 22): session_version only grows, so a slow writer must never lower the cache and
// make a revoked access token valid again. Compares numbers, not strings.
const SET_IF_GREATER = `
local current = tonumber(redis.call('GET', KEYS[1]))
local proposed = tonumber(ARGV[1])
if current == nil or proposed > current then
  redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
  return 1
end
return 0
`;

/** The one command the writer needs; an ioredis client satisfies it. */
export interface EvalClient {
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
}

export interface SessionVersionCache {
  /** Best effort: a failure is logged and ignored, the next cache miss reads the database again. */
  write(userId: string, sessionVersion: number): Promise<void>;
}

export function createSessionVersionCache(client: EvalClient, logger: Logger): SessionVersionCache {
  const log = logger.child({ module: 'auth' });
  return {
    async write(userId, sessionVersion) {
      try {
        await client.eval(
          SET_IF_GREATER,
          1,
          sessionVersionKey(userId),
          sessionVersion,
          SESSION_VERSION_TTL_SECONDS,
        );
      } catch {
        log.warn('auth.session_version.cache_write_failure');
      }
    },
  };
}
