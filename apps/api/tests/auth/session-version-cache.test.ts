import { createSessionVersionCache, sessionVersionKey } from '../../src/platform/auth';
import { captureLogger } from '../helpers/log-capture';

const USER = '20000000-0000-4000-8000-0000000000a1';

describe('createSessionVersionCache', () => {
  it('writes sv:{userId} with the set-if-greater script and a TTL', async () => {
    const calls: unknown[][] = [];
    const cache = createSessionVersionCache(
      { eval: (...args) => (calls.push(args), Promise.resolve(1)) },
      captureLogger().logger,
    );

    await cache.write(USER, 3);

    expect(calls).toHaveLength(1);
    const [script, numKeys, key, value, ttl] = calls[0] as [string, number, string, number, number];
    expect(script).toMatch(/proposed > current/);
    expect([numKeys, key, value]).toEqual([1, sessionVersionKey(USER), 3]);
    expect(ttl).toBeGreaterThan(7 * 24 * 3600);
  });

  it('never throws when Redis fails, and logs no value', async () => {
    const captured = captureLogger();
    const cache = createSessionVersionCache(
      { eval: () => Promise.reject(new Error(`boom ${USER}`)) },
      captured.logger,
    );

    await expect(cache.write(USER, 3)).resolves.toBeUndefined();
    expect(captured.lines().map((l) => l.msg)).toContain(
      'auth.session_version.cache_write_failure',
    );
    expect(captured.raw()).not.toContain(USER);
  });
});
