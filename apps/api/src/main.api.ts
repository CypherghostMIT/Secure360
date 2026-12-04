import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { createApp } from './app';
import { ConfigError, loadConfig } from './config';
import type { AppConfig } from './config';
import { warmUpPasswordHashing } from './platform/crypto';
import { createAuthModule } from './modules/auth';
import { createAuditRecorder } from './platform/audit';
import {
  createDenyList,
  createSessionVersionCache,
  loadCommonPasswords,
  RedisSessionStateReader,
} from './platform/auth';
import { MemoryRateLimitStore } from './platform/cache/memory-store';
import { createRedisConnection, type RedisConnection } from './platform/cache/redis';
import { RateLimiter } from './platform/cache/rate-limiter';
import { RedisRateLimitStore } from './platform/cache/redis-store';
import { createPrismaClient, type DbClient } from './platform/db/prisma-client';
import { createTenantRunner } from './platform/db/tenant';
import { createLogger, type Logger } from './platform/observability/logger';

const SHUTDOWN_TIMEOUT_MS = 10_000;

function loadConfigOrExit(): AppConfig {
  try {
    return loadConfig();
  } catch (error) {
    // No configuration means no LOG_LEVEL yet: a plain JSON logger reports why the process stops.
    const bootstrap = createLogger({ logLevel: 'info', nodeEnv: 'production' });
    const message = error instanceof ConfigError ? error.message : 'Cannot load configuration';
    bootstrap.fatal({ reason: message }, 'config.load.failure');
    process.exit(1);
  }
}

interface Resources {
  readonly redis: RedisConnection;
  readonly db: DbClient;
}

// Both close after the last request, which may still have needed them. allSettled: one failing to close must not
// keep the other open.
async function closeResources({ redis, db }: Resources, log: Logger): Promise<boolean> {
  const [redisResult, dbResult] = await Promise.allSettled([redis.close(), db.$disconnect()]);
  if (dbResult.status === 'fulfilled') log.info('db.disconnect.success');
  else log.error('db.disconnect.failure');
  return redisResult.status === 'fulfilled' && dbResult.status === 'fulfilled';
}

function registerShutdown(server: Server, resources: Resources, log: Logger): void {
  let isShuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (isShuttingDown) return;
    isShuttingDown = true;
    log.info({ signal }, 'server.shutdown.start');
    // Requests in flight get up to 10 s to finish; then remaining sockets are cut and the process exits.
    const timer = setTimeout(() => {
      log.error('server.shutdown.timeout');
      server.closeAllConnections();
      process.exit(1);
    }, SHUTDOWN_TIMEOUT_MS);
    timer.unref();
    server.close((error) => {
      void closeResources(resources, log).then((isClosed) => {
        const isClean = isClosed && !error;
        log[isClean ? 'info' : 'error'](
          isClean ? 'server.shutdown.success' : 'server.shutdown.failure',
        );
        process.exit(isClean ? 0 : 1);
      });
    });
    // Idle keep-alive sockets would otherwise hold close() open until the timeout.
    server.closeIdleConnections();
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

/** Feature modules and the shared services they need (Figure F04). */
function createRouters(config: AppConfig, redis: RedisConnection, db: DbClient, logger: Logger) {
  const limiter = new RateLimiter({
    primary: new RedisRateLimitStore(redis.client),
    fallback: new MemoryRateLimitStore(),
    logger,
  });
  const runTenant = createTenantRunner(db);
  const auth = createAuthModule({
    repo: [db, runTenant],
    limiter,
    jwtKeyring: config.jwtSigning,
    dataKeyring: config.dataEncryption,
    rateLimitHmacKey: config.rateLimitHmacKey,
    audit: createAuditRecorder(runTenant, logger),
    sessionVersionCache: createSessionVersionCache(redis.client, logger),
    sessionState: new RedisSessionStateReader(redis.client, logger),
    denyList: createDenyList(redis.client, logger),
    // Read once at start: a missing list stops the server instead of silently accepting every password.
    commonPasswords: loadCommonPasswords(),
  });
  // Later modules mount auth.authenticate and auth.userRateLimit on their signed-in routes.
  return [...auth.routers];
}

function main(): void {
  const config = loadConfigOrExit();
  const logger = createLogger(config);
  const log = logger.child({ module: 'server' });
  // The rate limiter's connection (task 9). Not awaited: while Redis is down the limiter falls back in-process.
  const redis = createRedisConnection(config.redisUrl, logger);
  void redis.connect();
  // Connects lazily on the first query; owned here so shutdown can close it.
  const db = createPrismaClient(config.databaseUrl);
  // Dummy bcrypt hash for unknown-e-mail logins (L2 §8.2), computed before the first request needs it.
  void warmUpPasswordHashing().catch(() => log.error('password.warmup.failure'));
  const routers = createRouters(config, redis, db, logger);
  const server = createServer(createApp(config, { logger, routers }));
  server.once('error', (error: NodeJS.ErrnoException) => {
    log.fatal({ err: { code: error.code } }, 'server.start.failure');
    process.exit(1);
  });
  server.listen(config.port, () => {
    log.info({ port: config.port, env: config.nodeEnv }, 'server.start.success');
  });
  registerShutdown(server, { redis, db }, log);
}

main();
