import Fastify, { FastifyInstance } from 'fastify';
import { AppConfig, loadConfig } from './config/env.js';
import { loadSigmaRulesFromDir } from './detection/ruleLoader.js';
import { SigmaDetectionEngine } from './detection/sigmaEngine.js';
import { createSocRepository } from './repositories/factory.js';
import { InMemorySocRepository } from './repositories/inMemorySocRepository.js';
import { ISocRepository } from './repositories/socRepository.js';
import { registerAuthRoutes } from './routes/authRoutes.js';
import { enforceRateLimit } from './routes/helpers.js';
import { registerHealthRoutes } from './routes/healthRoutes.js';
import { registerIngestRoutes } from './routes/ingestRoutes.js';
import { registerSocRoutes } from './routes/socRoutes.js';
import { ApiKeyGuard } from './security/apiKeyGuard.js';
import { AuthService } from './security/jwtAuth.js';
import { SlidingWindowRateLimiter } from './security/rateLimiter.js';
import { registerSecurityHeadersAndCors } from './security/securityHeaders.js';
import { seedDemoDataIfEmpty } from './services/demoSeed.js';
import { PlaybookCatalog } from './services/playbookCatalog.js';
import { SocService } from './services/socService.js';
import { SseHub } from './services/sseHub.js';

export interface SentinelOpsAppContext {
  app: FastifyInstance;
  config: AppConfig;
  repository: ISocRepository;
  socService: SocService;
  authService: AuthService;
  apiKeyGuard: ApiKeyGuard;
  engine: SigmaDetectionEngine;
  playbooks: PlaybookCatalog;
  sseHub: SseHub;
  shutdown: () => Promise<void>;
}

export const createApp = async (options?: {
  config?: AppConfig;
  repository?: ISocRepository;
  seedDemo?: boolean;
  logger?: boolean;
}): Promise<SentinelOpsAppContext> => {
  const config = options?.config ?? loadConfig();
  const repository = options?.repository ?? createSocRepository(config);
  await repository.initialize();

  const rules = await loadSigmaRulesFromDir(config.rulesDir);
  const engine = new SigmaDetectionEngine(rules);
  const playbooks = new PlaybookCatalog();
  const sseHub = new SseHub();
  const apiKeyGuard = new ApiKeyGuard(config.ingestApiKeySha256Hex);
  const authService = new AuthService({
    jwtSecret: config.jwtSecret,
    expiresInSeconds: config.jwtExpiresInSeconds,
    demoMode: config.demoMode,
    demoPasswords: config.demoPasswords,
  });
  const rateLimiter = new SlidingWindowRateLimiter(config.rateLimitWindowMs);

  const socService = new SocService({
    repository,
    engine,
    playbooks,
    sseHub,
  });

  const shouldSeed = options?.seedDemo ?? config.demoMode;
  if (shouldSeed) {
    await seedDemoDataIfEmpty(repository, socService);
  }

  const resetDemoState =
    config.demoMode && repository instanceof InMemorySocRepository
      ? async (): Promise<void> => {
          repository.reset();
          engine.resetState();
          if (shouldSeed) {
            await seedDemoDataIfEmpty(repository, socService);
          }
          await socService.broadcastMetrics();
        }
      : undefined;

  const fastifyTrustProxy =
    typeof config.trustProxy === 'number'
      ? (_address: string, hop: number) => hop < (config.trustProxy as number)
      : config.trustProxy;

  const app = Fastify({
    logger: options?.logger ?? false,
    bodyLimit: 512 * 1024,
    trustProxy: fastifyTrustProxy,
  });

  registerSecurityHeadersAndCors(app, config.corsOrigins);

  // Global API rate limiting for all /api/v1/* endpoints except /api/v1/health.
  // Auth and sensor ingest use dedicated buckets/limits; all other endpoints share the general API limit.
  app.addHook('onRequest', async (request, reply) => {
    if (request.method === 'OPTIONS') {
      return;
    }
    const pathname = request.url.split('?')[0] ?? request.url;
    if (!pathname.startsWith('/api/v1/') || pathname === '/api/v1/health') {
      return;
    }

    if (pathname === '/api/v1/auth/login' || pathname === '/api/v1/auth/demo-session') {
      if (!enforceRateLimit(request, reply, rateLimiter, 'auth', config.rateLimitMaxAuth)) {
        return reply;
      }
      return;
    }

    if (pathname === '/api/v1/events/ingest') {
      if (!enforceRateLimit(request, reply, rateLimiter, 'ingest', config.rateLimitMaxIngest)) {
        return reply;
      }
      return;
    }

    if (!enforceRateLimit(request, reply, rateLimiter, 'api', config.rateLimitMaxGeneral)) {
      return reply;
    }
  });

  registerHealthRoutes(app, {
    config,
    repository,
    sseHub,
    rulesCount: rules.length,
  });

  registerAuthRoutes(app, {
    config,
    authService,
    socService,
  });

  registerIngestRoutes(app, {
    config,
    apiKeyGuard,
    socService,
  });

  registerSocRoutes(app, {
    config,
    authService,
    apiKeyGuard,
    socService,
    engine,
    playbooks,
    sseHub,
    resetDemoState,
  });

  app.setNotFoundHandler((_request, reply) => {
    return reply.status(404).send({
      error: {
        code: 'NOT_FOUND',
        message: 'Requested endpoint does not exist',
      },
    });
  });

  app.setErrorHandler((error, _request, reply) => {
    const statusCode =
      typeof (error as { statusCode?: unknown }).statusCode === 'number'
        ? (error as { statusCode: number }).statusCode
        : 500;
    const message =
      statusCode < 500 && error instanceof Error ? error.message : 'Unexpected server error';
    return reply.status(statusCode).send({
      error: {
        code: statusCode === 400 ? 'BAD_REQUEST' : 'INTERNAL_ERROR',
        message,
      },
    });
  });

  const shutdown = async (): Promise<void> => {
    sseHub.closeAll();
    await app.close();
    await repository.close();
  };

  return {
    app,
    config,
    repository,
    socService,
    authService,
    apiKeyGuard,
    engine,
    playbooks,
    sseHub,
    shutdown,
  };
};
