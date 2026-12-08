import type { FastifyInstance } from 'fastify';
import { AppConfig } from '../config/env.js';
import { ISocRepository } from '../repositories/socRepository.js';
import { buildOpenApiSpec } from '../openapi/spec.js';
import { SseHub } from '../services/sseHub.js';

export const registerHealthRoutes = (
  app: FastifyInstance,
  deps: {
    config: AppConfig;
    repository: ISocRepository;
    sseHub: SseHub;
    rulesCount: number;
  },
): void => {
  const openApiSpec = buildOpenApiSpec('0.1.0');

  app.get('/api/v1/health', async (_request, reply) => {
    const dbHealth = await deps.repository.checkHealth();
    const status = dbHealth.ok ? 'ok' : 'degraded';
    return reply.status(dbHealth.ok ? 200 : 503).send({
      status,
      service: 'sentinelops-api',
      version: '0.1.0',
      demoMode: deps.config.demoMode,
      storage: {
        mode: deps.repository.mode,
        ok: dbHealth.ok,
        latencyMs: dbHealth.latencyMs,
      },
      detection: {
        rulesLoaded: deps.rulesCount,
      },
      stream: {
        activeClients: deps.sseHub.getClientCount(),
      },
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/v1/openapi.json', async (_request, reply) => {
    return reply.status(200).send(openApiSpec);
  });
};
