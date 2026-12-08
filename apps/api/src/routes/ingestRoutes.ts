import type { FastifyInstance } from 'fastify';
import { IngestEventsRequestSchema } from '@sentinelops/shared';
import { AppConfig } from '../config/env.js';
import { ApiKeyGuard } from '../security/apiKeyGuard.js';
import { SlidingWindowRateLimiter } from '../security/rateLimiter.js';
import { SocService } from '../services/socService.js';
import { enforceRateLimit, sendApiError } from './helpers.js';

export const registerIngestRoutes = (
  app: FastifyInstance,
  deps: {
    config: AppConfig;
    apiKeyGuard: ApiKeyGuard;
    socService: SocService;
    rateLimiter: SlidingWindowRateLimiter;
  },
): void => {
  app.post('/api/v1/events/ingest', async (request, reply) => {
    if (
      !enforceRateLimit(
        request,
        reply,
        deps.rateLimiter,
        'ingest',
        deps.config.rateLimitMaxIngest,
      )
    ) {
      return;
    }

    const rawApiKeyHeader = request.headers['x-api-key'];
    const providedKey = Array.isArray(rawApiKeyHeader) ? rawApiKeyHeader[0] : rawApiKeyHeader;

    if (!deps.apiKeyGuard.verify(providedKey)) {
      await deps.socService.recordAudit({
        actor: request.ip || 'unknown',
        actorRole: 'ingest_sensor',
        action: 'events.ingest',
        resourceType: 'event_batch',
        resourceId: 'unauthorized',
        outcome: 'denied',
        details: 'Rejected ingestion due to missing or invalid X-API-Key',
      });
      return sendApiError(reply, 401, 'INVALID_API_KEY', 'Missing or invalid X-API-Key header');
    }

    const parsed = IngestEventsRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return sendApiError(
        reply,
        422,
        'VALIDATION_ERROR',
        'Invalid security event payload',
        parsed.error.flatten(),
      );
    }

    const events = 'events' in parsed.data ? parsed.data.events : [parsed.data];
    const result = await deps.socService.ingestEvents(events, `sensor:${request.ip}`, 'ingest_sensor');

    return reply.status(202).send({
      accepted: true,
      ingestedCount: result.ingestedCount,
      alertsCreated: result.alertsCreated.length,
      alertsUpdated: result.alertsUpdated.length,
      alerts: [...result.alertsCreated, ...result.alertsUpdated],
    });
  });
};
