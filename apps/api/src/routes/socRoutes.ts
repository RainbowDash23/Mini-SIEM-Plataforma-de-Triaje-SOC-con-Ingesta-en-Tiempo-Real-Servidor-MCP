import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  AlertStatusSchema,
  AssignIncidentRequestSchema,
  CreateForensicNoteRequestSchema,
  SeveritySchema,
  TriggerSimulatorRequestSchema,
  UpdateAlertStatusRequestSchema,
} from '@sentinelops/shared';
import { AppConfig } from '../config/env.js';
import { SigmaDetectionEngine } from '../detection/sigmaEngine.js';
import { ApiKeyGuard } from '../security/apiKeyGuard.js';
import { AuthService } from '../security/jwtAuth.js';
import { canAssignTarget, hasPermission } from '../security/rbac.js';
import { PlaybookCatalog } from '../services/playbookCatalog.js';
import { SocService } from '../services/socService.js';
import { SseHub } from '../services/sseHub.js';
import { buildSimulatedScenarioEvents } from '../simulator/attackSimulator.js';
import {
  handleDomainError,
  requireAuthUser,
  sendApiError,
} from './helpers.js';

const UuidParamSchema = z.object({ id: z.string().uuid() });
const IpParamSchema = z.object({
  ip: z
    .string()
    .trim()
    .min(3)
    .max(64)
    .regex(/^[0-9a-fA-F.:]+$/),
});

const ListAlertsQuerySchema = z.object({
  severity: SeveritySchema.optional(),
  status: AlertStatusSchema.optional(),
  tactic: z.string().trim().min(1).max(120).optional(),
  search: z.string().trim().min(1).max(200).optional(),
  openOnly: z
    .enum(['true', 'false'])
    .transform((v) => v === 'true')
    .optional(),
  limit: z.coerce.number().int().min(1).max(200).optional(),
});

export const registerSocRoutes = (
  app: FastifyInstance,
  deps: {
    config: AppConfig;
    authService: AuthService;
    apiKeyGuard: ApiKeyGuard;
    socService: SocService;
    engine: SigmaDetectionEngine;
    playbooks: PlaybookCatalog;
    sseHub: SseHub;
    resetDemoState?: () => Promise<void>;
  },
): void => {
  app.get('/api/v1/alerts', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'alerts:read');
    if (!user) return;

    const query = ListAlertsQuerySchema.safeParse(request.query);
    if (!query.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Invalid alert filters', query.error.flatten());
    }

    const alerts = await deps.socService.listAlerts(query.data);
    return reply.status(200).send({ count: alerts.length, alerts });
  });

  app.get('/api/v1/alerts/:id', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'alerts:read');
    if (!user) return;

    const params = UuidParamSchema.safeParse(request.params);
    if (!params.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Alert ID must be a valid UUID');
    }

    try {
      const alert = await deps.socService.getAlertById(params.data.id);
      return reply.status(200).send({ alert });
    } catch (error) {
      return handleDomainError(reply, error);
    }
  });

  app.patch('/api/v1/alerts/:id/status', async (request, reply) => {
    const user = await requireAuthUser(
      request,
      reply,
      deps.authService,
      deps.socService,
      'alerts:update_status',
    );
    if (!user) return;

    const params = UuidParamSchema.safeParse(request.params);
    if (!params.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Alert ID must be a valid UUID');
    }

    const body = UpdateAlertStatusRequestSchema.safeParse(request.body);
    if (!body.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Invalid status payload', body.error.flatten());
    }

    try {
      const result = await deps.socService.updateAlertStatus({
        alertId: params.data.id,
        nextStatus: body.data.status,
        reason: body.data.reason,
        user,
      });
      return reply.status(200).send(result);
    } catch (error) {
      return handleDomainError(reply, error);
    }
  });

  app.get('/api/v1/incidents', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'incidents:read');
    if (!user) return;

    const incidents = await deps.socService.listIncidents(100);
    return reply.status(200).send({ count: incidents.length, incidents });
  });

  app.get('/api/v1/incidents/:id', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'incidents:read');
    if (!user) return;

    const params = UuidParamSchema.safeParse(request.params);
    if (!params.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Incident ID must be a valid UUID');
    }

    try {
      const incident = await deps.socService.getIncidentDetail(params.data.id);
      return reply.status(200).send({ incident });
    } catch (error) {
      return handleDomainError(reply, error);
    }
  });

  app.patch('/api/v1/incidents/:id/assign', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'incidents:read');
    if (!user) return;

    const params = UuidParamSchema.safeParse(request.params);
    if (!params.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Incident ID must be a valid UUID');
    }

    const body = AssignIncidentRequestSchema.safeParse(request.body);
    if (!body.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Invalid assignee payload', body.error.flatten());
    }

    if (!canAssignTarget(user, body.data.assignedTo)) {
      await deps.socService.recordAudit({
        actor: user.username,
        actorRole: user.role,
        action: 'incident.assign',
        resourceType: 'incident',
        resourceId: params.data.id,
        outcome: 'denied',
        details: `Analyst ${user.username} attempted to assign incident to ${body.data.assignedTo}`,
      });
      return sendApiError(
        reply,
        403,
        'FORBIDDEN',
        'Analysts may only self-assign incidents; lead or admin role is required to assign to others',
      );
    }

    try {
      const incident = await deps.socService.assignIncident({
        incidentId: params.data.id,
        assignedTo: body.data.assignedTo,
        user,
      });
      return reply.status(200).send({ incident });
    } catch (error) {
      return handleDomainError(reply, error);
    }
  });

  app.post('/api/v1/incidents/:id/notes', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'incidents:note');
    if (!user) return;

    const params = UuidParamSchema.safeParse(request.params);
    if (!params.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Incident ID must be a valid UUID');
    }

    const body = CreateForensicNoteRequestSchema.safeParse(request.body);
    if (!body.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Invalid forensic note', body.error.flatten());
    }

    try {
      const note = await deps.socService.addForensicNote({
        incidentId: params.data.id,
        content: body.data.content,
        user,
      });
      return reply.status(201).send({ note });
    } catch (error) {
      return handleDomainError(reply, error);
    }
  });

  app.get('/api/v1/correlations/:ip', async (request, reply) => {
    const user = await requireAuthUser(
      request,
      reply,
      deps.authService,
      deps.socService,
      'correlations:read',
    );
    if (!user) return;

    const params = IpParamSchema.safeParse(request.params);
    if (!params.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Must be a valid IPv4 or IPv6 address');
    }

    const correlation = await deps.socService.correlateIp(params.data.ip);
    return reply.status(200).send({ correlation });
  });

  app.get('/api/v1/metrics', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'metrics:read');
    if (!user) return;

    const metrics = await deps.socService.getMetrics();
    return reply.status(200).send({ metrics });
  });

  app.get('/api/v1/playbooks', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'playbooks:read');
    if (!user) return;

    const playbooks = deps.playbooks.listAll();
    return reply.status(200).send({ count: playbooks.length, playbooks });
  });

  app.get('/api/v1/rules', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'rules:read');
    if (!user) return;

    const rules = deps.engine.getRules();
    return reply.status(200).send({ count: rules.length, rules });
  });

  app.get('/api/v1/audit', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'audit:read');
    if (!user) return;

    const entries = await deps.socService.listAuditLogs(150);
    return reply.status(200).send({ count: entries.length, entries });
  });

  app.get('/api/v1/admin/status', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'admin:status');
    if (!user) return;

    return reply.status(200).send({
      storageMode: deps.config.storageMode,
      demoMode: deps.config.demoMode,
      ingestKeySha256Prefix: deps.apiKeyGuard.getKeyFingerprint(),
      corsOrigins: deps.config.corsOrigins,
      activeSseClients: deps.sseHub.getClientCount(),
      rulesLoaded: deps.engine.getRules().length,
    });
  });

  app.post('/api/v1/simulator/trigger', async (request, reply) => {
    const user = await requireAuthUser(
      request,
      reply,
      deps.authService,
      deps.socService,
      'simulator:trigger',
    );
    if (!user) return;

    if (!deps.config.demoMode) {
      return sendApiError(reply, 403, 'DEMO_MODE_DISABLED', 'Attack simulator is only available in demo mode');
    }

    const body = TriggerSimulatorRequestSchema.safeParse(request.body);
    if (!body.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Invalid simulator scenario', body.error.flatten());
    }

    const generated = buildSimulatedScenarioEvents(body.data.scenario, body.data.sourceIp);
    const result = await deps.socService.ingestEvents(
      generated.events,
      `simulator:${user.username}`,
      user.role,
    );

    return reply.status(202).send({
      scenario: body.data.scenario,
      sourceIp: generated.sourceIp,
      ingestedCount: result.ingestedCount,
      alertsCreated: result.alertsCreated,
      alertsUpdated: result.alertsUpdated,
    });
  });

  app.post('/api/v1/demo/reset', async (request, reply) => {
    const user = await requireAuthUser(
      request,
      reply,
      deps.authService,
      deps.socService,
      'admin:status',
    );
    if (!user) return;

    if (!deps.config.demoMode) {
      return sendApiError(
        reply,
        403,
        'DEMO_MODE_DISABLED',
        'Demo state reset is only available in demo mode',
      );
    }

    if (!deps.resetDemoState) {
      return sendApiError(
        reply,
        403,
        'RESET_NOT_SUPPORTED',
        'Demo state reset is only available in memory storage mode',
      );
    }

    await deps.resetDemoState();
    const alerts = await deps.socService.listAlerts({ limit: 100 });
    return reply.status(200).send({
      reset: true,
      alertsCount: alerts.length,
    });
  });

  app.get('/api/v1/stream', async (request, reply) => {
    const query = request.query as { ticket?: string };
    const bearer = deps.authService.extractBearerToken(request.headers.authorization);
    const user = bearer
      ? deps.authService.verifyAccessToken(bearer)
      : deps.authService.consumeStreamTicket(query.ticket);

    if (!user) {
      return sendApiError(
        reply,
        401,
        'UNAUTHORIZED',
        'Provide a valid Bearer JWT or single-use stream ticket',
      );
    }

    if (!hasPermission(user.role, 'alerts:read')) {
      await deps.socService.recordAudit({
        actor: user.username,
        actorRole: user.role,
        action: 'alerts:read',
        resourceType: 'route',
        resourceId: request.url,
        outcome: 'denied',
        details: `Role ${user.role} lacks permission alerts:read for SSE stream`,
      });
      return sendApiError(
        reply,
        403,
        'FORBIDDEN',
        `Role "${user.role}" does not have permission "alerts:read"`,
      );
    }

    const origin = request.headers.origin;
    const corsHeader =
      origin && deps.config.corsOrigins.includes(origin) ? origin : undefined;

    reply.hijack();
    const rawRes = reply.raw;
    rawRes.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
      'Cross-Origin-Resource-Policy': 'same-site',
      ...(corsHeader ? { 'Access-Control-Allow-Origin': corsHeader, Vary: 'Origin' } : {}),
    });

    const clientId = crypto.randomUUID();
    const removeClient = deps.sseHub.addClient(clientId, rawRes);

    request.raw.on('close', removeClient);
    rawRes.on('close', removeClient);
    rawRes.on('error', removeClient);

    const metrics = await deps.socService.getMetrics();
    const initialEvent = {
      type: 'metrics.updated' as const,
      timestamp: metrics.generatedAt,
      data: metrics,
    };
    rawRes.write(`event: metrics.updated\ndata: ${JSON.stringify(initialEvent)}\n\n`);
  });
};
