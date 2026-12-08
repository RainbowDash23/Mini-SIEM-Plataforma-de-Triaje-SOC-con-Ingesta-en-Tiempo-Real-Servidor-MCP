import type { FastifyInstance } from 'fastify';
import { DemoSessionRequestSchema, LoginRequestSchema } from '@sentinelops/shared';
import { AppConfig } from '../config/env.js';
import { AuthService } from '../security/jwtAuth.js';
import { SlidingWindowRateLimiter } from '../security/rateLimiter.js';
import { SocService } from '../services/socService.js';
import { enforceRateLimit, requireAuthUser, sendApiError } from './helpers.js';

export const registerAuthRoutes = (
  app: FastifyInstance,
  deps: {
    config: AppConfig;
    authService: AuthService;
    socService: SocService;
    rateLimiter: SlidingWindowRateLimiter;
  },
): void => {
  app.post('/api/v1/auth/login', async (request, reply) => {
    if (!enforceRateLimit(request, reply, deps.rateLimiter, 'auth', deps.config.rateLimitMaxAuth)) {
      return;
    }

    const parsed = LoginRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Invalid login payload', parsed.error.flatten());
    }

    const user = deps.authService.authenticateCredentials(
      parsed.data.username,
      parsed.data.password,
    );

    if (!user) {
      await deps.socService.recordAudit({
        actor: parsed.data.username,
        actorRole: 'system',
        action: 'auth.login',
        resourceType: 'session',
        resourceId: parsed.data.username,
        outcome: 'denied',
        details: 'Failed credential verification',
      });
      return sendApiError(reply, 401, 'INVALID_CREDENTIALS', 'Invalid username or password');
    }

    const token = deps.authService.issueAccessToken(user);
    await deps.socService.recordAudit({
      actor: user.username,
      actorRole: user.role,
      action: 'auth.login',
      resourceType: 'session',
      resourceId: user.id,
      outcome: 'success',
      details: 'Issued HS256 JWT access token',
    });

    return reply.status(200).send({
      user,
      ...token,
    });
  });

  app.get('/api/v1/auth/demo-profiles', async (_request, reply) => {
    if (!deps.config.demoMode) {
      return sendApiError(reply, 403, 'DEMO_MODE_DISABLED', 'Demo session profiles are disabled');
    }
    return reply.status(200).send({
      demoMode: true,
      profiles: deps.authService.listDemoProfiles(),
    });
  });

  app.post('/api/v1/auth/demo-session', async (request, reply) => {
    if (!enforceRateLimit(request, reply, deps.rateLimiter, 'auth', deps.config.rateLimitMaxAuth)) {
      return;
    }
    if (!deps.config.demoMode) {
      return sendApiError(reply, 403, 'DEMO_MODE_DISABLED', 'Demo sessions are disabled in non-demo mode');
    }

    const parsed = DemoSessionRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return sendApiError(reply, 422, 'VALIDATION_ERROR', 'Invalid demo role requested', parsed.error.flatten());
    }

    const user = deps.authService.getDemoUserByRole(parsed.data.role);
    if (!user) {
      return sendApiError(reply, 404, 'DEMO_PROFILE_NOT_FOUND', 'Requested demo profile does not exist');
    }

    const token = deps.authService.issueAccessToken(user);
    await deps.socService.recordAudit({
      actor: user.username,
      actorRole: user.role,
      action: 'auth.demo_session',
      resourceType: 'session',
      resourceId: user.id,
      outcome: 'success',
      details: `Issued demo JWT for role ${user.role}`,
    });

    return reply.status(200).send({
      user,
      ...token,
    });
  });

  app.get('/api/v1/auth/me', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService);
    if (!user) return;
    return reply.status(200).send({ user });
  });

  app.post('/api/v1/stream/ticket', async (request, reply) => {
    const user = await requireAuthUser(request, reply, deps.authService, deps.socService, 'alerts:read');
    if (!user) return;
    const issued = deps.authService.issueStreamTicket(user);
    return reply.status(200).send(issued);
  });
};
