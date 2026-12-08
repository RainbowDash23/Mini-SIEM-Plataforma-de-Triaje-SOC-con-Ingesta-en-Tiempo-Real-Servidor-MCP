import type { FastifyReply, FastifyRequest } from 'fastify';
import { AuthenticatedUser } from '@sentinelops/shared';
import { AuthService } from '../security/jwtAuth.js';
import { hasPermission, SocPermission } from '../security/rbac.js';
import { SlidingWindowRateLimiter } from '../security/rateLimiter.js';
import { DomainError, SocService } from '../services/socService.js';

export const sendApiError = (
  reply: FastifyReply,
  statusCode: number,
  code: string,
  message: string,
  details?: unknown,
): FastifyReply => {
  return reply.status(statusCode).send({
    error: {
      code,
      message,
      ...(details !== undefined ? { details } : {}),
    },
  });
};

export const enforceRateLimit = (
  request: FastifyRequest,
  reply: FastifyReply,
  limiter: SlidingWindowRateLimiter,
  bucket: string,
  maxRequests: number,
): boolean => {
  const clientIp = request.ip || 'unknown';
  const result = limiter.check(`${bucket}:${clientIp}`, maxRequests);

  reply.header('X-RateLimit-Limit', String(result.limit));
  reply.header('X-RateLimit-Remaining', String(result.remaining));
  reply.header('X-RateLimit-Reset', String(result.resetAtEpochSeconds));

  if (!result.allowed) {
    reply.header('Retry-After', String(Math.max(1, result.resetAtEpochSeconds - Math.floor(Date.now() / 1000))));
    sendApiError(reply, 429, 'RATE_LIMIT_EXCEEDED', 'Too many requests, please retry later');
    return false;
  }
  return true;
};

export const requireAuthUser = async (
  request: FastifyRequest,
  reply: FastifyReply,
  authService: AuthService,
  socService: SocService,
  requiredPermission?: SocPermission,
): Promise<AuthenticatedUser | null> => {
  const token = authService.extractBearerToken(request.headers.authorization);
  if (!token) {
    sendApiError(reply, 401, 'UNAUTHORIZED', 'Missing or malformed Bearer token');
    return null;
  }

  const user = authService.verifyAccessToken(token);
  if (!user) {
    sendApiError(reply, 401, 'UNAUTHORIZED', 'Invalid or expired access token');
    return null;
  }

  if (requiredPermission && !hasPermission(user.role, requiredPermission)) {
    await socService.recordAudit({
      actor: user.username,
      actorRole: user.role,
      action: requiredPermission,
      resourceType: 'route',
      resourceId: request.url,
      outcome: 'denied',
      details: `Role ${user.role} lacks permission ${requiredPermission}`,
    });
    sendApiError(
      reply,
      403,
      'FORBIDDEN',
      `Role "${user.role}" does not have permission "${requiredPermission}"`,
    );
    return null;
  }

  return user;
};

export const handleDomainError = (reply: FastifyReply, error: unknown): FastifyReply => {
  if (error instanceof DomainError) {
    return sendApiError(reply, error.statusCode, error.code, error.message);
  }
  return sendApiError(reply, 500, 'INTERNAL_ERROR', 'Unexpected internal server error');
};
