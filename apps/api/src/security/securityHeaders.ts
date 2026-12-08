import type { FastifyInstance } from 'fastify';

export const registerSecurityHeadersAndCors = (
  app: FastifyInstance,
  allowedOrigins: readonly string[],
): void => {
  const originSet = new Set(allowedOrigins);

  app.addHook('onRequest', async (request, reply) => {
    const origin = request.headers.origin;
    if (origin && originSet.has(origin)) {
      reply.header('Access-Control-Allow-Origin', origin);
      reply.header('Vary', 'Origin');
      reply.header('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
      reply.header(
        'Access-Control-Allow-Headers',
        'Content-Type, Authorization, X-API-Key, Cache-Control',
      );
      reply.header('Access-Control-Max-Age', '600');
    }

    if (request.method === 'OPTIONS') {
      if (origin && !originSet.has(origin)) {
        return reply.status(403).send({
          error: {
            code: 'CORS_ORIGIN_DENIED',
            message: 'Origin is not permitted by CORS policy',
          },
        });
      }
      return reply.status(204).send();
    }
  });

  app.addHook('onSend', async (request, reply, payload) => {
    reply.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    reply.header('Cross-Origin-Resource-Policy', 'same-site');

    if (!request.url.startsWith('/api/v1/stream')) {
      reply.header('Cache-Control', 'no-store');
    }

    return payload;
  });
};
