export const buildOpenApiSpec = (version = '0.1.0'): Record<string, unknown> => ({
  openapi: '3.1.0',
  info: {
    title: 'SentinelOps Mini-SIEM & SOC Triage API',
    version,
    description:
      'Real-time security event ingestion, declarative Sigma detection engine with MITRE ATT&CK mapping, SOC triage workflow, RBAC, SSE live stream, and attack simulation.',
  },
  servers: [{ url: '/api/v1', description: 'API v1 base path' }],
  components: {
    securitySchemes: {
      bearerAuth: {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT',
      },
      ingestApiKey: {
        type: 'apiKey',
        in: 'header',
        name: 'X-API-Key',
      },
    },
    schemas: {
      ApiError: {
        type: 'object',
        required: ['error'],
        properties: {
          error: {
            type: 'object',
            required: ['code', 'message'],
            properties: {
              code: { type: 'string' },
              message: { type: 'string' },
              details: {},
            },
          },
        },
      },
      NormalizedEventInput: {
        type: 'object',
        required: ['source', 'eventType', 'sourceIp', 'rawPayload'],
        properties: {
          occurredAt: { type: 'string', format: 'date-time' },
          source: { type: 'string', enum: ['ssh', 'http_nginx', 'network_firewall', 'auth'] },
          eventType: { type: 'string' },
          severityHint: { type: 'string', enum: ['low', 'medium', 'high', 'critical'] },
          sourceIp: { type: 'string' },
          targetIp: { type: 'string' },
          targetPort: { type: 'integer' },
          username: { type: 'string' },
          httpMethod: { type: 'string' },
          httpPath: { type: 'string' },
          httpStatus: { type: 'integer' },
          rawPayload: { type: 'string' },
        },
      },
      AlertStatusUpdate: {
        type: 'object',
        required: ['status'],
        properties: {
          status: {
            type: 'string',
            enum: ['new', 'triaging', 'investigating', 'contained', 'resolved', 'false_positive'],
          },
          reason: { type: 'string' },
        },
      },
    },
  },
  paths: {
    '/health': {
      get: {
        summary: 'API & storage health check',
        tags: ['System'],
        responses: { '200': { description: 'Healthy status' } },
      },
    },
    '/openapi.json': {
      get: {
        summary: 'OpenAPI 3.1 specification document',
        tags: ['System'],
        responses: { '200': { description: 'OpenAPI 3.1 JSON document' } },
      },
    },
    '/auth/login': {
      post: {
        summary: 'Authenticate SOC user with credentials and issue HS256 JWT',
        tags: ['Auth'],
        responses: {
          '200': { description: 'Authenticated session token' },
          '401': { description: 'Invalid credentials' },
        },
      },
    },
    '/auth/demo-session': {
      post: {
        summary: 'Issue a demo role JWT (enabled only when DEMO_MODE=true)',
        tags: ['Auth'],
        responses: {
          '200': { description: 'Demo session token issued' },
          '403': { description: 'Demo mode disabled' },
        },
      },
    },
    '/auth/me': {
      get: {
        summary: 'Return currently authenticated user claims',
        tags: ['Auth'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Authenticated user' } },
      },
    },
    '/stream/ticket': {
      post: {
        summary: 'Issue single-use short-lived SSE stream ticket',
        tags: ['Stream'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Stream ticket issued' } },
      },
    },
    '/stream': {
      get: {
        summary: 'Real-time Server-Sent Events stream of alerts, incidents and SOC metrics',
        tags: ['Stream'],
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: 'ticket',
            in: 'query',
            required: false,
            schema: { type: 'string' },
            description: 'Single-use ticket from POST /stream/ticket for EventSource clients',
          },
        ],
        responses: { '200': { description: 'text/event-stream' } },
      },
    },
    '/events/ingest': {
      post: {
        summary: 'Ingest one or a batch of normalized security events',
        tags: ['Ingestion'],
        security: [{ ingestApiKey: [] }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/NormalizedEventInput' },
            },
          },
        },
        responses: {
          '202': { description: 'Events ingested and evaluated against Sigma rules' },
          '401': { description: 'Missing or invalid X-API-Key' },
          '422': { description: 'Payload validation error' },
        },
      },
    },
    '/alerts': {
      get: {
        summary: 'List SOC alerts with filters',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'severity', in: 'query', schema: { type: 'string' } },
          { name: 'status', in: 'query', schema: { type: 'string' } },
          { name: 'tactic', in: 'query', schema: { type: 'string' } },
          { name: 'search', in: 'query', schema: { type: 'string' } },
          { name: 'openOnly', in: 'query', schema: { type: 'boolean' } },
          { name: 'limit', in: 'query', schema: { type: 'integer' } },
        ],
        responses: { '200': { description: 'Alerts list' } },
      },
    },
    '/alerts/{id}/status': {
      patch: {
        summary: 'Transition SOC alert status along valid state machine',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/AlertStatusUpdate' },
            },
          },
        },
        responses: {
          '200': { description: 'Updated alert and incident' },
          '409': { description: 'Invalid status transition' },
        },
      },
    },
    '/incidents': {
      get: {
        summary: 'List SOC incidents',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Incidents list' } },
      },
    },
    '/incidents/{id}': {
      get: {
        summary: 'Get full incident detail with timeline, notes, alerts and playbook',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': { description: 'Incident detail' },
          '404': { description: 'Incident not found' },
        },
      },
    },
    '/incidents/{id}/assign': {
      patch: {
        summary: 'Assign incident to an analyst (RBAC: analysts can self-assign; lead/admin can assign anyone)',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Updated incident' }, '403': { description: 'Forbidden' } },
      },
    },
    '/incidents/{id}/notes': {
      post: {
        summary: 'Add a forensic note to an incident',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '201': { description: 'Created forensic note' } },
      },
    },
    '/correlations/{ip}': {
      get: {
        summary: 'Correlate events, alerts, targeted assets and MITRE techniques for an IP address',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'ip', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'IP correlation summary' } },
      },
    },
    '/metrics': {
      get: {
        summary: 'Compute live SOC metrics (open alerts, critical/high, MTTA, MTTR, events/min)',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'SOC metrics' } },
      },
    },
    '/playbooks': {
      get: {
        summary: 'List response playbooks',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Playbooks catalog' } },
      },
    },
    '/rules': {
      get: {
        summary: 'List loaded declarative Sigma detection rules',
        tags: ['SOC'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Sigma rules' } },
      },
    },
    '/audit': {
      get: {
        summary: 'Read immutable SOC audit log (RBAC: lead, admin)',
        tags: ['Audit'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Audit entries' }, '403': { description: 'Forbidden' } },
      },
    },
    '/admin/status': {
      get: {
        summary: 'System & security diagnostics (RBAC: admin only)',
        tags: ['Admin'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Admin diagnostics' }, '403': { description: 'Forbidden' } },
      },
    },
    '/simulator/trigger': {
      post: {
        summary: 'Trigger a safe synthetic attack scenario in demo mode',
        tags: ['Simulator'],
        security: [{ bearerAuth: [] }],
        responses: {
          '202': { description: 'Scenario injected into real ingestion pipeline' },
          '403': { description: 'Demo mode disabled' },
        },
      },
    },
  },
});
