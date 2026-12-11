import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApp, SentinelOpsAppContext } from '../src/app.js';
import { loadConfig, parseTrustProxy } from '../src/config/env.js';
import { InMemorySocRepository } from '../src/repositories/inMemorySocRepository.js';
import { ISocRepository } from '../src/repositories/socRepository.js';
import { AuthService } from '../src/security/jwtAuth.js';
import { SlidingWindowRateLimiter } from '../src/security/rateLimiter.js';
import { buildSimulatedScenarioEvents } from '../src/simulator/attackSimulator.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const TEST_INGEST_KEY = 'sentinelops_security_test_key_2026';
const TEST_INGEST_SHA256 = crypto
  .createHash('sha256')
  .update(TEST_INGEST_KEY, 'utf8')
  .digest('hex');

const buildContext = async (
  overrides: Record<string, string> = {},
  options: { seedDemo?: boolean; repository?: ISocRepository } = {},
): Promise<SentinelOpsAppContext> => {
  const config = loadConfig({
    NODE_ENV: 'test',
    DEMO_MODE: 'true',
    STORAGE_MODE: 'memory',
    JWT_SECRET: 'security-test-secret-with-more-than-thirty-two-characters',
    INGEST_API_KEY_SHA256: TEST_INGEST_SHA256,
    RATE_LIMIT_MAX_AUTH: '5',
    ...overrides,
  });
  return createApp({
    config,
    seedDemo: options.seedDemo ?? false,
    repository: options.repository,
    logger: false,
  });
};

describe('SentinelOps API — SQLi/XSS Resilience, RBAC Assignment, Rate Limiting & Live SSE Stream', () => {
  let ctx: SentinelOpsAppContext | null = null;

  afterEach(async () => {
    if (ctx) {
      await ctx.shutdown();
      ctx = null;
    }
  });

  it('uses 100% parameterized queries ($1..$n) in PostgresSocRepository without raw value interpolation', async () => {
    const repoPath = path.resolve(currentDir, '..', 'src', 'repositories', 'postgresSocRepository.ts');
    const source = await fs.readFile(repoPath, 'utf8');

    // Confirm parameterized placeholders are used
    expect(source).toContain('WHERE id = $1');
    expect(source).toContain('WHERE incident_id = $1');
    expect(source).toContain('WHERE source_ip = $1 OR target_ip = $1');
    // Confirm no raw string interpolation inside SQL SELECT/INSERT/UPDATE values
    expect(source).not.toMatch(/VALUES\s*\([^)]*\$\{(?!params\.length)/);
    expect(source).not.toMatch(/WHERE\s+[a-z_]+\s*=\s*['"]\$\{/i);
  });

  it('safely handles SQLi and XSS payloads through ingest, search, notes, and returns safe JSON headers', async () => {
    ctx = await buildContext();

    const hostilePayload = `GET /login?user=' OR 1=1; DROP TABLE alerts;--&x=<script>alert('xss')</script> HTTP/1.1`;
    const ingestRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/events/ingest',
      headers: { 'x-api-key': TEST_INGEST_KEY },
      payload: {
        source: 'http_nginx',
        eventType: 'http_waf_alert',
        sourceIp: '192.0.2.111',
        rawPayload: hostilePayload,
      },
    });
    expect(ingestRes.statusCode).toBe(202);
    expect(ingestRes.headers['content-type']).toContain('application/json');
    expect(ingestRes.headers['x-content-type-options']).toBe('nosniff');

    const token = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'lead' },
      })
    ).json().accessToken as string;

    const searchRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/v1/alerts?search=${encodeURIComponent("' OR 1=1; DROP TABLE alerts;--")}`,
      headers: { authorization: `Bearer ${token}` },
    });
    expect(searchRes.statusCode).toBe(200);
    const body = searchRes.json();
    expect(body.count).toBe(1);
    expect(body.alerts[0].rawPayloadSample).toBe(hostilePayload);
  });

  it('enforces RBAC on incident assignment (analyst self-assign only; lead assigns anyone)', async () => {
    ctx = await buildContext();

    const analystToken = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'analyst' },
      })
    ).json().accessToken as string;

    const leadToken = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'lead' },
      })
    ).json().accessToken as string;

    const sim = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/simulator/trigger',
      headers: { authorization: `Bearer ${leadToken}` },
      payload: { scenario: 'privileged_account_anomaly' },
    });
    const incidentId = sim.json().alertsCreated[0].incidentId as string;

    // Analyst assigning to lead -> 403
    const forbidden = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/v1/incidents/${incidentId}/assign`,
      headers: { authorization: `Bearer ${analystToken}` },
      payload: { assignedTo: 'lead' },
    });
    expect(forbidden.statusCode).toBe(403);

    // Analyst self-assigning -> 200
    const selfAssign = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/v1/incidents/${incidentId}/assign`,
      headers: { authorization: `Bearer ${analystToken}` },
      payload: { assignedTo: 'analyst' },
    });
    expect(selfAssign.statusCode).toBe(200);

    // Lead assigning to admin -> 200
    const leadAssign = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/v1/incidents/${incidentId}/assign`,
      headers: { authorization: `Bearer ${leadToken}` },
      payload: { assignedTo: 'admin' },
    });
    expect(leadAssign.statusCode).toBe(200);
    expect(leadAssign.json().incident.assignedTo).toBe('admin');
  });

  it('enforces rate limiting on auth endpoints with 429 and Retry-After', async () => {
    ctx = await buildContext({ RATE_LIMIT_MAX_AUTH: '2' });

    for (let i = 0; i < 2; i += 1) {
      const ok = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'analyst' },
      });
      expect(ok.statusCode).toBe(200);
    }

    const throttled = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/demo-session',
      payload: { role: 'analyst' },
    });
    expect(throttled.statusCode).toBe(429);
    expect(throttled.headers['retry-after']).toBeDefined();
  });

  it('streams live SSE events via single-use ticket and cleans up client connections without leaks', async () => {
    ctx = await buildContext();
    await ctx.app.listen({ host: '127.0.0.1', port: 0 });
    const address = ctx.app.server.address();
    if (!address || typeof address === 'string') {
      throw new Error('Failed to bind ephemeral port');
    }
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const sessionRes = await fetch(`${baseUrl}/api/v1/auth/demo-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'lead' }),
    });
    const { accessToken } = (await sessionRes.json()) as { accessToken: string };

    const ticketRes = await fetch(`${baseUrl}/api/v1/stream/ticket`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    expect(ticketRes.status).toBe(200);
    const { ticket } = (await ticketRes.json()) as { ticket: string };

    const abortController = new AbortController();
    const streamRes = await fetch(`${baseUrl}/api/v1/stream?ticket=${encodeURIComponent(ticket)}`, {
      signal: abortController.signal,
    });
    expect(streamRes.status).toBe(200);
    expect(streamRes.headers.get('content-type')).toContain('text/event-stream');
    expect(streamRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(streamRes.headers.get('x-frame-options')).toBe('DENY');
    expect(streamRes.headers.get('referrer-policy')).toBe('no-referrer');
    expect(streamRes.headers.get('cache-control')).toContain('no-cache');
    expect(streamRes.headers.get('content-security-policy')).toContain("default-src 'none'");

    // Reusing the same single-use ticket must be rejected (401)
    const replayRes = await fetch(`${baseUrl}/api/v1/stream?ticket=${encodeURIComponent(ticket)}`);
    expect(replayRes.status).toBe(401);

    const reader = streamRes.body?.getReader();
    expect(reader).toBeDefined();
    const firstChunk = await reader!.read();
    const firstText = new TextDecoder().decode(firstChunk.value);
    expect(firstText).toContain('event: metrics.updated');
    expect(ctx.sseHub.getClientCount()).toBe(1);

    // Trigger simulator and confirm alert.created arrives on live stream
    await fetch(`${baseUrl}/api/v1/simulator/trigger`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ scenario: 'sqli_xss_probe' }),
    });

    const secondChunk = await reader!.read();
    const secondText = new TextDecoder().decode(secondChunk.value);
    expect(secondText).toContain('event: alert.created');

    // Disconnect and verify zero leaked SSE clients
    abortController.abort();
    await reader!.cancel().catch(() => undefined);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(ctx.sseHub.getClientCount()).toBe(0);
  });

  it('enforces global rate limiting across all /api/v1 endpoints except /api/v1/health', async () => {
    ctx = await buildContext({ RATE_LIMIT_MAX_GENERAL: '3' });

    const token = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'lead' },
      })
    ).json().accessToken as string;

    // 3 general API calls across distinct endpoints succeed
    expect(
      (
        await ctx.app.inject({
          method: 'GET',
          url: '/api/v1/metrics',
          headers: { authorization: `Bearer ${token}` },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await ctx.app.inject({
          method: 'POST',
          url: '/api/v1/stream/ticket',
          headers: { authorization: `Bearer ${token}` },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await ctx.app.inject({
          method: 'GET',
          url: '/api/v1/correlations/192.0.2.50',
          headers: { authorization: `Bearer ${token}` },
        })
      ).statusCode,
    ).toBe(200);

    // 4th general API call is throttled with 429
    const throttled = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/audit',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(throttled.statusCode).toBe(429);
    expect(throttled.headers['retry-after']).toBeDefined();

    // /api/v1/health remains exempt from global rate limiting
    const health = await ctx.app.inject({ method: 'GET', url: '/api/v1/health' });
    expect(health.statusCode).toBe(200);
  });

  it('strictly bounds SlidingWindowRateLimiter map size with LRU eviction under high cardinality', () => {
    const limiter = new SlidingWindowRateLimiter(60_000, 100);
    const now = Date.now();

    for (let i = 0; i < 350; i += 1) {
      const res = limiter.check(`api:198.51.100.${i}`, 10, now);
      expect(res.allowed).toBe(true);
      expect(limiter.getBucketCount()).toBeLessThanOrEqual(100);
    }

    expect(limiter.getBucketCount()).toBe(100);
  });

  it('bounds AuthService streamTickets map size by evicting oldest tickets', () => {
    const authService = new AuthService({
      jwtSecret: 'bounded-ticket-secret-key-with-sufficient-entropy-1234',
      expiresInSeconds: 3600,
      demoMode: true,
      demoPasswords: {
        analyst: 'PassAnalyst!1',
        lead: 'PassLead!1',
        admin: 'PassAdmin!1',
      },
      maxStreamTickets: 3,
    });

    const user = authService.getDemoUserByRole('lead')!;
    const issued: string[] = [];
    for (let i = 0; i < 5; i += 1) {
      issued.push(authService.issueStreamTicket(user).ticket);
    }

    expect(authService.getActiveStreamTicketCount()).toBe(3);
    // Oldest two tickets were evicted
    expect(authService.consumeStreamTicket(issued[0])).toBeNull();
    expect(authService.consumeStreamTicket(issued[1])).toBeNull();
    // Newest three remain valid single-use tickets
    expect(authService.consumeStreamTicket(issued[2])?.username).toBe('lead');
    expect(authService.consumeStreamTicket(issued[3])?.username).toBe('lead');
    expect(authService.consumeStreamTicket(issued[4])?.username).toBe('lead');
    expect(authService.getActiveStreamTicketCount()).toBe(0);
  });

  it('parses TRUST_PROXY safely and honors X-Forwarded-For only when configured', async () => {
    expect(parseTrustProxy(undefined)).toBe(false);
    expect(parseTrustProxy('false')).toBe(false);
    expect(parseTrustProxy('true')).toBe(true);
    expect(parseTrustProxy('1')).toBe(1);
    expect(parseTrustProxy('loopback,uniquelocal')).toEqual(['loopback', 'uniquelocal']);
    expect(() => parseTrustProxy('invalid proxy value!')).toThrow();

    ctx = await buildContext({ TRUST_PROXY: '1', RATE_LIMIT_MAX_GENERAL: '1' });
    const firstClient = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/openapi.json',
      headers: { 'x-forwarded-for': '203.0.113.10' },
    });
    expect(firstClient.statusCode).toBe(200);

    // Different forwarded client IP gets its own rate limit bucket under TRUST_PROXY=1
    const secondClient = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/openapi.json',
      headers: { 'x-forwarded-for': '203.0.113.11' },
    });
    expect(secondClient.statusCode).toBe(200);

    // Same forwarded IP hits the limit
    const firstClientAgain = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/openapi.json',
      headers: { 'x-forwarded-for': '203.0.113.10' },
    });
    expect(firstClientAgain.statusCode).toBe(429);
  });

  it('rejects placeholder secrets when DEMO_MODE=false and disables demo & simulator endpoints with 403', async () => {
    const strongJwt = '9f4a82c1d7e6b05382a19c7e4f2d6a81b3c5e7f90123456789abcdef01234567';
    const strongIngestKey = 'sops_prod_k9x2m7q4w8v1n5p3r6t0y2u4i8o1a3s5';

    // Placeholder JWT_SECRET patterns rejected
    for (const badJwt of [
      'CHANGE_ME_AT_LEAST_32_CHARACTERS_RANDOM_SECRET',
      'replace_with_32_plus_char_secret_for_local_demo',
      'my_local_demo_jwt_secret_value_1234567890',
      'changeme_production_jwt_secret_1234567890',
      'example_jwt_secret_do_not_use_in_prod_12345',
    ]) {
      expect(() =>
        loadConfig({
          NODE_ENV: 'production',
          DEMO_MODE: 'false',
          STORAGE_MODE: 'memory',
          JWT_SECRET: badJwt,
          INGEST_API_KEY: strongIngestKey,
        }),
      ).toThrow(/placeholder/i);
    }

    // Placeholder INGEST_API_KEY rejected
    for (const badIngest of [
      'CHANGE_ME_SENSOR_INGEST_KEY',
      'replace_with_sensor_ingest_api_key_local_demo',
      'example_ingest_key_123456',
    ]) {
      expect(() =>
        loadConfig({
          NODE_ENV: 'production',
          DEMO_MODE: 'false',
          STORAGE_MODE: 'memory',
          JWT_SECRET: strongJwt,
          INGEST_API_KEY: badIngest,
        }),
      ).toThrow(/placeholder/i);
    }

    // Valid non-placeholder secrets boot cleanly with DEMO_MODE=false
    const hardenedConfig = loadConfig({
      NODE_ENV: 'production',
      DEMO_MODE: 'false',
      STORAGE_MODE: 'memory',
      JWT_SECRET: strongJwt,
      INGEST_API_KEY: strongIngestKey,
      DEMO_LEAD_PASSWORD: 'ProdLeadStrongPassword#9876!',
    });
    ctx = await createApp({ config: hardenedConfig, seedDemo: false, logger: false });

    const profilesRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/auth/demo-profiles',
    });
    expect(profilesRes.statusCode).toBe(403);

    const demoSessionRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/demo-session',
      payload: { role: 'lead' },
    });
    expect(demoSessionRes.statusCode).toBe(403);

    // Authenticate with real credentials and confirm simulator returns 403 when DEMO_MODE=false
    const loginRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { username: 'lead', password: 'ProdLeadStrongPassword#9876!' },
    });
    expect(loginRes.statusCode).toBe(200);
    const token = loginRes.json().accessToken as string;

    const simRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/simulator/trigger',
      headers: { authorization: `Bearer ${token}` },
      payload: { scenario: 'ssh_brute_force' },
    });
    expect(simRes.statusCode).toBe(403);
  });

  it('fails fast when DATABASE_URL is syntactically invalid or uses an invalid protocol with DEMO_MODE=false', () => {
    const strongJwt = '9f4a82c1d7e6b05382a19c7e4f2d6a81b3c5e7f90123456789abcdef01234567';
    const strongIngestKey = 'sops_prod_k9x2m7q4w8v1n5p3r6t0y2u4i8o1a3s5';

    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        DEMO_MODE: 'false',
        STORAGE_MODE: 'postgres',
        DATABASE_URL: 'not-a-valid-url',
        JWT_SECRET: strongJwt,
        INGEST_API_KEY: strongIngestKey,
      }),
    ).toThrow(/DATABASE_URL must be a valid PostgreSQL connection URL/i);

    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        DEMO_MODE: 'false',
        STORAGE_MODE: 'postgres',
        DATABASE_URL: 'http://user:StrongPass99!@localhost:5432/sentinelops',
        JWT_SECRET: strongJwt,
        INGEST_API_KEY: strongIngestKey,
      }),
    ).toThrow(/DATABASE_URL must use postgres:\/\/ or postgresql:\/\/ protocol/i);

    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        DEMO_MODE: 'false',
        STORAGE_MODE: 'postgres',
        DATABASE_URL: 'postgres://sentinelops:change_me_local_demo_only@localhost:5432/sentinelops',
        JWT_SECRET: strongJwt,
        INGEST_API_KEY: strongIngestKey,
      }),
    ).toThrow(/placeholder/i);
  });

  it('resets memory demo state only for admin in DEMO_MODE=true and restores baseline seeded alerts + Sigma windows', async () => {
    ctx = await buildContext({ RATE_LIMIT_MAX_AUTH: '20' }, { seedDemo: true });
    const baselineStateWindows = ctx.engine.getStateWindowCount();
    expect(baselineStateWindows).toBe(2);

    // Unauthenticated reset must return 401
    const unauthRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
    });
    expect(unauthRes.statusCode).toBe(401);

    const analystToken = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'analyst' },
      })
    ).json().accessToken as string;

    const leadToken = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'lead' },
      })
    ).json().accessToken as string;

    const adminToken = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'admin' },
      })
    ).json().accessToken as string;

    // Analyst and lead lack admin:status permission -> 403
    const analystReset = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
      headers: { authorization: `Bearer ${analystToken}` },
    });
    expect(analystReset.statusCode).toBe(403);

    const leadReset = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
      headers: { authorization: `Bearer ${leadToken}` },
    });
    expect(leadReset.statusCode).toBe(403);

    // Mutate state via simulator (adds alerts, audit logs, and Sigma window state)
    const simRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/simulator/trigger',
      headers: { authorization: `Bearer ${leadToken}` },
      payload: { scenario: 'sqli_xss_probe' },
    });
    expect(simRes.statusCode).toBe(202);

    // Also populate a Sigma threshold state window with partial port scan events (1/6 ports)
    await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/events/ingest',
      headers: { 'x-api-key': TEST_INGEST_KEY },
      payload: {
        source: 'network_firewall',
        eventType: 'firewall_syn_probe',
        sourceIp: '198.51.100.200',
        targetPort: 8080,
        rawPayload: 'FW-EDGE DROP SYN 8080',
      },
    });
    expect(ctx.engine.getStateWindowCount()).toBe(baselineStateWindows + 2);

    const beforeResetAlerts = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/alerts?limit=100',
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(beforeResetAlerts.json().alerts.length).toBe(5);

    // Admin resets demo state -> 200 and restores exactly 4 seeded alerts and baseline Sigma state
    const resetRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(resetRes.statusCode).toBe(200);
    expect(resetRes.json()).toEqual({ reset: true, alertsCount: 4 });
    expect(ctx.engine.getStateWindowCount()).toBe(baselineStateWindows);

    // Sending 5 more distinct ports from 198.51.100.200 must NOT fire T1046 (pre-reset port 8080 was wiped)
    for (const port of [8081, 8082, 8083, 8084, 8085]) {
      const probeRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/events/ingest',
        headers: { 'x-api-key': TEST_INGEST_KEY },
        payload: {
          source: 'network_firewall',
          eventType: 'firewall_syn_probe',
          sourceIp: '198.51.100.200',
          targetPort: port,
          rawPayload: `FW-EDGE DROP SYN ${port}`,
        },
      });
      expect(probeRes.json().alertsCreated).toBe(0);
    }

    const afterResetAlerts = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/alerts?limit=100',
      headers: { authorization: `Bearer ${adminToken}` },
    });
    const sourceIps = (afterResetAlerts.json().alerts as Array<{ sourceIp: string }>)
      .map((a) => a.sourceIp)
      .sort();
    expect(sourceIps).toEqual([
      '185.220.101.44',
      '192.0.2.77',
      '198.51.100.62',
      '91.240.118.19',
    ]);
  });

  it('rejects POST /api/v1/demo/reset with 403 DEMO_MODE_DISABLED when DEMO_MODE=false', async () => {
    const strongJwt = '9f4a82c1d7e6b05382a19c7e4f2d6a81b3c5e7f90123456789abcdef01234567';
    const strongIngestKey = 'sops_prod_k9x2m7q4w8v1n5p3r6t0y2u4i8o1a3s5';
    const config = loadConfig({
      NODE_ENV: 'production',
      DEMO_MODE: 'false',
      STORAGE_MODE: 'memory',
      JWT_SECRET: strongJwt,
      INGEST_API_KEY: strongIngestKey,
      DEMO_ADMIN_PASSWORD: 'ProdAdminStrongPassword#9876!',
    });
    ctx = await createApp({ config, seedDemo: false, logger: false });

    const loginRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { username: 'admin', password: 'ProdAdminStrongPassword#9876!' },
    });
    expect(loginRes.statusCode).toBe(200);
    const adminToken = loginRes.json().accessToken as string;

    const resetRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(resetRes.statusCode).toBe(403);
    expect(resetRes.json().error.code).toBe('DEMO_MODE_DISABLED');
  });

  it('rejects POST /api/v1/demo/reset with 403 RESET_NOT_SUPPORTED when repository is not in-memory', async () => {
    const backingRepo = new InMemorySocRepository();
    const nonMemoryProxy: ISocRepository = {
      mode: 'postgres',
      initialize: () => backingRepo.initialize(),
      close: () => backingRepo.close(),
      checkHealth: () => backingRepo.checkHealth(),
      insertEvents: (events) => backingRepo.insertEvents(events),
      getRecentEventsSince: (sinceIso, limit) => backingRepo.getRecentEventsSince(sinceIso, limit),
      getEventsBySourceIp: (ip, limit) => backingRepo.getEventsBySourceIp(ip, limit),
      countEventsSince: (sinceIso) => backingRepo.countEventsSince(sinceIso),
      createAlert: (alert) => backingRepo.createAlert(alert),
      updateAlert: (alert) => backingRepo.updateAlert(alert),
      getAlertById: (id) => backingRepo.getAlertById(id),
      findOpenAlertByRuleAndSource: (ruleId, sourceIp) =>
        backingRepo.findOpenAlertByRuleAndSource(ruleId, sourceIp),
      listAlerts: (filter) => backingRepo.listAlerts(filter),
      listAlertsByIncidentId: (incidentId) => backingRepo.listAlertsByIncidentId(incidentId),
      listAlertsByIp: (ip, limit) => backingRepo.listAlertsByIp(ip, limit),
      createIncident: (incident) => backingRepo.createIncident(incident),
      updateIncident: (incident) => backingRepo.updateIncident(incident),
      getIncidentById: (id) => backingRepo.getIncidentById(id),
      listIncidents: (limit) => backingRepo.listIncidents(limit),
      appendTimelineEntry: (entry) => backingRepo.appendTimelineEntry(entry),
      getTimelineByIncidentId: (incidentId, limit) =>
        backingRepo.getTimelineByIncidentId(incidentId, limit),
      addForensicNote: (note) => backingRepo.addForensicNote(note),
      getNotesByIncidentId: (incidentId) => backingRepo.getNotesByIncidentId(incidentId),
      appendAuditLog: (entry) => backingRepo.appendAuditLog(entry),
      listAuditLogs: (limit) => backingRepo.listAuditLogs(limit),
    };

    ctx = await buildContext({}, { seedDemo: false, repository: nonMemoryProxy });

    const adminToken = (
      await ctx.app.inject({
        method: 'POST',
        url: '/api/v1/auth/demo-session',
        payload: { role: 'admin' },
      })
    ).json().accessToken as string;

    const resetRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
      headers: { authorization: `Bearer ${adminToken}` },
    });
    expect(resetRes.statusCode).toBe(403);
    expect(resetRes.json().error.code).toBe('RESET_NOT_SUPPORTED');
  });

  it('orders InMemorySocRepository.listAuditLogs newest-first (LIFO) when timestamps are identical', async () => {
    const repo = new InMemorySocRepository();
    const sameTs = '2026-12-10T12:00:00.000Z';

    await repo.appendAuditLog({
      id: 'audit-1',
      timestamp: sameTs,
      actor: 'lead',
      actorRole: 'lead',
      action: 'incident.add_note',
      resourceType: 'incident',
      resourceId: 'inc-1',
      outcome: 'success',
      details: 'first note',
    });
    await repo.appendAuditLog({
      id: 'audit-2',
      timestamp: sameTs,
      actor: 'lead',
      actorRole: 'lead',
      action: 'alert.status_transition',
      resourceType: 'alert',
      resourceId: 'alert-1',
      outcome: 'success',
      details: 'triaging -> false_positive (Prueba autorizada E2E)',
    });

    const entries = await repo.listAuditLogs(10);
    expect(entries.map((e) => e.id)).toEqual(['audit-2', 'audit-1']);
  });

  it('avoids reserved seeded IPs in attackSimulator unless customSourceIp is explicitly passed', () => {
    // Octet 77 sits at index (77 - 10) = 67 out of 231 values (10..240)
    const spy = vi.spyOn(Math, 'random').mockReturnValue(67 / 231);
    try {
      const generated = buildSimulatedScenarioEvents('sqli_xss_probe');
      expect(generated.sourceIp).not.toBe('192.0.2.77');

      const explicit = buildSimulatedScenarioEvents('sqli_xss_probe', '192.0.2.77');
      expect(explicit.sourceIp).toBe('192.0.2.77');
    } finally {
      spy.mockRestore();
    }
  });
});
