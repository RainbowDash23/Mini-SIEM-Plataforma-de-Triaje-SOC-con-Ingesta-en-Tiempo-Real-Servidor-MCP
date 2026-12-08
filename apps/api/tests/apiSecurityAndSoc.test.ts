import crypto from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp, SentinelOpsAppContext } from '../src/app.js';
import { loadConfig } from '../src/config/env.js';

const TEST_INGEST_KEY = 'sentinelops_test_ingest_key_2026_very_secure';
const TEST_INGEST_SHA256 = crypto
  .createHash('sha256')
  .update(TEST_INGEST_KEY, 'utf8')
  .digest('hex');

const createTestContext = async (seedDemo = false): Promise<SentinelOpsAppContext> => {
  const config = loadConfig({
    NODE_ENV: 'test',
    DEMO_MODE: 'true',
    STORAGE_MODE: 'memory',
    JWT_SECRET: 'test-jwt-secret-with-more-than-thirty-two-characters-ok',
    INGEST_API_KEY_SHA256: TEST_INGEST_SHA256,
    DEMO_ANALYST_PASSWORD: 'AnalystTestPassword!1',
    DEMO_LEAD_PASSWORD: 'LeadTestPassword!1',
    DEMO_ADMIN_PASSWORD: 'AdminTestPassword!1',
  });
  return createApp({ config, seedDemo, logger: false });
};

describe('SentinelOps API — Security, Auth/RBAC, Ingest, Correlation & SOC Workflow', () => {
  let ctx: SentinelOpsAppContext | null = null;

  afterEach(async () => {
    if (ctx) {
      await ctx.shutdown();
      ctx = null;
    }
  });

  it('serves /api/v1/health and /api/v1/openapi.json with security headers', async () => {
    ctx = await createTestContext(false);

    const healthRes = await ctx.app.inject({ method: 'GET', url: '/api/v1/health' });
    expect(healthRes.statusCode).toBe(200);
    expect(healthRes.headers['x-content-type-options']).toBe('nosniff');
    expect(healthRes.headers['x-frame-options']).toBe('DENY');
    expect(healthRes.headers['content-security-policy']).toContain("default-src 'none'");

    const healthBody = healthRes.json();
    expect(healthBody.status).toBe('ok');
    expect(healthBody.storage.mode).toBe('memory');
    expect(healthBody.detection.rulesLoaded).toBeGreaterThanOrEqual(5);

    const openApiRes = await ctx.app.inject({ method: 'GET', url: '/api/v1/openapi.json' });
    expect(openApiRes.statusCode).toBe(200);
    const spec = openApiRes.json();
    expect(spec.openapi).toBe('3.1.0');
    expect(spec.paths['/events/ingest']).toBeDefined();
  });

  it('enforces SHA-256 timingSafeEqual API key on /api/v1/events/ingest', async () => {
    ctx = await createTestContext(false);

    const missingKey = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/events/ingest',
      payload: {
        source: 'http_nginx',
        eventType: 'http_waf_alert',
        sourceIp: '192.0.2.50',
        rawPayload: `GET /?q=' OR 1=1 -- HTTP/1.1`,
      },
    });
    expect(missingKey.statusCode).toBe(401);

    const wrongKey = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/events/ingest',
      headers: { 'x-api-key': 'wrong-key-value' },
      payload: {
        source: 'http_nginx',
        eventType: 'http_waf_alert',
        sourceIp: '192.0.2.50',
        rawPayload: `GET /?q=' OR 1=1 -- HTTP/1.1`,
      },
    });
    expect(wrongKey.statusCode).toBe(401);

    const validRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/events/ingest',
      headers: { 'x-api-key': TEST_INGEST_KEY },
      payload: {
        source: 'http_nginx',
        eventType: 'http_waf_alert',
        sourceIp: '192.0.2.50',
        targetIp: '10.20.2.15',
        rawPayload: `GET /?q=' OR 1=1 -- &x=<script>alert(1)</script> HTTP/1.1`,
      },
    });
    expect(validRes.statusCode).toBe(202);
    const body = validRes.json();
    expect(body.ingestedCount).toBe(1);
    expect(body.alertsCreated).toBe(1);
    expect(body.alerts[0].mitre.techniqueId).toBe('T1190');
  });

  it('enforces JWT authentication and RBAC across analyst, lead, and admin roles', async () => {
    ctx = await createTestContext(true);

    const unauth = await ctx.app.inject({ method: 'GET', url: '/api/v1/alerts' });
    expect(unauth.statusCode).toBe(401);

    const loginAnalyst = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { username: 'analyst', password: 'AnalystTestPassword!1' },
    });
    expect(loginAnalyst.statusCode).toBe(200);
    const analystToken = loginAnalyst.json().accessToken as string;

    // Analyst can read alerts, cannot read audit log or admin status
    const analystAlerts = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/alerts',
      headers: { authorization: `Bearer ${analystToken}` },
    });
    expect(analystAlerts.statusCode).toBe(200);

    const analystAudit = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/audit',
      headers: { authorization: `Bearer ${analystToken}` },
    });
    expect(analystAudit.statusCode).toBe(403);

    const loginLead = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { username: 'lead', password: 'LeadTestPassword!1' },
    });
    const leadToken = loginLead.json().accessToken as string;

    // Lead can read audit, cannot read admin status
    expect(
      (
        await ctx.app.inject({
          method: 'GET',
          url: '/api/v1/audit',
          headers: { authorization: `Bearer ${leadToken}` },
        })
      ).statusCode,
    ).toBe(200);

    expect(
      (
        await ctx.app.inject({
          method: 'GET',
          url: '/api/v1/admin/status',
          headers: { authorization: `Bearer ${leadToken}` },
        })
      ).statusCode,
    ).toBe(403);

    const loginAdmin = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { username: 'admin', password: 'AdminTestPassword!1' },
    });
    const adminToken = loginAdmin.json().accessToken as string;

    expect(
      (
        await ctx.app.inject({
          method: 'GET',
          url: '/api/v1/admin/status',
          headers: { authorization: `Bearer ${adminToken}` },
        })
      ).statusCode,
    ).toBe(200);
  });

  it('enforces valid SOC state transitions, computes MTTA/MTTR, and correlates IPs', async () => {
    ctx = await createTestContext(false);

    const leadSession = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/demo-session',
      payload: { role: 'lead' },
    });
    const leadToken = leadSession.json().accessToken as string;

    // Trigger SSH brute force via simulator
    const simRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/simulator/trigger',
      headers: { authorization: `Bearer ${leadToken}` },
      payload: { scenario: 'ssh_brute_force', sourceIp: '185.220.101.99' },
    });
    expect(simRes.statusCode).toBe(202);
    const alertId = simRes.json().alertsCreated[0].id as string;
    const incidentId = simRes.json().alertsCreated[0].incidentId as string;

    // Invalid direct transition new -> resolved MUST be rejected (409)
    const invalidTransition = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/v1/alerts/${alertId}/status`,
      headers: { authorization: `Bearer ${leadToken}` },
      payload: { status: 'resolved' },
    });
    expect(invalidTransition.statusCode).toBe(409);

    // Valid progression: new -> triaging -> investigating -> contained -> resolved
    for (const status of ['triaging', 'investigating', 'contained', 'resolved'] as const) {
      const res = await ctx.app.inject({
        method: 'PATCH',
        url: `/api/v1/alerts/${alertId}/status`,
        headers: { authorization: `Bearer ${leadToken}` },
        payload: { status, reason: `Transitioned to ${status}` },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().alert.status).toBe(status);
    }

    // Add forensic note
    const noteRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/v1/incidents/${incidentId}/notes`,
      headers: { authorization: `Bearer ${leadToken}` },
      payload: { content: 'Verified no successful SSH sessions from 185.220.101.99' },
    });
    expect(noteRes.statusCode).toBe(201);

    // Check IP correlation
    const corrRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/correlations/185.220.101.99',
      headers: { authorization: `Bearer ${leadToken}` },
    });
    expect(corrRes.statusCode).toBe(200);
    const corr = corrRes.json().correlation;
    expect(corr.ip).toBe('185.220.101.99');
    expect(corr.totalAlerts).toBeGreaterThanOrEqual(1);
    expect(corr.riskScore).toBeGreaterThan(0);

    // Check MTTA & MTTR are computed
    const metricsRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/metrics',
      headers: { authorization: `Bearer ${leadToken}` },
    });
    expect(metricsRes.statusCode).toBe(200);
    const metrics = metricsRes.json().metrics;
    expect(metrics.mttaSeconds).not.toBeNull();
    expect(metrics.mttrSeconds).not.toBeNull();
  });
});
