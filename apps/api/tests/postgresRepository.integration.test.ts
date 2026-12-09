import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Alert, AuthenticatedUser, Incident, NormalizedEvent } from '@sentinelops/shared';
import { loadSigmaRulesFromDir } from '../src/detection/ruleLoader.js';
import { SigmaDetectionEngine } from '../src/detection/sigmaEngine.js';
import { PostgresSocRepository } from '../src/repositories/postgresSocRepository.js';
import { PlaybookCatalog } from '../src/services/playbookCatalog.js';
import { DomainError, SocService } from '../src/services/socService.js';
import { SseHub } from '../src/services/sseHub.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(currentDir, '..', 'migrations');
const rulesDir = path.resolve(currentDir, '..', 'rules');

const LEAD_USER: AuthenticatedUser = {
  id: 'usr-lead-integration',
  username: 'lead',
  role: 'lead',
  displayName: 'SOC Lead Integration',
};

const makeIncident = (overrides: Partial<Incident> = {}): Incident => {
  const nowIso = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    title: '[T1190] HTTP SQLi / XSS Probe — 192.0.2.44',
    severity: 'critical',
    status: 'new',
    mitre: {
      tactic: 'Initial Access',
      techniqueId: 'T1190',
      techniqueName: 'Exploit Public-Facing Application',
    },
    primarySourceIp: '192.0.2.44',
    affectedTargets: ['10.20.2.15'],
    createdAt: nowIso,
    updatedAt: nowIso,
    alertIds: [],
    playbookId: 'pb-sqli-xss-probe',
    ...overrides,
  };
};

const makeAlert = (incidentId: string, overrides: Partial<Alert> = {}): Alert => {
  const nowIso = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    incidentId,
    ruleId: 'sigma-http-sqli-xss-probe',
    ruleTitle: 'HTTP SQLi / XSS Probe Detected',
    severity: 'critical',
    status: 'new',
    mitre: {
      tactic: 'Initial Access',
      techniqueId: 'T1190',
      techniqueName: 'Exploit Public-Facing Application',
    },
    sourceIp: '192.0.2.44',
    targetIp: '10.20.2.15',
    username: 'web-anon',
    eventCount: 1,
    firstSeenAt: nowIso,
    lastSeenAt: nowIso,
    createdAt: nowIso,
    summary: 'HTTP SQLi / XSS Probe from 192.0.2.44 (1 correlated events)',
    sampleEventIds: [crypto.randomUUID()],
    rawPayloadSample: `192.0.2.44 "GET /search?q=<script>alert(1)</script> HTTP/1.1" 403`,
    playbookId: 'pb-sqli-xss-probe',
    ...overrides,
  };
};

describe('PostgresSocRepository & SocService — Real PostgreSQL 16 Integration Suite', () => {
  let adminPool: Pool | null = null;
  let repository: PostgresSocRepository | null = null;
  let socService: SocService | null = null;
  let sseHub: SseHub | null = null;

  beforeAll(async () => {
    const testDatabaseUrl = process.env['TEST_DATABASE_URL']?.trim();
    if (!testDatabaseUrl) {
      throw new Error(
        'TEST_DATABASE_URL is not set. PostgreSQL 16 integration tests require a reachable database URL (e.g., TEST_DATABASE_URL=postgres://sentinelops:<password>@127.0.0.1:5432/sentinelops_test).',
      );
    }

    adminPool = new Pool({
      connectionString: testDatabaseUrl,
      max: 4,
      connectionTimeoutMillis: 5_000,
    });

    try {
      const versionRes = await adminPool.query<{ version: string }>('SELECT version() AS version');
      const pgVersion = versionRes.rows[0]?.version ?? '';
      expect(pgVersion).toContain('PostgreSQL');
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new Error(
        `Failed to connect to PostgreSQL using TEST_DATABASE_URL. Ensure PostgreSQL 16 is running and reachable. Cause: ${message}`,
      );
    }

    repository = new PostgresSocRepository(testDatabaseUrl, migrationsDir);
    await repository.initialize();

    const health = await repository.checkHealth();
    expect(health.ok).toBe(true);

    const rules = await loadSigmaRulesFromDir(rulesDir);
    expect(rules.length).toBeGreaterThanOrEqual(5);

    sseHub = new SseHub();
    socService = new SocService({
      repository,
      engine: new SigmaDetectionEngine(rules),
      playbooks: new PlaybookCatalog(),
      sseHub,
    });
  });

  beforeEach(async () => {
    if (!adminPool) {
      throw new Error('Integration database pool is not initialized');
    }
    await adminPool.query(
      'TRUNCATE TABLE audit_logs, forensic_notes, timeline_entries, alerts, incidents, events RESTART IDENTITY CASCADE',
    );
  });

  afterAll(async () => {
    sseHub?.closeAll();
    if (repository) {
      await repository.close();
      repository = null;
    }
    if (adminPool) {
      await adminPool.end();
      adminPool = null;
    }
  });

  it('1. ingests and persists normalized events in PostgreSQL with idempotent ON CONFLICT handling', async () => {
    const now = Date.now();
    const olderIso = new Date(now - 90_000).toISOString();
    const newerIso = new Date(now - 5_000).toISOString();
    const ingestedIso = new Date(now).toISOString();

    const firstEvent: NormalizedEvent = {
      id: crypto.randomUUID(),
      occurredAt: olderIso,
      ingestedAt: ingestedIso,
      source: 'ssh',
      eventType: 'ssh_auth_failed',
      severityHint: 'high',
      sourceIp: '198.51.100.10',
      targetIp: '10.20.0.14',
      sourcePort: 51001,
      targetPort: 22,
      protocol: 'TCP',
      username: 'root',
      action: 'deny',
      rawPayload: 'sshd[101]: Failed password for root from 198.51.100.10 port 51001 ssh2',
      metadata: { sensor: 'edge-01', attempts: 1, blocked: true },
    };

    const secondEvent: NormalizedEvent = {
      id: crypto.randomUUID(),
      occurredAt: newerIso,
      ingestedAt: ingestedIso,
      source: 'http_nginx',
      eventType: 'http_waf_alert',
      severityHint: 'critical',
      sourceIp: '198.51.100.10',
      targetIp: '10.20.2.15',
      targetPort: 443,
      protocol: 'HTTPS',
      httpMethod: 'GET',
      httpPath: '/login?q=test',
      httpStatus: 403,
      userAgent: 'sqlmap/1.8',
      action: 'blocked',
      rawPayload: '198.51.100.10 "GET /login?q=test HTTP/1.1" 403 128',
    };

    // Insert twice to verify ON CONFLICT (id) DO NOTHING idempotency
    await repository!.insertEvents([firstEvent, secondEvent]);
    await repository!.insertEvents([firstEvent]);

    const sinceRecent = new Date(now - 120_000).toISOString();
    const recent = await repository!.getRecentEventsSince(sinceRecent, 20);
    expect(recent).toHaveLength(2);
    expect(recent[0]?.id).toBe(secondEvent.id);
    expect(recent[1]?.id).toBe(firstEvent.id);
    expect(recent[1]?.metadata).toEqual({ sensor: 'edge-01', attempts: 1, blocked: true });

    const bySourceIp = await repository!.getEventsBySourceIp('198.51.100.10', 10);
    expect(bySourceIp).toHaveLength(2);

    const byTargetIp = await repository!.getEventsBySourceIp('10.20.0.14', 10);
    expect(byTargetIp).toHaveLength(1);
    expect(byTargetIp[0]?.id).toBe(firstEvent.id);

    const count = await repository!.countEventsSince(new Date(now - 60_000).toISOString());
    expect(count).toBe(2);
  });

  it('2. creates, retrieves, updates, and filters alerts in PostgreSQL', async () => {
    const incident = makeIncident();
    await repository!.createIncident(incident);

    const alert = makeAlert(incident.id);
    await repository!.createAlert(alert);

    const fetched = await repository!.getAlertById(alert.id);
    expect(fetched).not.toBeNull();
    expect(fetched?.id).toBe(alert.id);
    expect(fetched?.incidentId).toBe(incident.id);
    expect(fetched?.mitre.techniqueId).toBe('T1190');

    const openMatch = await repository!.findOpenAlertByRuleAndSource(
      alert.ruleId,
      alert.sourceIp,
    );
    expect(openMatch?.id).toBe(alert.id);

    const triagedAt = new Date().toISOString();
    const updated: Alert = {
      ...alert,
      status: 'triaging',
      eventCount: 4,
      firstTriagedAt: triagedAt,
      assignedTo: 'lead',
      summary: 'Updated after 4 correlated SQLi probes',
    };
    await repository!.updateAlert(updated);

    const refetched = await repository!.getAlertById(alert.id);
    expect(refetched?.status).toBe('triaging');
    expect(refetched?.eventCount).toBe(4);
    expect(refetched?.assignedTo).toBe('lead');
    expect(refetched?.firstTriagedAt).toBe(triagedAt);

    const filtered = await repository!.listAlerts({
      openOnly: true,
      severity: 'critical',
      status: 'triaging',
      tactic: 'Initial',
      search: '192.0.2.44',
    });
    expect(filtered).toHaveLength(1);
    expect(filtered[0]?.id).toBe(alert.id);

    const noMatch = await repository!.listAlerts({ severity: 'low' });
    expect(noMatch).toHaveLength(0);
  });

  it('3. safely executes parameterized filters against SQLi payloads without data leakage or table drops', async () => {
    const incident = makeIncident({ primarySourceIp: '203.0.113.20' });
    await repository!.createIncident(incident);

    const cleanAlert = makeAlert(incident.id, {
      sourceIp: '203.0.113.20',
      summary: 'Benign baseline alert for SQLi filter test',
      rawPayloadSample: 'GET /health HTTP/1.1 200',
    });
    await repository!.createAlert(cleanAlert);

    const sqliPayloads = [`' OR 1=1 --`, `'; DROP TABLE alerts; --`, `%' UNION SELECT * FROM audit_logs --`];

    for (const payload of sqliPayloads) {
      const bySearch = await repository!.listAlerts({ search: payload });
      expect(bySearch).toHaveLength(0);

      const byTactic = await repository!.listAlerts({ tactic: payload });
      expect(byTactic).toHaveLength(0);

      const byIp = await repository!.listAlertsByIp(payload);
      expect(byIp).toHaveLength(0);

      const eventsByIp = await repository!.getEventsBySourceIp(payload);
      expect(eventsByIp).toHaveLength(0);
    }

    // Confirm alerts table and original row remain completely intact
    const countRes = await adminPool!.query<{ count: string }>('SELECT COUNT(*)::text AS count FROM alerts');
    expect(Number.parseInt(countRes.rows[0]?.count ?? '0', 10)).toBe(1);

    const persisted = await repository!.getAlertById(cleanAlert.id);
    expect(persisted?.id).toBe(cleanAlert.id);
  });

  it('4. queries alerts accurately via listAlertsByIncidentId and listAlertsByIp (source and target)', async () => {
    const incA = makeIncident({ primarySourceIp: '198.51.100.77', affectedTargets: ['10.20.0.5'] });
    const incB = makeIncident({ primarySourceIp: '192.0.2.88', affectedTargets: ['198.51.100.77'] });
    await repository!.createIncident(incA);
    await repository!.createIncident(incB);

    const alertA1 = makeAlert(incA.id, {
      sourceIp: '198.51.100.77',
      targetIp: '10.20.0.5',
      lastSeenAt: new Date(Date.now() - 10_000).toISOString(),
    });
    const alertA2 = makeAlert(incA.id, {
      ruleId: 'sigma-ssh-brute-force',
      ruleTitle: 'SSH Brute Force',
      sourceIp: '198.51.100.77',
      targetIp: '10.20.0.14',
      lastSeenAt: new Date(Date.now() - 1_000).toISOString(),
    });
    const alertB = makeAlert(incB.id, {
      sourceIp: '192.0.2.88',
      targetIp: '198.51.100.77',
      lastSeenAt: new Date(Date.now() - 5_000).toISOString(),
    });

    await repository!.createAlert(alertA1);
    await repository!.createAlert(alertA2);
    await repository!.createAlert(alertB);

    const byIncidentA = await repository!.listAlertsByIncidentId(incA.id);
    expect(byIncidentA.map((a) => a.id)).toEqual([alertA2.id, alertA1.id]);

    // listAlertsByIp matches both source_ip and target_ip
    const byIp = await repository!.listAlertsByIp('198.51.100.77');
    expect(byIp.map((a) => a.id)).toEqual([alertA2.id, alertB.id, alertA1.id]);

    const byTargetOnly = await repository!.listAlertsByIp('10.20.0.14');
    expect(byTargetOnly.map((a) => a.id)).toEqual([alertA2.id]);
  });

  it('5. correlates events and multi-rule alerts by IP end-to-end against PostgreSQL', async () => {
    const attackerIp = '185.220.101.99';
    const now = Date.now();

    // Trigger SSH brute force (5+ events) + SQLi/XSS probe (1 event) from the same attacker IP
    const sshEvents = Array.from({ length: 6 }, (_, idx) => ({
      occurredAt: new Date(now - (10 - idx) * 1000).toISOString(),
      source: 'ssh' as const,
      eventType: 'ssh_auth_failed',
      severityHint: 'high' as const,
      sourceIp: attackerIp,
      targetIp: '10.20.0.14',
      sourcePort: 42000 + idx,
      targetPort: 22,
      protocol: 'TCP',
      username: idx % 2 === 0 ? 'root' : 'deploy',
      action: 'deny',
      rawPayload: `sshd[${idx}]: Failed password for ${idx % 2 === 0 ? 'root' : 'deploy'} from ${attackerIp}`,
    }));

    const sqliEvent = {
      occurredAt: new Date(now - 500).toISOString(),
      source: 'http_nginx' as const,
      eventType: 'http_waf_alert',
      severityHint: 'critical' as const,
      sourceIp: attackerIp,
      targetIp: '10.20.2.15',
      targetPort: 443,
      protocol: 'HTTPS',
      httpMethod: 'GET',
      httpPath: `/api/items?id=' OR 1=1 UNION SELECT 1,2--`,
      httpStatus: 403,
      action: 'blocked',
      rawPayload: `${attackerIp} "GET /api/items?id=' OR 1=1 UNION SELECT 1,2-- HTTP/1.1" 403`,
    };

    const ingestResult = await socService!.ingestEvents([...sshEvents, sqliEvent]);
    expect(ingestResult.ingestedCount).toBe(7);
    expect(ingestResult.alertsCreated.length).toBeGreaterThanOrEqual(2);

    const correlation = await socService!.correlateIp(attackerIp);
    expect(correlation.ip).toBe(attackerIp);
    expect(correlation.totalEvents).toBe(7);
    expect(correlation.totalAlerts).toBe(2);
    expect(correlation.openAlerts).toBe(2);
    expect(correlation.riskScore).toBeGreaterThanOrEqual(90);
    expect(correlation.targetedAssets.sort()).toEqual(['10.20.0.14', '10.20.2.15']);
    expect(correlation.usernamesObserved.sort()).toEqual(['deploy', 'root']);
    expect(correlation.mitreTechniques.map((m) => m.techniqueId).sort()).toEqual(['T1110', 'T1190']);
    expect(correlation.recommendedPlaybookIds.length).toBe(2);
  });

  it('6. enforces valid incident status transitions (resolved & false_positive) and blocks invalid ones', async () => {
    // Path A: new -> triaging -> investigating -> contained -> resolved
    const incA = makeIncident();
    await repository!.createIncident(incA);
    const alertA = makeAlert(incA.id);
    await repository!.createAlert(alertA);

    // Invalid jump: new -> resolved must fail with 409 and write denied audit entry
    await expect(
      socService!.updateAlertStatus({
        alertId: alertA.id,
        nextStatus: 'resolved',
        reason: 'Attempted skip',
        user: LEAD_USER,
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: 'INVALID_STATUS_TRANSITION' } satisfies Partial<DomainError>);

    const triaged = await socService!.updateAlertStatus({
      alertId: alertA.id,
      nextStatus: 'triaging',
      reason: 'Initial SOC triage',
      user: LEAD_USER,
    });
    expect(triaged.alert.status).toBe('triaging');
    expect(triaged.alert.firstTriagedAt).toBeDefined();
    expect(triaged.incident.firstTriagedAt).toBeDefined();

    const investigating = await socService!.updateAlertStatus({
      alertId: alertA.id,
      nextStatus: 'investigating',
      reason: 'Reviewing WAF logs',
      user: LEAD_USER,
    });
    expect(investigating.incident.status).toBe('investigating');

    const contained = await socService!.updateAlertStatus({
      alertId: alertA.id,
      nextStatus: 'contained',
      reason: 'Blocked source IP at edge firewall',
      user: LEAD_USER,
    });
    expect(contained.alert.containedAt).toBeDefined();
    expect(contained.incident.containedAt).toBeDefined();

    const resolved = await socService!.updateAlertStatus({
      alertId: alertA.id,
      nextStatus: 'resolved',
      reason: 'Remediation verified',
      user: LEAD_USER,
    });
    expect(resolved.alert.status).toBe('resolved');
    expect(resolved.alert.resolvedAt).toBeDefined();
    expect(resolved.incident.status).toBe('resolved');
    expect(resolved.incident.resolvedAt).toBeDefined();

    // Terminal state cannot transition again
    await expect(
      socService!.updateAlertStatus({
        alertId: alertA.id,
        nextStatus: 'triaging',
        user: LEAD_USER,
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: 'INVALID_STATUS_TRANSITION' });

    // Path B: new -> triaging -> false_positive
    const incB = makeIncident({ primarySourceIp: '192.0.2.91' });
    await repository!.createIncident(incB);
    const alertB = makeAlert(incB.id, { sourceIp: '192.0.2.91' });
    await repository!.createAlert(alertB);

    await socService!.updateAlertStatus({
      alertId: alertB.id,
      nextStatus: 'triaging',
      user: LEAD_USER,
    });
    const fp = await socService!.updateAlertStatus({
      alertId: alertB.id,
      nextStatus: 'false_positive',
      reason: 'Authorized DAST scanner',
      user: LEAD_USER,
    });
    expect(fp.alert.status).toBe('false_positive');
    expect(fp.alert.resolvedAt).toBeDefined();
    expect(fp.incident.status).toBe('false_positive');

    const detailA = await socService!.getIncidentDetail(incA.id);
    expect(detailA.timeline.filter((t) => t.kind === 'status_change')).toHaveLength(4);
    expect(detailA.alerts).toHaveLength(1);
    expect(detailA.alerts[0]?.status).toBe('resolved');
  });

  it('7. persists forensic notes, timeline entries, and immutable audit logs in PostgreSQL', async () => {
    const incident = makeIncident();
    await repository!.createIncident(incident);
    const alert = makeAlert(incident.id);
    await repository!.createAlert(alert);

    const noteText = `Verified IOC payload: <script>alert('xss')</script> and ' OR 1=1 -- against WAF logs`;
    const createdNote = await socService!.addForensicNote({
      incidentId: incident.id,
      content: noteText,
      user: LEAD_USER,
    });

    const notes = await repository!.getNotesByIncidentId(incident.id);
    expect(notes).toHaveLength(1);
    expect(notes[0]?.id).toBe(createdNote.id);
    expect(notes[0]?.content).toBe(noteText);
    expect(notes[0]?.authorRole).toBe('lead');

    const timeline = await repository!.getTimelineByIncidentId(incident.id);
    expect(timeline.some((entry) => entry.kind === 'note' && entry.payload === noteText)).toBe(true);

    const auditEntries = await repository!.listAuditLogs(20);
    const noteAudit = auditEntries.find((entry) => entry.action === 'incident.add_note');
    expect(noteAudit).toBeDefined();
    expect(noteAudit?.actor).toBe('lead');
    expect(noteAudit?.resourceId).toBe(incident.id);
    expect(noteAudit?.outcome).toBe('success');
  });

  it('8. computes real MTTA and MTTR metrics directly from timestamps persisted in PostgreSQL', async () => {
    const baseMs = Date.now() - 10 * 60_000;

    // Alert 1 (resolved): MTTA = 30s, MTTR = 150s
    const inc1 = makeIncident({
      status: 'resolved',
      createdAt: new Date(baseMs).toISOString(),
      updatedAt: new Date(baseMs + 150_000).toISOString(),
      firstTriagedAt: new Date(baseMs + 30_000).toISOString(),
      resolvedAt: new Date(baseMs + 150_000).toISOString(),
    });
    await repository!.createIncident(inc1);
    await repository!.createAlert(
      makeAlert(inc1.id, {
        severity: 'critical',
        status: 'resolved',
        createdAt: new Date(baseMs).toISOString(),
        firstTriagedAt: new Date(baseMs + 30_000).toISOString(),
        resolvedAt: new Date(baseMs + 150_000).toISOString(),
      }),
    );

    // Alert 2 (contained): MTTA = 90s, MTTR (containedAt) = 210s
    const inc2 = makeIncident({
      primarySourceIp: '198.51.100.55',
      severity: 'high',
      status: 'contained',
      createdAt: new Date(baseMs).toISOString(),
      updatedAt: new Date(baseMs + 210_000).toISOString(),
      firstTriagedAt: new Date(baseMs + 90_000).toISOString(),
      containedAt: new Date(baseMs + 210_000).toISOString(),
    });
    await repository!.createIncident(inc2);
    await repository!.createAlert(
      makeAlert(inc2.id, {
        sourceIp: '198.51.100.55',
        severity: 'high',
        status: 'contained',
        createdAt: new Date(baseMs).toISOString(),
        firstTriagedAt: new Date(baseMs + 90_000).toISOString(),
        containedAt: new Date(baseMs + 210_000).toISOString(),
      }),
    );

    // Alert 3 (new, untriaged): affects openAlerts & criticalAndHighOpen but not MTTA/MTTR averages
    const inc3 = makeIncident({
      primarySourceIp: '203.0.113.70',
      severity: 'critical',
      status: 'new',
      createdAt: new Date(baseMs + 300_000).toISOString(),
      updatedAt: new Date(baseMs + 300_000).toISOString(),
    });
    await repository!.createIncident(inc3);
    await repository!.createAlert(
      makeAlert(inc3.id, {
        sourceIp: '203.0.113.70',
        severity: 'critical',
        status: 'new',
        createdAt: new Date(baseMs + 300_000).toISOString(),
      }),
    );

    // Also insert 5 recent events so eventsPerMinute = 5 / 5 = 1.0
    const recentNow = new Date().toISOString();
    await repository!.insertEvents(
      Array.from({ length: 5 }, (_, idx) => ({
        id: crypto.randomUUID(),
        occurredAt: recentNow,
        ingestedAt: recentNow,
        source: 'network_firewall' as const,
        eventType: 'firewall_syn_probe',
        sourceIp: '203.0.113.70',
        targetIp: '10.20.1.50',
        targetPort: 8000 + idx,
        rawPayload: `FW DROP ${idx}`,
      })),
    );

    const metrics = await socService!.getMetrics();
    // Average MTTA: (30 + 90) / 2 = 60.0s
    expect(metrics.mttaSeconds).toBe(60);
    // Average MTTR: (150 + 210) / 2 = 180.0s
    expect(metrics.mttrSeconds).toBe(180);
    expect(metrics.totalAlerts).toBe(3);
    expect(metrics.openAlerts).toBe(2);
    expect(metrics.criticalAndHighOpen).toBe(2);
    expect(metrics.alertsByStatus.resolved).toBe(1);
    expect(metrics.alertsByStatus.contained).toBe(1);
    expect(metrics.alertsByStatus.new).toBe(1);
    expect(metrics.eventsPerMinute).toBe(1);
  });
});
