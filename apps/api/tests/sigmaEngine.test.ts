import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { NormalizedEvent } from '@sentinelops/shared';
import { loadSigmaRulesFromDir } from '../src/detection/ruleLoader.js';
import { SigmaDetectionEngine } from '../src/detection/sigmaEngine.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rulesDir = path.resolve(currentDir, '..', 'rules');

const makeEvent = (overrides: Partial<NormalizedEvent>): NormalizedEvent => {
  const nowIso = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    occurredAt: nowIso,
    ingestedAt: nowIso,
    source: 'ssh',
    eventType: 'ssh_auth_failed',
    sourceIp: '198.51.100.10',
    rawPayload: 'default payload',
    ...overrides,
  };
};

describe('SigmaDetectionEngine & YAML Rule Loader', () => {
  it('loads and validates at least 5 real MITRE ATT&CK YAML rules from disk', async () => {
    const rules = await loadSigmaRulesFromDir(rulesDir);
    expect(rules.length).toBeGreaterThanOrEqual(5);

    const techniqueIds = rules.map((r) => r.mitre.techniqueId);
    expect(techniqueIds).toEqual(
      expect.arrayContaining(['T1110', 'T1046', 'T1110.003', 'T1190', 'T1078']),
    );
  });

  it('triggers T1110 SSH Brute Force when >= 5 failed SSH logins occur in 120s', async () => {
    const rules = await loadSigmaRulesFromDir(rulesDir);
    const engine = new SigmaDetectionEngine(rules);

    let matchesCount = 0;
    for (let i = 0; i < 4; i += 1) {
      const m = engine.evaluate(
        makeEvent({
          source: 'ssh',
          eventType: 'ssh_auth_failed',
          sourceIp: '185.220.101.9',
          username: 'root',
        }),
      );
      matchesCount += m.length;
    }
    expect(matchesCount).toBe(0);

    const fifthMatch = engine.evaluate(
      makeEvent({
        source: 'ssh',
        eventType: 'ssh_auth_failed',
        sourceIp: '185.220.101.9',
        username: 'root',
      }),
    );
    expect(fifthMatch).toHaveLength(1);
    expect(fifthMatch[0]?.rule.mitre.techniqueId).toBe('T1110');
  });

  it('triggers T1046 Port Scan when >= 6 distinct target ports are probed in 60s', async () => {
    const rules = await loadSigmaRulesFromDir(rulesDir);
    const engine = new SigmaDetectionEngine(rules);

    // Probing same port 6 times should NOT trigger distinct targetPort rule
    for (let i = 0; i < 6; i += 1) {
      const samePort = engine.evaluate(
        makeEvent({
          source: 'network_firewall',
          eventType: 'firewall_syn_probe',
          sourceIp: '198.51.100.22',
          targetPort: 443,
        }),
      );
      expect(samePort).toHaveLength(0);
    }

    // Probing 6 distinct ports triggers T1046
    const ports = [21, 22, 23, 80, 3389, 5432];
    let triggered = false;
    for (const port of ports) {
      const matches = engine.evaluate(
        makeEvent({
          source: 'network_firewall',
          eventType: 'firewall_syn_probe',
          sourceIp: '198.51.100.33',
          targetPort: port,
        }),
      );
      if (matches.some((m) => m.rule.mitre.techniqueId === 'T1046')) {
        triggered = true;
      }
    }
    expect(triggered).toBe(true);
  });

  it('triggers T1110.003 HTTP 401/403 spike after 6 unauthorized requests', async () => {
    const rules = await loadSigmaRulesFromDir(rulesDir);
    const engine = new SigmaDetectionEngine(rules);

    let firedRuleId: string | undefined;
    for (let i = 0; i < 6; i += 1) {
      const matches = engine.evaluate(
        makeEvent({
          source: 'http_nginx',
          eventType: 'http_auth_failure',
          sourceIp: '203.0.113.55',
          httpStatus: i % 2 === 0 ? 401 : 403,
        }),
      );
      firedRuleId = matches[0]?.rule.id;
    }
    expect(firedRuleId).toBe('sigma-http-auth-spike');
  });

  it('triggers T1190 on SQLi and XSS payloads immediately', async () => {
    const rules = await loadSigmaRulesFromDir(rulesDir);
    const engine = new SigmaDetectionEngine(rules);

    const sqliMatches = engine.evaluate(
      makeEvent({
        source: 'http_nginx',
        eventType: 'http_waf_alert',
        sourceIp: '192.0.2.88',
        rawPayload: `GET /search?q=' OR 1=1 UNION SELECT password FROM users-- HTTP/1.1`,
      }),
    );
    expect(sqliMatches.some((m) => m.rule.mitre.techniqueId === 'T1190')).toBe(true);

    const xssMatches = engine.evaluate(
      makeEvent({
        source: 'http_nginx',
        eventType: 'http_waf_alert',
        sourceIp: '192.0.2.89',
        rawPayload: `GET /comment?body=<script>alert('xss')</script> HTTP/1.1`,
      }),
    );
    expect(xssMatches.some((m) => m.rule.mitre.techniqueId === 'T1190')).toBe(true);
  });

  it('triggers T1078 on suspicious privileged account activity', async () => {
    const rules = await loadSigmaRulesFromDir(rulesDir);
    const engine = new SigmaDetectionEngine(rules);

    const matches = engine.evaluate(
      makeEvent({
        source: 'auth',
        eventType: 'sudo_escalation_anomaly',
        sourceIp: '91.240.118.42',
        username: 'root',
        rawPayload: 'sudo: root executed /bin/cat /etc/shadow from unexpected tty',
      }),
    );
    expect(matches).toHaveLength(1);
    expect(matches[0]?.rule.mitre.techniqueId).toBe('T1078');
    expect(matches[0]?.rule.severity).toBe('critical');
  });

  it('bounds stateWindows capacity and prunes expired buckets periodically', async () => {
    const rules = await loadSigmaRulesFromDir(rulesDir);
    const engine = new SigmaDetectionEngine(rules, {
      maxStateBuckets: 15,
      pruneIntervalEvaluations: 50,
    });

    const baseMs = Date.parse('2026-12-08T10:00:00.000Z');
    for (let i = 0; i < 40; i += 1) {
      engine.evaluate(
        makeEvent({
          occurredAt: new Date(baseMs + i * 100).toISOString(),
          source: 'ssh',
          eventType: 'ssh_auth_failed',
          sourceIp: `198.51.100.${i + 1}`,
        }),
      );
      expect(engine.getStateWindowCount()).toBeLessThanOrEqual(15);
    }

    expect(engine.getStateWindowCount()).toBe(15);

    // Advance past the 120s SSH rule window and prune expired buckets
    engine.pruneExpiredWindows(baseMs + 5 * 60_000);
    expect(engine.getStateWindowCount()).toBe(0);
  });
});
