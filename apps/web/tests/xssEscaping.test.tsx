import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { Alert } from '@sentinelops/shared';
import { AlertQueueTable } from '../src/modules/soc-dashboard/components/AlertQueueTable';
import { IncidentDrawer } from '../src/modules/soc-dashboard/components/IncidentDrawer';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

const walkFiles = async (dir: string): Promise<string[]> => {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const results: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...(await walkFiles(full)));
    } else if (entry.name.endsWith('.ts') || entry.name.endsWith('.tsx')) {
      results.push(full);
    }
  }
  return results;
};

describe('SentinelOps Web Dashboard — Strict XSS Escaping & Safe Rendering', () => {
  const HOSTILE_XSS_SQLI =
    `GET /api/search?q=' OR 1=1 UNION SELECT * FROM users--&x=<script>alert('sentinelops-xss-test')</script><img src=x onerror=alert(1)> HTTP/1.1`;

  const hostileAlert: Alert = {
    id: crypto.randomUUID(),
    incidentId: crypto.randomUUID(),
    ruleId: 'sigma-http-sqli-xss-probe',
    ruleTitle: 'HTTP SQL Injection or XSS Exploit Probe',
    severity: 'critical',
    status: 'new',
    mitre: {
      tactic: 'Initial Access',
      techniqueId: 'T1190',
      techniqueName: 'Exploit Public-Facing Application',
    },
    sourceIp: '192.0.2.77',
    targetIp: '10.20.2.15',
    eventCount: 1,
    firstSeenAt: new Date().toISOString(),
    lastSeenAt: new Date().toISOString(),
    createdAt: new Date().toISOString(),
    summary: 'Hostile payload probe detected',
    sampleEventIds: [crypto.randomUUID()],
    rawPayloadSample: HOSTILE_XSS_SQLI,
    playbookId: 'pb-sqli-xss-probe',
  };

  it('escapes raw XSS/SQLi payloads as literal HTML text in AlertQueueTable and IncidentDrawer', () => {
    const tableHtml = renderToStaticMarkup(
      createElement(AlertQueueTable, {
        alerts: [hostileAlert],
        loading: false,
        error: null,
        selectedAlertId: hostileAlert.id,
        onSelectAlert: () => undefined,
        onRetry: () => undefined,
      }),
    );

    expect(tableHtml).toContain('&lt;script&gt;alert(&#x27;sentinelops-xss-test&#x27;)&lt;/script&gt;');
    expect(tableHtml).not.toContain('<script>alert(');
    expect(tableHtml).not.toContain('<img src=x onerror=');

    const drawerHtml = renderToStaticMarkup(
      createElement(IncidentDrawer, {
        alert: hostileAlert,
        token: null,
        user: {
          id: 'usr-lead-01',
          username: 'lead',
          displayName: 'Marcus Chen (SOC Lead)',
          role: 'lead',
        },
        onClose: () => undefined,
        onMutated: async () => undefined,
      }),
    );

    expect(drawerHtml).toContain('&lt;script&gt;alert(&#x27;sentinelops-xss-test&#x27;)&lt;/script&gt;');
    expect(drawerHtml).toContain('&#x27; OR 1=1 UNION SELECT * FROM users--');
    expect(drawerHtml).not.toContain('<script>alert(');
    expect(drawerHtml).not.toContain('<img src=x onerror=');
  });

  it('contains zero dangerouslySetInnerHTML or innerHTML sinks across apps/web/src', async () => {
    const srcDir = path.resolve(currentDir, '..', 'src');
    const files = await walkFiles(srcDir);
    expect(files.length).toBeGreaterThan(5);

    for (const file of files) {
      const content = await fs.readFile(file, 'utf8');
      expect(content, `Unsafe sink found in ${file}`).not.toContain('dangerouslySetInnerHTML');
      expect(content, `Unsafe innerHTML found in ${file}`).not.toMatch(/\.innerHTML\s*=/);
    }
  });
});
