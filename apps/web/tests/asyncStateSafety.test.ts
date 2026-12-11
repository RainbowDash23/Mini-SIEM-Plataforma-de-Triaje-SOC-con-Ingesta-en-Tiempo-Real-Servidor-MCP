import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { Alert } from '@sentinelops/shared';
import { ThreatAnalyticsPanel } from '../src/modules/soc-dashboard/components/ThreatAnalyticsPanel';
import { shouldAuthenticateRole } from '../src/modules/soc-dashboard/hooks/useSocSession';
import { isAbortError, LatestRequestGuard } from '../src/shared/utils/asyncRequestGuard';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

const makeAlert = (overrides: Partial<Alert> = {}): Alert => ({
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
  firstSeenAt: '2026-12-10T10:00:00.000Z',
  lastSeenAt: '2026-12-10T10:05:00.000Z',
  createdAt: '2026-12-10T10:00:01.000Z',
  summary: 'Hostile probe detected',
  sampleEventIds: [crypto.randomUUID()],
  rawPayloadSample: `GET /search?q=1 HTTP/1.1`,
  playbookId: 'pb-sqli-xss-probe',
  ...overrides,
});

describe('Frontend Async State Safety & WCAG AA Regression Guard', () => {
  it('LatestRequestGuard aborts superseded requests and invalidates stale tokens', () => {
    const guard = new LatestRequestGuard();

    const first = guard.next();
    expect(first.signal.aborted).toBe(false);
    expect(first.isCurrent()).toBe(true);

    const second = guard.next();
    expect(first.signal.aborted).toBe(true);
    expect(first.isCurrent()).toBe(false);
    expect(second.signal.aborted).toBe(false);
    expect(second.isCurrent()).toBe(true);

    guard.abort();
    expect(second.signal.aborted).toBe(true);
    expect(second.isCurrent()).toBe(false);
  });

  it('isAbortError detects DOMException and AbortError-shaped errors without false positives', () => {
    expect(isAbortError(new DOMException('Aborted', 'AbortError'))).toBe(true);
    expect(isAbortError({ name: 'AbortError' })).toBe(true);
    expect(isAbortError(new Error('Network error'))).toBe(false);
    expect(isAbortError(null)).toBe(false);
    expect(isAbortError('AbortError')).toBe(false);
  });

  it('shouldAuthenticateRole skips redundant auth when same role already has an active token', () => {
    expect(shouldAuthenticateRole('lead', true, 'lead')).toBe(false);
    expect(shouldAuthenticateRole('lead', true, 'analyst')).toBe(true);
    expect(shouldAuthenticateRole('lead', false, 'lead')).toBe(true);
    expect(shouldAuthenticateRole(null, false, 'lead')).toBe(true);
    expect(shouldAuthenticateRole('lead', true, 'lead', true)).toBe(true);
  });

  it('IncidentDrawer locks transition reason, forensic note, and assignee controls while busyAction is true', async () => {
    const drawerPath = path.resolve(
      currentDir,
      '..',
      'src',
      'modules',
      'soc-dashboard',
      'components',
      'IncidentDrawer.tsx',
    );
    const source = await fs.readFile(drawerPath, 'utf8');

    const reasonInputMatch = source.match(
      /<input\b(?:(?!<input\b)[\s\S])*?aria-label="Motivo de transición de estado"[\s\S]*?\/>/,
    );
    expect(reasonInputMatch?.[0]).toBeDefined();
    expect(reasonInputMatch?.[0]).toContain('disabled={busyAction}');

    const assigneeSelectMatch = source.match(
      /<select\b(?:(?!<select\b)[\s\S])*?aria-label="Seleccionar analista asignado"[\s\S]*?>/,
    );
    expect(assigneeSelectMatch?.[0]).toBeDefined();
    expect(assigneeSelectMatch?.[0]).toContain('disabled={busyAction}');

    const noteTextareaMatch = source.match(
      /<textarea\b(?:(?!<textarea\b)[\s\S])*?aria-label="Nueva nota forense"[\s\S]*?\/>/,
    );
    expect(noteTextareaMatch?.[0]).toBeDefined();
    expect(noteTextareaMatch?.[0]).toContain('disabled={busyAction}');
  });

  it('preserves WCAG AA 1.4.11 border-grid-strong contrast and ARIA labels on ThreatAnalyticsPanel', () => {
    const html = renderToStaticMarkup(
      createElement(ThreatAnalyticsPanel, {
        alerts: [
          makeAlert({ sourceIp: '192.0.2.77' }),
          makeAlert({
            sourceIp: '198.51.100.62',
            mitre: { tactic: 'Discovery', techniqueId: 'T1046', techniqueName: 'Scan' },
          }),
        ],
        activeSearch: '192.0.2.77',
        activeTactic: 'Discovery',
        loading: false,
        onToggleIp: () => undefined,
        onToggleTactic: () => undefined,
      }),
    );

    expect(html).toContain('aria-label="Top IPs origen"');
    expect(html).toContain('aria-label="Tácticas MITRE ATT&amp;CK"');
    expect(html).toContain('border-grid-strong bg-panel-inset');
    expect(html).not.toContain('border-grid-strong/70');
    expect(html).toContain('aria-pressed="true"');
    expect(html).toContain('aria-pressed="false"');
  });
});
