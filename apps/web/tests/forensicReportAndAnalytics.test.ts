import crypto from 'node:crypto';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Alert, IncidentDetail, IpCorrelation, SocMetrics } from '@sentinelops/shared';
import { IncidentDrawer } from '../src/modules/soc-dashboard/components/IncidentDrawer';
import { MetricsStrip } from '../src/modules/soc-dashboard/components/MetricsStrip';
import { ThreatAnalyticsPanel } from '../src/modules/soc-dashboard/components/ThreatAnalyticsPanel';
import {
  buildForensicReportFilename,
  buildIncidentForensicReportJson,
  buildIncidentForensicReportMarkdown,
  buildSafeCodeFence,
  escapeMarkdownInline,
  sanitizeReportFilename,
  stripDangerousControlChars,
  triggerFileDownload,
} from '../src/modules/soc-dashboard/utils/forensicReport';
import {
  buildThreatAnalytics,
  computeMitreTacticDistribution,
  computeTopSourceIps,
} from '../src/modules/soc-dashboard/utils/threatAnalytics';

const makeAlert = (overrides: Partial<Alert> = {}): Alert => ({
  id: crypto.randomUUID(),
  incidentId: '12345678-aaaa-4bbb-8ccc-1234567890ab',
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
  username: 'svc-web',
  eventCount: 3,
  firstSeenAt: '2026-12-10T10:00:00.000Z',
  lastSeenAt: '2026-12-10T10:05:00.000Z',
  createdAt: '2026-12-10T10:00:01.000Z',
  summary: 'Hostile probe detected',
  sampleEventIds: [crypto.randomUUID()],
  rawPayloadSample: `GET /search?q=<script>alert(1)</script> HTTP/1.1`,
  playbookId: 'pb-sqli-xss-probe',
  ...overrides,
});

describe('Forensic Report Generation & Strict Sanitization', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('builds valid structured JSON forensic report with full and partial inputs', () => {
    const alert = makeAlert({
      summary: 'Probe\u0000 with\r\ncontrol\u0007 chars\u0085',
      rawPayloadSample: "GET /?x=1\r\n\t' OR 1=1\u0000",
    });

    const detail: IncidentDetail = {
      id: alert.incidentId,
      title: '[T1190] Hostile Probe',
      severity: 'critical',
      status: 'investigating',
      mitre: alert.mitre,
      primarySourceIp: alert.sourceIp,
      affectedTargets: ['10.20.2.15'],
      assignedTo: 'lead',
      createdAt: alert.createdAt,
      updatedAt: alert.lastSeenAt,
      alertIds: [alert.id],
      playbookId: alert.playbookId,
      alerts: [alert],
      notes: [
        {
          id: crypto.randomUUID(),
          incidentId: alert.incidentId,
          author: 'Marcus Chen',
          authorRole: 'lead',
          content: 'Verified WAF block\u0000\nLine 2',
          createdAt: '2026-12-10T10:06:00.000Z',
        },
      ],
      timeline: [
        {
          id: crypto.randomUUID(),
          incidentId: alert.incidentId,
          alertId: alert.id,
          timestamp: '2026-12-10T10:00:01.000Z',
          kind: 'alert',
          actor: 'sigma-engine',
          summary: 'Rule matched\u0007',
          payload: 'RAW\u0000LINE\nNEXT',
        },
      ],
      playbook: {
        id: 'pb-sqli-xss-probe',
        title: 'Containment SQLi/XSS',
        mitreTechniqueId: 'T1190',
        severity: 'critical',
        summary: 'Block IP and inspect logs.',
        steps: [
          {
            order: 1,
            phase: 'triage',
            action: 'Inspect WAF log',
            commandHint: 'grep 192.0.2.77 /var/log/nginx/access.log',
            requiresApproval: false,
          },
        ],
      },
    };

    const correlation: IpCorrelation = {
      ip: '192.0.2.77',
      riskScore: 95,
      totalEvents: 5,
      totalAlerts: 1,
      openAlerts: 1,
      firstSeenAt: alert.firstSeenAt,
      lastSeenAt: alert.lastSeenAt,
      targetedAssets: ['10.20.2.15'],
      usernamesObserved: ['svc-web'],
      mitreTechniques: [alert.mitre],
      alerts: [alert],
      recentEvents: [],
      recommendedPlaybookIds: ['pb-sqli-xss-probe'],
    };

    const fullJson = buildIncidentForensicReportJson(
      alert,
      detail,
      correlation,
      '2026-12-10T10:10:00.000Z',
    );
    const parsedFull = JSON.parse(fullJson) as Record<string, unknown>;
    expect(parsedFull['schemaVersion']).toBe('1.0');
    expect(parsedFull['generatedAt']).toBe('2026-12-10T10:10:00.000Z');
    expect((parsedFull['alert'] as { summary: string }).summary).toBe('Probe with control chars');
    expect((parsedFull['forensicPayload'] as { rawPayloadSample: string }).rawPayloadSample).toBe(
      "GET /?x=1\n\t' OR 1=1",
    );
    expect((parsedFull['forensicNotes'] as Array<{ content: string }>)[0]?.content).toBe(
      'Verified WAF block\nLine 2',
    );
    expect((parsedFull['ipCorrelation'] as { riskScore: number }).riskScore).toBe(95);

    const partialJson = buildIncidentForensicReportJson(
      alert,
      null,
      null,
      '2026-12-10T10:10:00.000Z',
    );
    const parsedPartial = JSON.parse(partialJson) as Record<string, unknown>;
    expect(parsedPartial['incident']).toBeNull();
    expect(parsedPartial['ipCorrelation']).toBeNull();
    expect(parsedPartial['playbook']).toBeNull();
    expect(parsedPartial['forensicNotes']).toEqual([]);
  });

  it('prevents Markdown injection via dynamic fences, inline escaping, and control stripping', () => {
    const tripleBacktickPayload = "```\n# Break out\n<script>alert('xss')</script>\n```";
    const quadBacktickNote = '````\n[evil](javascript:alert(1))\n````\n![img](https://evil.test)';

    const hostileAlert = makeAlert({
      ruleTitle: '# Fake Header [Click](javascript:alert(1)) <script>alert(1)</script>',
      summary: 'Summary ![x](https://evil) > blockquote `inline`\r\n\u0000\u001b[31m',
      username: 'root_<img src=x onerror=alert(1)>',
      rawPayloadSample: tripleBacktickPayload,
    });

    const detail: IncidentDetail = {
      id: hostileAlert.incidentId,
      title: hostileAlert.ruleTitle,
      severity: 'critical',
      status: 'new',
      mitre: hostileAlert.mitre,
      primarySourceIp: hostileAlert.sourceIp,
      affectedTargets: ['host_#1_[prod](http://bad)'],
      assignedTo: 'lead',
      createdAt: hostileAlert.createdAt,
      updatedAt: hostileAlert.lastSeenAt,
      alertIds: [hostileAlert.id],
      playbookId: hostileAlert.playbookId,
      alerts: [hostileAlert],
      notes: [
        {
          id: crypto.randomUUID(),
          incidentId: hostileAlert.incidentId,
          author: 'Analyst [X](javascript:alert(1))',
          authorRole: 'analyst',
          content: quadBacktickNote,
          createdAt: '2026-12-10T10:06:00.000Z',
        },
      ],
      timeline: [],
      playbook: {
        id: 'pb-sqli-xss-probe',
        title: 'Playbook <script>',
        mitreTechniqueId: 'T1190',
        severity: 'critical',
        summary: 'Safe playbook',
        steps: [
          {
            order: 1,
            phase: 'triage',
            action: 'Review #1 [link](https://bad)',
            requiresApproval: false,
          },
        ],
      },
    };

    const md = buildIncidentForensicReportMarkdown(
      hostileAlert,
      detail,
      null,
      '2026-12-10T10:10:00.000Z',
    );

    // Payload with 3 backticks gets 4-backtick fence
    expect(buildSafeCodeFence(tripleBacktickPayload)).toBe('````');
    expect(md).toContain('````text\n```\n# Break out\n');
    expect(md).toContain('\n````\n');

    // Note with 4 backticks gets 5-backtick fence
    expect(buildSafeCodeFence(quadBacktickNote)).toBe('`````');
    expect(md).toContain('`````text\n````\n[evil](javascript:alert(1))\n````');
    expect(md).toContain('\n`````\n');

    // Inline untrusted values must escape headings, links, images, and HTML tags
    expect(md).toContain(
      '- **Regla:** \\# Fake Header \\[Click\\]\\(javascript:alert\\(1\\)\\) &lt;script&gt;alert\\(1\\)&lt;/script&gt;',
    );
    expect(md).toContain('\\!\\[x\\]\\(https://evil\\)');
    expect(md).toContain('&lt;img src=x onerror=alert\\(1\\)&gt;');
    expect(md).not.toContain('\u0000');
    expect(md).not.toContain('\r');
    expect(md).not.toContain('\u001b');

    expect(stripDangerousControlChars('A\u0000B\r\nC\tD\u007fE', { preserveNewlinesAndTabs: true })).toBe(
      'AB\nC\tDE',
    );
    expect(escapeMarkdownInline('- list injection')).toBe('\\- list injection');
  });

  it('sanitizes report filenames strictly to [a-zA-Z0-9_-] plus .md or .json', () => {
    expect(sanitizeReportFilename('../../etc/passwd?a=1&b=2<script>', 'md')).toMatch(
      /^[a-zA-Z0-9_-]+\.md$/,
    );
    expect(sanitizeReportFilename('   ../..///   ', 'json')).toBe('sentinelops-incident.json');

    const alert = makeAlert({
      incidentId: 'abcd1234-9999-4000-8000-000000000000',
      mitre: {
        tactic: 'Credential Access',
        techniqueId: 'T1110.003',
        techniqueName: 'Password Spraying',
      },
    });
    expect(buildForensicReportFilename(alert, 'md')).toBe(
      'sentinelops-incident-abcd1234-T1110_003.md',
    );
    expect(buildForensicReportFilename(alert, 'json')).toBe(
      'sentinelops-incident-abcd1234-T1110_003.json',
    );
  });

  it('triggers file download and always revokes Object URL even when click throws', () => {
    const createObjectURL = vi.fn(() => 'blob:sentinelops/test-url');
    const revokeObjectURL = vi.fn();
    const click = vi.fn();
    const remove = vi.fn();
    const fakeAnchor = {
      href: '',
      download: '',
      rel: '',
      style: { display: '' },
      click,
      remove,
    };

    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    vi.stubGlobal('document', {
      createElement: vi.fn(() => fakeAnchor),
      body: { appendChild: vi.fn() },
    });

    triggerFileDownload('../unsafe/name?.md', '# Report', 'text/markdown;charset=utf-8');

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(fakeAnchor.download).toBe('unsafe_name.md');
    expect(fakeAnchor.rel).toBe('noopener');
    expect(click).toHaveBeenCalledTimes(1);
    expect(remove).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:sentinelops/test-url');

    click.mockImplementationOnce(() => {
      throw new Error('click blocked');
    });

    expect(() =>
      triggerFileDownload('report.json', '{}', 'application/json;charset=utf-8'),
    ).toThrow('click blocked');
    expect(remove).toHaveBeenCalledTimes(2);
    expect(revokeObjectURL).toHaveBeenCalledTimes(2);
  });
});

describe('Threat Analytics Aggregation & UI Components', () => {
  it('computes Top 5 source IPs with deterministic tie-breaking and MITRE tactic distribution', () => {
    const alerts: Alert[] = [
      makeAlert({
        sourceIp: '203.0.113.10',
        severity: 'low',
        eventCount: 2,
        mitre: { tactic: 'Discovery', techniqueId: 'T1046', techniqueName: 'Scan' },
      }),
      makeAlert({
        sourceIp: '198.51.100.2',
        severity: 'high',
        eventCount: 5,
        mitre: { tactic: 'Credential Access', techniqueId: 'T1110', techniqueName: 'Brute' },
      }),
      makeAlert({
        sourceIp: '198.51.100.2',
        severity: 'critical',
        eventCount: 7,
        mitre: { tactic: 'Initial Access', techniqueId: 'T1190', techniqueName: 'SQLi' },
      }),
      makeAlert({
        sourceIp: '192.0.2.50',
        severity: 'medium',
        eventCount: 1,
        mitre: { tactic: 'Credential Access', techniqueId: 'T1110', techniqueName: 'Brute' },
      }),
      makeAlert({
        sourceIp: '192.0.2.50',
        severity: 'medium',
        eventCount: 4,
        mitre: { tactic: 'Discovery', techniqueId: 'T1046', techniqueName: 'Scan' },
      }),
      makeAlert({
        sourceIp: '192.0.2.99',
        severity: 'low',
        eventCount: 1,
        mitre: { tactic: 'Privilege Escalation', techniqueId: 'T1078', techniqueName: 'Valid' },
      }),
      makeAlert({
        sourceIp: '192.0.2.88',
        severity: 'high',
        eventCount: 3,
        mitre: { tactic: 'Initial Access', techniqueId: 'T1190', techniqueName: 'SQLi' },
      }),
      makeAlert({
        sourceIp: '10.0.0.1',
        severity: 'low',
        eventCount: 1,
        mitre: { tactic: 'Discovery', techniqueId: 'T1046', techniqueName: 'Scan' },
      }),
      makeAlert({
        sourceIp: '192.0.2.77',
        severity: 'low',
        eventCount: 1,
        mitre: { tactic: 'Initial Access', techniqueId: 'T1190', techniqueName: 'SQLi' },
      }),
    ];

    const topIps = computeTopSourceIps(alerts, 5);
    expect(topIps).toHaveLength(5);
    // 192.0.2.50 and 198.51.100.2 both have 2 alerts; 192.0.2.50 comes first lexicographically
    expect(topIps[0]).toMatchObject({
      ip: '192.0.2.50',
      alertCount: 2,
      eventCount: 5,
      highestSeverity: 'medium',
      barPercent: 100,
    });
    expect(topIps[1]).toMatchObject({
      ip: '198.51.100.2',
      alertCount: 2,
      eventCount: 12,
      highestSeverity: 'critical',
      barPercent: 100,
    });
    expect(topIps.slice(2).map((item) => item.ip)).toEqual([
      '10.0.0.1',
      '192.0.2.77',
      '192.0.2.88',
    ]);

    const tactics = computeMitreTacticDistribution(alerts);
    expect(tactics).toEqual([
      { tactic: 'Discovery', count: 3, percentage: 33 },
      { tactic: 'Initial Access', count: 3, percentage: 33 },
      { tactic: 'Credential Access', count: 2, percentage: 22 },
      { tactic: 'Privilege Escalation', count: 1, percentage: 11 },
    ]);

    const summary = buildThreatAnalytics(alerts);
    expect(summary.totalAlerts).toBe(9);
    expect(summary.topSourceIps).toHaveLength(5);
    expect(summary.mitreTactics).toHaveLength(4);
  });

  it('renders Media de resolución in MetricsStrip without truncation wording', () => {
    const metrics: SocMetrics = {
      openAlerts: 3,
      criticalAndHighOpen: 2,
      totalAlerts: 4,
      mttaSeconds: 180,
      mttrSeconds: 600,
      eventsPerMinute: 4.5,
      alertsBySeverity: { low: 0, medium: 1, high: 1, critical: 2 },
      alertsByStatus: {
        new: 2,
        triaging: 1,
        investigating: 0,
        contained: 0,
        resolved: 1,
        false_positive: 0,
      },
      activeSseClients: 1,
      generatedAt: '2026-12-10T10:00:00.000Z',
    };

    const html = renderToStaticMarkup(
      createElement(MetricsStrip, { metrics, loading: false }),
    );
    expect(html).toContain('Media de resolución');
    expect(html).not.toContain('Tiempo medio resolución');
  });

  it('renders ThreatAnalyticsPanel with accessible aria-pressed states and IncidentDrawer export buttons', () => {
    const alerts = [
      makeAlert({
        sourceIp: '192.0.2.77',
        mitre: { tactic: 'Initial Access', techniqueId: 'T1190', techniqueName: 'SQLi' },
      }),
      makeAlert({
        sourceIp: '198.51.100.62',
        severity: 'medium',
        mitre: { tactic: 'Discovery', techniqueId: 'T1046', techniqueName: 'Scan' },
      }),
    ];

    const panelHtml = renderToStaticMarkup(
      createElement(ThreatAnalyticsPanel, {
        alerts,
        activeSearch: '192.0.2.77',
        activeTactic: 'Discovery',
        loading: false,
        onToggleIp: () => undefined,
        onToggleTactic: () => undefined,
      }),
    );

    expect(panelHtml).toContain('Top IPs origen');
    expect(panelHtml).toContain('Tácticas MITRE ATT&amp;CK');
    expect(panelHtml).toContain('aria-pressed="true"');
    expect(panelHtml).toContain('aria-pressed="false"');
    expect(panelHtml).not.toMatch(/#[0-9a-fA-F]{3,6}/);

    const drawerHtml = renderToStaticMarkup(
      createElement(IncidentDrawer, {
        alert: alerts[0]!,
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

    expect(drawerHtml).toContain('Exportar Markdown');
    expect(drawerHtml).toContain('Exportar JSON');
  });
});
