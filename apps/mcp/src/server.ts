import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import {
  CorrelateIpInputSchema,
  CorrelateIpOutput,
  CorrelateIpOutputSchema,
  GetIncidentTimelineInputSchema,
  GetIncidentTimelineOutput,
  GetIncidentTimelineOutputSchema,
  ListOpenAlertsInputSchema,
  ListOpenAlertsOutput,
  ListOpenAlertsOutputSchema,
  SuggestPlaybookBaseSchema,
  SuggestPlaybookInputSchema,
  SuggestPlaybookOutput,
  SuggestPlaybookOutputSchema,
} from '@sentinelops/shared';
import { ReadOnlySocDataSource } from './client/readOnlySocClient.js';
import { defaultStderrAuditSink, McpAuditSink } from './security/auditLogger.js';
import { createPromptInjectionGuard } from './security/promptInjectionGuard.js';

export interface SentinelOpsMcpHandlers {
  listOpenAlerts(rawInput: unknown): Promise<ListOpenAlertsOutput>;
  correlateIp(rawInput: unknown): Promise<CorrelateIpOutput>;
  getIncidentTimeline(rawInput: unknown): Promise<GetIncidentTimelineOutput>;
  suggestPlaybook(rawInput: unknown): Promise<SuggestPlaybookOutput>;
}

export const createSentinelOpsMcpHandlers = (
  dataSource: ReadOnlySocDataSource,
  auditSink: McpAuditSink = defaultStderrAuditSink,
): SentinelOpsMcpHandlers => {
  const listOpenAlerts = async (rawInput: unknown): Promise<ListOpenAlertsOutput> => {
    const parsed = ListOpenAlertsInputSchema.parse(rawInput ?? {});
    const guard = createPromptInjectionGuard();
    try {
      const alerts = await dataSource.listOpenAlerts({
        severity: parsed.severity,
        status: parsed.status,
        tactic: parsed.tactic,
        limit: parsed.limit,
      });

      const safeAlerts = alerts.map((alert, index) => ({
        id: alert.id,
        incidentId: alert.incidentId,
        ruleId: alert.ruleId,
        ruleTitle: alert.ruleTitle,
        severity: alert.severity,
        status: alert.status,
        mitre: alert.mitre,
        sourceIp: alert.sourceIp,
        targetIp: alert.targetIp,
        eventCount: alert.eventCount,
        assignedTo: alert.assignedTo,
        createdAt: alert.createdAt,
        untrustedSummary: guard.wrap(`alerts[${index}].summary`, alert.summary, 600),
        untrustedRawPayloadSample: guard.wrap(
          `alerts[${index}].rawPayloadSample`,
          alert.rawPayloadSample,
          1200,
        ),
      }));

      const security = guard.buildMetadata();
      const output = ListOpenAlertsOutputSchema.parse({
        count: safeAlerts.length,
        alerts: safeAlerts,
        security,
      });

      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'list_open_alerts',
        outcome: 'success',
        argsSummary: parsed,
        promptInjectionSignalsDetected: security.promptInjectionSignalsDetected,
      });

      return output;
    } catch (error) {
      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'list_open_alerts',
        outcome: 'error',
        argsSummary: parsed,
        promptInjectionSignalsDetected: 0,
        errorMessage: error instanceof Error ? error.message : 'Unknown error',
      });
      throw error;
    }
  };

  const correlateIp = async (rawInput: unknown): Promise<CorrelateIpOutput> => {
    const parsed = CorrelateIpInputSchema.parse(rawInput);
    const guard = createPromptInjectionGuard();
    try {
      const correlation = await dataSource.correlateIp(parsed.ip);
      const recentUntrustedPayloads = correlation.recentEvents.slice(0, 15).map((evt, index) => ({
        eventId: evt.id,
        occurredAt: evt.occurredAt,
        source: evt.source,
        eventType: evt.eventType,
        untrustedRawPayload: guard.wrap(`recentEvents[${index}].rawPayload`, evt.rawPayload, 1200),
      }));

      const usernamesObserved = correlation.usernamesObserved.map((value, index) =>
        guard.wrap(`usernamesObserved[${index}]`, value, 128),
      );

      const security = guard.buildMetadata();
      const output = CorrelateIpOutputSchema.parse({
        ip: correlation.ip,
        riskScore: correlation.riskScore,
        totalEvents: correlation.totalEvents,
        totalAlerts: correlation.totalAlerts,
        openAlerts: correlation.openAlerts,
        firstSeenAt: correlation.firstSeenAt,
        lastSeenAt: correlation.lastSeenAt,
        targetedAssets: correlation.targetedAssets,
        usernamesObserved,
        mitreTechniques: correlation.mitreTechniques,
        recommendedPlaybookIds: correlation.recommendedPlaybookIds,
        recentUntrustedPayloads,
        security,
      });

      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'correlate_ip',
        outcome: 'success',
        argsSummary: { ip: parsed.ip },
        promptInjectionSignalsDetected: security.promptInjectionSignalsDetected,
      });

      return output;
    } catch (error) {
      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'correlate_ip',
        outcome: 'error',
        argsSummary: { ip: parsed.ip },
        promptInjectionSignalsDetected: 0,
        errorMessage: error instanceof Error ? error.message : 'Unknown error',
      });
      throw error;
    }
  };

  const getIncidentTimeline = async (rawInput: unknown): Promise<GetIncidentTimelineOutput> => {
    const parsed = GetIncidentTimelineInputSchema.parse(rawInput);
    const guard = createPromptInjectionGuard();
    try {
      const detail = await dataSource.getIncidentDetail(parsed.incidentId);
      if (!detail) {
        throw new Error(`Incident ${parsed.incidentId} was not found`);
      }

      const timeline = detail.timeline.slice(0, parsed.limit).map((entry, index) => ({
        id: entry.id,
        timestamp: entry.timestamp,
        kind: entry.kind,
        actor: entry.actor,
        untrustedSummary: guard.wrap(`timeline[${index}].summary`, entry.summary, 600),
        untrustedPayload: entry.payload
          ? guard.wrap(`timeline[${index}].payload`, entry.payload, 1500)
          : undefined,
      }));

      const security = guard.buildMetadata();
      const output = GetIncidentTimelineOutputSchema.parse({
        incident: {
          id: detail.id,
          title: detail.title,
          severity: detail.severity,
          status: detail.status,
          mitre: detail.mitre,
          primarySourceIp: detail.primarySourceIp,
          assignedTo: detail.assignedTo,
          createdAt: detail.createdAt,
          updatedAt: detail.updatedAt,
        },
        entriesCount: timeline.length,
        timeline,
        security,
      });

      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'get_incident_timeline',
        outcome: 'success',
        argsSummary: { incidentId: parsed.incidentId, limit: parsed.limit },
        promptInjectionSignalsDetected: security.promptInjectionSignalsDetected,
      });

      return output;
    } catch (error) {
      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'get_incident_timeline',
        outcome: 'error',
        argsSummary: { incidentId: parsed.incidentId },
        promptInjectionSignalsDetected: 0,
        errorMessage: error instanceof Error ? error.message : 'Unknown error',
      });
      throw error;
    }
  };

  const suggestPlaybook = async (rawInput: unknown): Promise<SuggestPlaybookOutput> => {
    const parsed = SuggestPlaybookInputSchema.parse(rawInput);
    const guard = createPromptInjectionGuard();
    try {
      if (parsed.incidentId) {
        const detail = await dataSource.getIncidentDetail(parsed.incidentId);
        if (!detail) {
          throw new Error(`Incident ${parsed.incidentId} was not found`);
        }
        const security = guard.buildMetadata();
        const output = SuggestPlaybookOutputSchema.parse({
          matchedBy: 'incident',
          incidentContext: {
            incidentId: detail.id,
            status: detail.status,
            severity: detail.severity,
            primarySourceIp: detail.primarySourceIp,
          },
          playbook: detail.playbook,
          security,
        });

        auditSink({
          timestamp: new Date().toISOString(),
          tool: 'suggest_playbook',
          outcome: 'success',
          argsSummary: { incidentId: parsed.incidentId },
          promptInjectionSignalsDetected: 0,
        });
        return output;
      }

      const playbooks = await dataSource.listPlaybooks();
      const targetTech = (parsed.techniqueId ?? '').toUpperCase();
      const baseTech = targetTech.split('.')[0] ?? targetTech;
      const matched =
        playbooks.find((pb) => pb.mitreTechniqueId.toUpperCase() === targetTech) ??
        playbooks.find((pb) => pb.mitreTechniqueId.toUpperCase() === baseTech);
      const fallback = playbooks.find((pb) => pb.id === 'pb-generic-triage') ?? playbooks[0];

      if (!matched && !fallback) {
        throw new Error('No playbooks available in SentinelOps catalog');
      }

      const security = guard.buildMetadata();
      const output = SuggestPlaybookOutputSchema.parse({
        matchedBy: matched ? 'technique' : 'fallback',
        playbook: matched ?? fallback!,
        security,
      });

      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'suggest_playbook',
        outcome: 'success',
        argsSummary: { techniqueId: parsed.techniqueId },
        promptInjectionSignalsDetected: 0,
      });

      return output;
    } catch (error) {
      auditSink({
        timestamp: new Date().toISOString(),
        tool: 'suggest_playbook',
        outcome: 'error',
        argsSummary: parsed,
        promptInjectionSignalsDetected: 0,
        errorMessage: error instanceof Error ? error.message : 'Unknown error',
      });
      throw error;
    }
  };

  return {
    listOpenAlerts,
    correlateIp,
    getIncidentTimeline,
    suggestPlaybook,
  };
};

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

export const createSentinelOpsMcpServer = (
  dataSource: ReadOnlySocDataSource,
  auditSink: McpAuditSink = defaultStderrAuditSink,
): { server: McpServer; handlers: SentinelOpsMcpHandlers } => {
  const handlers = createSentinelOpsMcpHandlers(dataSource, auditSink);

  const server = new McpServer({
    name: 'sentinelops-soc-mcp',
    version: '0.1.0',
  });

  server.tool(
    'list_open_alerts',
    'Read-only: List currently open SOC alerts with optional severity, status, MITRE tactic, and limit filters. Untrusted telemetry fields are delimited against prompt injection.',
    ListOpenAlertsInputSchema.shape,
    READ_ONLY_ANNOTATIONS,
    async (args) => {
      const result = await handlers.listOpenAlerts(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  server.tool(
    'correlate_ip',
    'Read-only: Correlate an IPv4/IPv6 address across ingested security events, alerts, targeted assets, usernames, and MITRE ATT&CK techniques.',
    CorrelateIpInputSchema.shape,
    READ_ONLY_ANNOTATIONS,
    async (args) => {
      const result = await handlers.correlateIp(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  server.tool(
    'get_incident_timeline',
    'Read-only: Fetch chronological forensic timeline entries and metadata for a specific SOC incident UUID.',
    GetIncidentTimelineInputSchema.shape,
    READ_ONLY_ANNOTATIONS,
    async (args) => {
      const result = await handlers.getIncidentTimeline(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  server.tool(
    'suggest_playbook',
    'Read-only: Return the recommended structured Incident Response playbook for an incident UUID or MITRE ATT&CK technique ID (e.g. T1110, T1190).',
    SuggestPlaybookBaseSchema.shape,
    READ_ONLY_ANNOTATIONS,
    async (args) => {
      const result = await handlers.suggestPlaybook(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  return { server, handlers };
};
