import crypto from 'node:crypto';
import {
  Alert,
  AlertStatus,
  AuditLogEntry,
  AuthenticatedUser,
  ForensicNote,
  Incident,
  IncidentDetail,
  IpCorrelation,
  isValidStatusTransition,
  MitreMapping,
  NormalizedEvent,
  NormalizedEventInput,
  OPEN_ALERT_STATUSES,
  Severity,
  SocMetrics,
} from '@sentinelops/shared';
import { DetectionMatch, SigmaDetectionEngine } from '../detection/sigmaEngine.js';
import { AlertFilter, ISocRepository } from '../repositories/socRepository.js';
import { PlaybookCatalog } from './playbookCatalog.js';
import { SseHub } from './sseHub.js';

export class DomainError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  low: 10,
  medium: 22,
  high: 35,
  critical: 50,
};

export interface IngestResult {
  ingestedCount: number;
  alertsCreated: Alert[];
  alertsUpdated: Alert[];
}

export class SocService {
  private readonly repository: ISocRepository;
  private readonly engine: SigmaDetectionEngine;
  private readonly playbooks: PlaybookCatalog;
  private readonly sseHub: SseHub;

  constructor(params: {
    repository: ISocRepository;
    engine: SigmaDetectionEngine;
    playbooks: PlaybookCatalog;
    sseHub: SseHub;
  }) {
    this.repository = params.repository;
    this.engine = params.engine;
    this.playbooks = params.playbooks;
    this.sseHub = params.sseHub;
  }

  public async ingestEvents(
    inputs: NormalizedEventInput[],
    actor = 'ingest-sensor',
    actorRole: AuditLogEntry['actorRole'] = 'ingest_sensor',
  ): Promise<IngestResult> {
    const nowIso = new Date().toISOString();
    const normalizedEvents: NormalizedEvent[] = inputs.map((input) => ({
      ...input,
      id: crypto.randomUUID(),
      occurredAt: input.occurredAt ?? nowIso,
      ingestedAt: nowIso,
    }));

    await this.repository.insertEvents(normalizedEvents);

    const alertsCreated: Alert[] = [];
    const alertsUpdated: Alert[] = [];

    for (const event of normalizedEvents) {
      const matches = this.engine.evaluate(event);
      for (const match of matches) {
        const result = await this.handleDetectionMatch(match);
        if (result.created) {
          alertsCreated.push(result.alert);
        } else {
          alertsUpdated.push(result.alert);
        }
      }
    }

    await this.recordAudit({
      actor,
      actorRole,
      action: 'events.ingest',
      resourceType: 'event_batch',
      resourceId: normalizedEvents[0]?.id ?? 'empty',
      outcome: 'success',
      details: `Ingested ${normalizedEvents.length} events; created ${alertsCreated.length} alerts, updated ${alertsUpdated.length} alerts`,
    });

    if (alertsCreated.length > 0 || alertsUpdated.length > 0 || normalizedEvents.length > 0) {
      await this.broadcastMetrics();
    }

    return {
      ingestedCount: normalizedEvents.length,
      alertsCreated,
      alertsUpdated,
    };
  }

  public async listAlerts(filter?: AlertFilter): Promise<Alert[]> {
    return this.repository.listAlerts(filter);
  }

  public async getAlertById(id: string): Promise<Alert> {
    const alert = await this.repository.getAlertById(id);
    if (!alert) {
      throw new DomainError(404, 'ALERT_NOT_FOUND', `Alert ${id} was not found`);
    }
    return alert;
  }

  public async listIncidents(limit = 100): Promise<Incident[]> {
    return this.repository.listIncidents(limit);
  }

  public async getIncidentDetail(incidentId: string): Promise<IncidentDetail> {
    const incident = await this.repository.getIncidentById(incidentId);
    if (!incident) {
      throw new DomainError(404, 'INCIDENT_NOT_FOUND', `Incident ${incidentId} was not found`);
    }

    const [allAlerts, timeline, notes] = await Promise.all([
      this.repository.listAlerts({ limit: 500 }),
      this.repository.getTimelineByIncidentId(incidentId, 150),
      this.repository.getNotesByIncidentId(incidentId),
    ]);

    const incidentAlerts = allAlerts.filter((a) => a.incidentId === incidentId);
    const playbook = this.playbooks.getById(incident.playbookId);

    return {
      ...incident,
      alerts: incidentAlerts,
      timeline,
      notes,
      playbook,
    };
  }

  public async updateAlertStatus(params: {
    alertId: string;
    nextStatus: AlertStatus;
    reason?: string;
    user: AuthenticatedUser;
  }): Promise<{ alert: Alert; incident: Incident }> {
    const alert = await this.getAlertById(params.alertId);
    if (!isValidStatusTransition(alert.status, params.nextStatus)) {
      await this.recordAudit({
        actor: params.user.username,
        actorRole: params.user.role,
        action: 'alert.status_transition',
        resourceType: 'alert',
        resourceId: alert.id,
        outcome: 'denied',
        details: `Invalid transition ${alert.status} -> ${params.nextStatus}`,
      });
      throw new DomainError(
        409,
        'INVALID_STATUS_TRANSITION',
        `Transition from "${alert.status}" to "${params.nextStatus}" is not permitted`,
      );
    }

    const nowIso = new Date().toISOString();
    const updatedAlert: Alert = {
      ...alert,
      status: params.nextStatus,
      firstTriagedAt:
        alert.firstTriagedAt ?? (params.nextStatus === 'triaging' ? nowIso : undefined),
      containedAt:
        alert.containedAt ?? (params.nextStatus === 'contained' ? nowIso : undefined),
      resolvedAt:
        alert.resolvedAt ??
        (params.nextStatus === 'resolved' || params.nextStatus === 'false_positive'
          ? nowIso
          : undefined),
      assignedTo: alert.assignedTo ?? params.user.username,
    };

    await this.repository.updateAlert(updatedAlert);

    const incident = await this.repository.getIncidentById(alert.incidentId);
    if (!incident) {
      throw new DomainError(404, 'INCIDENT_NOT_FOUND', `Incident ${alert.incidentId} was not found`);
    }

    const updatedIncident: Incident = {
      ...incident,
      status: params.nextStatus,
      updatedAt: nowIso,
      firstTriagedAt: updatedIncidentTimestamp(incident.firstTriagedAt, updatedAlert.firstTriagedAt),
      containedAt: updatedIncidentTimestamp(incident.containedAt, updatedAlert.containedAt),
      resolvedAt: updatedIncidentTimestamp(incident.resolvedAt, updatedAlert.resolvedAt),
      assignedTo: incident.assignedTo ?? params.user.username,
    };

    await this.repository.updateIncident(updatedIncident);

    await this.repository.appendTimelineEntry({
      id: crypto.randomUUID(),
      incidentId: incident.id,
      alertId: alert.id,
      timestamp: nowIso,
      kind: 'status_change',
      actor: params.user.displayName,
      actorRole: params.user.role,
      summary: `Status changed from ${alert.status} to ${params.nextStatus}${params.reason ? ` — ${params.reason}` : ''}`,
    });

    await this.recordAudit({
      actor: params.user.username,
      actorRole: params.user.role,
      action: 'alert.status_transition',
      resourceType: 'alert',
      resourceId: alert.id,
      outcome: 'success',
      details: `${alert.status} -> ${params.nextStatus}${params.reason ? ` (${params.reason})` : ''}`,
    });

    this.sseHub.broadcast({
      type: 'alert.updated',
      timestamp: nowIso,
      data: updatedAlert,
    });
    this.sseHub.broadcast({
      type: 'incident.updated',
      timestamp: nowIso,
      data: updatedIncident,
    });
    await this.broadcastMetrics();

    return { alert: updatedAlert, incident: updatedIncident };
  }

  public async assignIncident(params: {
    incidentId: string;
    assignedTo: string;
    user: AuthenticatedUser;
  }): Promise<Incident> {
    const incident = await this.repository.getIncidentById(params.incidentId);
    if (!incident) {
      throw new DomainError(404, 'INCIDENT_NOT_FOUND', `Incident ${params.incidentId} was not found`);
    }

    const nowIso = new Date().toISOString();
    const updatedIncident: Incident = {
      ...incident,
      assignedTo: params.assignedTo,
      updatedAt: nowIso,
    };

    await this.repository.updateIncident(updatedIncident);

    const allAlerts = await this.repository.listAlerts({ limit: 500 });
    for (const alert of allAlerts) {
      if (alert.incidentId === incident.id) {
        const updatedAlert: Alert = { ...alert, assignedTo: params.assignedTo };
        await this.repository.updateAlert(updatedAlert);
        this.sseHub.broadcast({
          type: 'alert.updated',
          timestamp: nowIso,
          data: updatedAlert,
        });
      }
    }

    await this.repository.appendTimelineEntry({
      id: crypto.randomUUID(),
      incidentId: incident.id,
      timestamp: nowIso,
      kind: 'assignment',
      actor: params.user.displayName,
      actorRole: params.user.role,
      summary: `Incident assigned to ${params.assignedTo}`,
    });

    await this.recordAudit({
      actor: params.user.username,
      actorRole: params.user.role,
      action: 'incident.assign',
      resourceType: 'incident',
      resourceId: incident.id,
      outcome: 'success',
      details: `Assigned to ${params.assignedTo}`,
    });

    this.sseHub.broadcast({
      type: 'incident.updated',
      timestamp: nowIso,
      data: updatedIncident,
    });

    return updatedIncident;
  }

  public async addForensicNote(params: {
    incidentId: string;
    content: string;
    user: AuthenticatedUser;
  }): Promise<ForensicNote> {
    const incident = await this.repository.getIncidentById(params.incidentId);
    if (!incident) {
      throw new DomainError(404, 'INCIDENT_NOT_FOUND', `Incident ${params.incidentId} was not found`);
    }

    const nowIso = new Date().toISOString();
    const note: ForensicNote = {
      id: crypto.randomUUID(),
      incidentId: incident.id,
      author: params.user.displayName,
      authorRole: params.user.role,
      content: params.content,
      createdAt: nowIso,
    };

    await this.repository.addForensicNote(note);

    await this.repository.appendTimelineEntry({
      id: crypto.randomUUID(),
      incidentId: incident.id,
      timestamp: nowIso,
      kind: 'note',
      actor: params.user.displayName,
      actorRole: params.user.role,
      summary: 'Forensic note added',
      payload: params.content,
    });

    await this.recordAudit({
      actor: params.user.username,
      actorRole: params.user.role,
      action: 'incident.add_note',
      resourceType: 'incident',
      resourceId: incident.id,
      outcome: 'success',
      details: `Added forensic note (${params.content.length} chars)`,
    });

    return note;
  }

  public async correlateIp(ip: string): Promise<IpCorrelation> {
    const [events, allAlerts] = await Promise.all([
      this.repository.getEventsBySourceIp(ip, 100),
      this.repository.listAlerts({ limit: 500 }),
    ]);

    const ipAlerts = allAlerts.filter((a) => a.sourceIp === ip || a.targetIp === ip);
    const openAlerts = ipAlerts.filter((a) => OPEN_ALERT_STATUSES.includes(a.status));

    const targetedAssets = new Set<string>();
    const usernames = new Set<string>();
    const techniquesMap = new Map<string, MitreMapping>();
    const playbookIds = new Set<string>();

    for (const event of events) {
      if (event.targetIp && event.targetIp !== ip) {
        targetedAssets.add(event.targetIp);
      }
      if (event.username) {
        usernames.add(event.username);
      }
    }

    let rawRisk = 0;
    for (const alert of ipAlerts) {
      if (alert.targetIp && alert.targetIp !== ip) {
        targetedAssets.add(alert.targetIp);
      }
      if (alert.username) {
        usernames.add(alert.username);
      }
      techniquesMap.set(alert.mitre.techniqueId, alert.mitre);
      playbookIds.add(alert.playbookId);
      rawRisk += SEVERITY_WEIGHT[alert.severity];
      if (OPEN_ALERT_STATUSES.includes(alert.status)) {
        rawRisk += 10;
      }
    }

    if (events.length >= 10) {
      rawRisk += 10;
    }

    const timestamps = [
      ...events.map((e) => e.occurredAt),
      ...ipAlerts.map((a) => a.firstSeenAt),
      ...ipAlerts.map((a) => a.lastSeenAt),
    ].sort();

    return {
      ip,
      riskScore: Math.min(100, rawRisk),
      totalEvents: events.length,
      totalAlerts: ipAlerts.length,
      openAlerts: openAlerts.length,
      firstSeenAt: timestamps[0],
      lastSeenAt: timestamps[timestamps.length - 1],
      targetedAssets: Array.from(targetedAssets),
      usernamesObserved: Array.from(usernames),
      mitreTechniques: Array.from(techniquesMap.values()),
      alerts: ipAlerts,
      recentEvents: events.slice(0, 20),
      recommendedPlaybookIds: Array.from(playbookIds),
    };
  }

  public async getMetrics(): Promise<SocMetrics> {
    const nowMs = Date.now();
    const fiveMinutesAgoIso = new Date(nowMs - 5 * 60_000).toISOString();

    const [alerts, recentEventCount] = await Promise.all([
      this.repository.listAlerts({ limit: 1000 }),
      this.repository.countEventsSince(fiveMinutesAgoIso),
    ]);

    const alertsBySeverity = { low: 0, medium: 0, high: 0, critical: 0 };
    const alertsByStatus = {
      new: 0,
      triaging: 0,
      investigating: 0,
      contained: 0,
      resolved: 0,
      false_positive: 0,
    };

    let openAlerts = 0;
    let criticalAndHighOpen = 0;
    const mttaDurationsSec: number[] = [];
    const mttrDurationsSec: number[] = [];

    for (const alert of alerts) {
      alertsBySeverity[alert.severity] += 1;
      alertsByStatus[alert.status] += 1;

      if (OPEN_ALERT_STATUSES.includes(alert.status)) {
        openAlerts += 1;
        if (alert.severity === 'critical' || alert.severity === 'high') {
          criticalAndHighOpen += 1;
        }
      }

      const createdMs = Date.parse(alert.createdAt);
      if (alert.firstTriagedAt) {
        const triagedMs = Date.parse(alert.firstTriagedAt);
        if (triagedMs >= createdMs) {
          mttaDurationsSec.push((triagedMs - createdMs) / 1000);
        }
      }

      const terminalTime = alert.resolvedAt ?? alert.containedAt;
      if (terminalTime) {
        const endMs = Date.parse(terminalTime);
        if (endMs >= createdMs) {
          mttrDurationsSec.push((endMs - createdMs) / 1000);
        }
      }
    }

    const average = (values: number[]): number | null => {
      if (values.length === 0) return null;
      const sum = values.reduce((acc, v) => acc + v, 0);
      return Math.round((sum / values.length) * 10) / 10;
    };

    return {
      openAlerts,
      criticalAndHighOpen,
      totalAlerts: alerts.length,
      mttaSeconds: average(mttaDurationsSec),
      mttrSeconds: average(mttrDurationsSec),
      eventsPerMinute: Math.round((recentEventCount / 5) * 10) / 10,
      alertsBySeverity,
      alertsByStatus,
      activeSseClients: this.sseHub.getClientCount(),
      generatedAt: new Date(nowMs).toISOString(),
    };
  }

  public async listAuditLogs(limit = 100): Promise<AuditLogEntry[]> {
    return this.repository.listAuditLogs(limit);
  }

  public async recordAudit(
    params: Omit<AuditLogEntry, 'id' | 'timestamp'>,
  ): Promise<AuditLogEntry> {
    const entry: AuditLogEntry = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      ...params,
    };
    return this.repository.appendAuditLog(entry);
  }

  public async broadcastMetrics(): Promise<void> {
    const metrics = await this.getMetrics();
    this.sseHub.broadcast({
      type: 'metrics.updated',
      timestamp: metrics.generatedAt,
      data: metrics,
    });
  }

  private async handleDetectionMatch(
    match: DetectionMatch,
  ): Promise<{ alert: Alert; created: boolean }> {
    const { rule, triggerEvent, matchedEvents } = match;
    const nowIso = new Date().toISOString();
    const existing = await this.repository.findOpenAlertByRuleAndSource(
      rule.id,
      triggerEvent.sourceIp,
    );

    if (existing) {
      const sampleIds = Array.from(
        new Set([...existing.sampleEventIds, triggerEvent.id]),
      ).slice(-15);
      const updatedAlert: Alert = {
        ...existing,
        eventCount: existing.eventCount + 1,
        lastSeenAt: triggerEvent.occurredAt,
        sampleEventIds: sampleIds,
        rawPayloadSample: triggerEvent.rawPayload,
        summary: `${rule.title} from ${triggerEvent.sourceIp} (${existing.eventCount + 1} correlated events)`,
      };
      await this.repository.updateAlert(updatedAlert);

      const incident = await this.repository.getIncidentById(existing.incidentId);
      if (incident) {
        const targets = new Set(incident.affectedTargets);
        if (triggerEvent.targetIp) targets.add(triggerEvent.targetIp);
        const updatedIncident: Incident = {
          ...incident,
          affectedTargets: Array.from(targets),
          updatedAt: nowIso,
        };
        await this.repository.updateIncident(updatedIncident);
        await this.repository.appendTimelineEntry({
          id: crypto.randomUUID(),
          incidentId: incident.id,
          alertId: updatedAlert.id,
          timestamp: triggerEvent.occurredAt,
          kind: 'event',
          actor: 'sigma-engine',
          summary: `Additional event matched ${rule.id} (${triggerEvent.eventType})`,
          payload: triggerEvent.rawPayload,
        });
        this.sseHub.broadcast({
          type: 'incident.updated',
          timestamp: nowIso,
          data: updatedIncident,
        });
      }

      this.sseHub.broadcast({
        type: 'alert.updated',
        timestamp: nowIso,
        data: updatedAlert,
      });

      return { alert: updatedAlert, created: false };
    }

    const incidentId = crypto.randomUUID();
    const alertId = crypto.randomUUID();
    const affectedTargets = Array.from(
      new Set(
        matchedEvents
          .map((e) => e.targetIp)
          .filter((ip): ip is string => Boolean(ip)),
      ),
    );

    const alert: Alert = {
      id: alertId,
      incidentId,
      ruleId: rule.id,
      ruleTitle: rule.title,
      severity: rule.severity,
      status: 'new',
      mitre: rule.mitre,
      sourceIp: triggerEvent.sourceIp,
      targetIp: triggerEvent.targetIp,
      username: triggerEvent.username,
      eventCount: matchedEvents.length,
      firstSeenAt: matchedEvents[0]?.occurredAt ?? triggerEvent.occurredAt,
      lastSeenAt: triggerEvent.occurredAt,
      createdAt: nowIso,
      summary: `${rule.title} from ${triggerEvent.sourceIp} (${matchedEvents.length} correlated events)`,
      sampleEventIds: matchedEvents.map((e) => e.id).slice(-15),
      rawPayloadSample: triggerEvent.rawPayload,
      playbookId: rule.playbookId,
    };

    const incident: Incident = {
      id: incidentId,
      title: `[${rule.mitre.techniqueId}] ${rule.title} — ${triggerEvent.sourceIp}`,
      severity: rule.severity,
      status: 'new',
      mitre: rule.mitre,
      primarySourceIp: triggerEvent.sourceIp,
      affectedTargets,
      createdAt: nowIso,
      updatedAt: nowIso,
      alertIds: [alertId],
      playbookId: rule.playbookId,
    };

    await this.repository.createIncident(incident);
    await this.repository.createAlert(alert);

    await this.repository.appendTimelineEntry({
      id: crypto.randomUUID(),
      incidentId,
      alertId,
      timestamp: nowIso,
      kind: 'alert',
      actor: 'sigma-engine',
      summary: `Alert triggered by rule ${rule.id} (${rule.mitre.tactic} / ${rule.mitre.techniqueId})`,
      payload: triggerEvent.rawPayload,
    });

    for (const evt of matchedEvents.slice(-5)) {
      await this.repository.appendTimelineEntry({
        id: crypto.randomUUID(),
        incidentId,
        alertId,
        timestamp: evt.occurredAt,
        kind: 'event',
        actor: evt.source,
        summary: `${evt.eventType} ${evt.sourceIp}${evt.targetIp ? ` -> ${evt.targetIp}` : ''}${evt.targetPort ? `:${evt.targetPort}` : ''}`,
        payload: evt.rawPayload,
      });
    }

    this.sseHub.broadcast({
      type: 'alert.created',
      timestamp: nowIso,
      data: alert,
    });
    this.sseHub.broadcast({
      type: 'incident.updated',
      timestamp: nowIso,
      data: incident,
    });

    return { alert, created: true };
  }
}

const updatedIncidentTimestamp = (
  current: string | undefined,
  candidate: string | undefined,
): string | undefined => {
  return current ?? candidate;
};
