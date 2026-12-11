import {
  Alert,
  AuditLogEntry,
  ForensicNote,
  Incident,
  NormalizedEvent,
  OPEN_ALERT_STATUSES,
  TimelineEntry,
} from '@sentinelops/shared';
import { AlertFilter, ISocRepository } from './socRepository.js';

const MAX_EVENTS_IN_MEMORY = 10_000;
const MAX_AUDIT_LOGS_IN_MEMORY = 5_000;

export class InMemorySocRepository implements ISocRepository {
  public readonly mode = 'memory' as const;

  private readonly events: NormalizedEvent[] = [];
  private readonly alerts = new Map<string, Alert>();
  private readonly incidents = new Map<string, Incident>();
  private readonly timelineByIncident = new Map<string, TimelineEntry[]>();
  private readonly notesByIncident = new Map<string, ForensicNote[]>();
  private readonly auditLogs: AuditLogEntry[] = [];

  public reset(): void {
    this.events.length = 0;
    this.alerts.clear();
    this.incidents.clear();
    this.timelineByIncident.clear();
    this.notesByIncident.clear();
    this.auditLogs.length = 0;
  }

  public async initialize(): Promise<void> {
    // No external connection required in memory mode
  }

  public async close(): Promise<void> {
    // Nothing to close in memory mode
  }

  public async checkHealth(): Promise<{ ok: boolean; latencyMs: number }> {
    return { ok: true, latencyMs: 0 };
  }

  public async insertEvents(newEvents: NormalizedEvent[]): Promise<void> {
    for (const event of newEvents) {
      this.events.push(structuredClone(event));
    }
    if (this.events.length > MAX_EVENTS_IN_MEMORY) {
      this.events.splice(0, this.events.length - MAX_EVENTS_IN_MEMORY);
    }
  }

  public async getRecentEventsSince(sinceIso: string, limit = 5000): Promise<NormalizedEvent[]> {
    const sinceMs = Date.parse(sinceIso);
    const matches = this.events
      .filter((event) => Date.parse(event.occurredAt) >= sinceMs)
      .sort((a, b) => Date.parse(b.occurredAt) - Date.parse(a.occurredAt))
      .slice(0, limit);
    return matches.map((event) => structuredClone(event));
  }

  public async getEventsBySourceIp(ip: string, limit = 100): Promise<NormalizedEvent[]> {
    const matches = this.events
      .filter((event) => event.sourceIp === ip || event.targetIp === ip)
      .sort((a, b) => Date.parse(b.occurredAt) - Date.parse(a.occurredAt))
      .slice(0, limit);
    return matches.map((event) => structuredClone(event));
  }

  public async countEventsSince(sinceIso: string): Promise<number> {
    const sinceMs = Date.parse(sinceIso);
    let count = 0;
    for (const event of this.events) {
      if (Date.parse(event.ingestedAt) >= sinceMs) {
        count += 1;
      }
    }
    return count;
  }

  public async createAlert(alert: Alert): Promise<Alert> {
    const copy = structuredClone(alert);
    this.alerts.set(copy.id, copy);
    return structuredClone(copy);
  }

  public async updateAlert(alert: Alert): Promise<Alert> {
    const copy = structuredClone(alert);
    this.alerts.set(copy.id, copy);
    return structuredClone(copy);
  }

  public async getAlertById(id: string): Promise<Alert | null> {
    const found = this.alerts.get(id);
    return found ? structuredClone(found) : null;
  }

  public async findOpenAlertByRuleAndSource(
    ruleId: string,
    sourceIp: string,
  ): Promise<Alert | null> {
    for (const alert of this.alerts.values()) {
      if (
        alert.ruleId === ruleId &&
        alert.sourceIp === sourceIp &&
        OPEN_ALERT_STATUSES.includes(alert.status)
      ) {
        return structuredClone(alert);
      }
    }
    return null;
  }

  public async listAlerts(filter: AlertFilter = {}): Promise<Alert[]> {
    const searchLower = filter.search?.trim().toLowerCase();
    const tacticLower = filter.tactic?.trim().toLowerCase();

    const filtered = Array.from(this.alerts.values()).filter((alert) => {
      if (filter.openOnly && !OPEN_ALERT_STATUSES.includes(alert.status)) {
        return false;
      }
      if (filter.severity && alert.severity !== filter.severity) {
        return false;
      }
      if (filter.status && alert.status !== filter.status) {
        return false;
      }
      if (tacticLower && !alert.mitre.tactic.toLowerCase().includes(tacticLower)) {
        return false;
      }
      if (searchLower) {
        const haystack = [
          alert.id,
          alert.ruleTitle,
          alert.sourceIp,
          alert.targetIp ?? '',
          alert.username ?? '',
          alert.summary,
          alert.mitre.techniqueId,
          alert.mitre.techniqueName,
          alert.rawPayloadSample,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(searchLower)) {
          return false;
        }
      }
      return true;
    });

    filtered.sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt));
    const limited = filter.limit ? filtered.slice(0, filter.limit) : filtered;
    return limited.map((alert) => structuredClone(alert));
  }

  public async listAlertsByIncidentId(incidentId: string): Promise<Alert[]> {
    return Array.from(this.alerts.values())
      .filter((alert) => alert.incidentId === incidentId)
      .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
      .map((alert) => structuredClone(alert));
  }

  public async listAlertsByIp(ip: string, limit = 500): Promise<Alert[]> {
    return Array.from(this.alerts.values())
      .filter((alert) => alert.sourceIp === ip || alert.targetIp === ip)
      .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
      .slice(0, limit)
      .map((alert) => structuredClone(alert));
  }

  public async createIncident(incident: Incident): Promise<Incident> {
    const copy = structuredClone(incident);
    this.incidents.set(copy.id, copy);
    return structuredClone(copy);
  }

  public async updateIncident(incident: Incident): Promise<Incident> {
    const copy = structuredClone(incident);
    this.incidents.set(copy.id, copy);
    return structuredClone(copy);
  }

  public async getIncidentById(id: string): Promise<Incident | null> {
    const found = this.incidents.get(id);
    return found ? structuredClone(found) : null;
  }

  public async listIncidents(limit = 100): Promise<Incident[]> {
    const list = Array.from(this.incidents.values())
      .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt))
      .slice(0, limit);
    return list.map((incident) => structuredClone(incident));
  }

  public async appendTimelineEntry(entry: TimelineEntry): Promise<TimelineEntry> {
    const list = this.timelineByIncident.get(entry.incidentId) ?? [];
    const copy = structuredClone(entry);
    list.push(copy);
    this.timelineByIncident.set(entry.incidentId, list);
    return structuredClone(copy);
  }

  public async getTimelineByIncidentId(incidentId: string, limit = 100): Promise<TimelineEntry[]> {
    const list = this.timelineByIncident.get(incidentId) ?? [];
    return [...list]
      .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
      .slice(0, limit)
      .map((entry) => structuredClone(entry));
  }

  public async addForensicNote(note: ForensicNote): Promise<ForensicNote> {
    const list = this.notesByIncident.get(note.incidentId) ?? [];
    const copy = structuredClone(note);
    list.push(copy);
    this.notesByIncident.set(note.incidentId, list);
    return structuredClone(copy);
  }

  public async getNotesByIncidentId(incidentId: string): Promise<ForensicNote[]> {
    const list = this.notesByIncident.get(incidentId) ?? [];
    return [...list]
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
      .map((note) => structuredClone(note));
  }

  public async appendAuditLog(entry: AuditLogEntry): Promise<AuditLogEntry> {
    const copy = structuredClone(entry);
    this.auditLogs.push(copy);
    if (this.auditLogs.length > MAX_AUDIT_LOGS_IN_MEMORY) {
      this.auditLogs.splice(0, this.auditLogs.length - MAX_AUDIT_LOGS_IN_MEMORY);
    }
    return structuredClone(copy);
  }

  public async listAuditLogs(limit = 100): Promise<AuditLogEntry[]> {
    return [...this.auditLogs]
      .reverse()
      .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
      .slice(0, limit)
      .map((entry) => structuredClone(entry));
  }
}
