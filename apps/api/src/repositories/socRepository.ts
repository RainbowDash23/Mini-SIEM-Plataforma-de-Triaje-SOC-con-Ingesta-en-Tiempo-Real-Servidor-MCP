import {
  Alert,
  AlertStatus,
  AuditLogEntry,
  ForensicNote,
  Incident,
  NormalizedEvent,
  Severity,
  TimelineEntry,
} from '@sentinelops/shared';

export interface AlertFilter {
  severity?: Severity;
  status?: AlertStatus;
  tactic?: string;
  search?: string;
  openOnly?: boolean;
  limit?: number;
}

export interface ISocRepository {
  readonly mode: 'memory' | 'postgres';
  initialize(): Promise<void>;
  close(): Promise<void>;
  checkHealth(): Promise<{ ok: boolean; latencyMs: number }>;

  // Events
  insertEvents(events: NormalizedEvent[]): Promise<void>;
  getRecentEventsSince(sinceIso: string, limit?: number): Promise<NormalizedEvent[]>;
  getEventsBySourceIp(ip: string, limit?: number): Promise<NormalizedEvent[]>;
  countEventsSince(sinceIso: string): Promise<number>;

  // Alerts
  createAlert(alert: Alert): Promise<Alert>;
  updateAlert(alert: Alert): Promise<Alert>;
  getAlertById(id: string): Promise<Alert | null>;
  findOpenAlertByRuleAndSource(ruleId: string, sourceIp: string): Promise<Alert | null>;
  listAlerts(filter?: AlertFilter): Promise<Alert[]>;
  listAlertsByIncidentId(incidentId: string): Promise<Alert[]>;
  listAlertsByIp(ip: string, limit?: number): Promise<Alert[]>;

  // Incidents
  createIncident(incident: Incident): Promise<Incident>;
  updateIncident(incident: Incident): Promise<Incident>;
  getIncidentById(id: string): Promise<Incident | null>;
  listIncidents(limit?: number): Promise<Incident[]>;

  // Timeline & Forensic Notes
  appendTimelineEntry(entry: TimelineEntry): Promise<TimelineEntry>;
  getTimelineByIncidentId(incidentId: string, limit?: number): Promise<TimelineEntry[]>;
  addForensicNote(note: ForensicNote): Promise<ForensicNote>;
  getNotesByIncidentId(incidentId: string): Promise<ForensicNote[]>;

  // Immutable Audit Log
  appendAuditLog(entry: AuditLogEntry): Promise<AuditLogEntry>;
  listAuditLogs(limit?: number): Promise<AuditLogEntry[]>;
}
