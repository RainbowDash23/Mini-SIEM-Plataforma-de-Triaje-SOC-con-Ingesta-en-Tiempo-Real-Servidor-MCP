import fs from 'node:fs/promises';
import path from 'node:path';
import { Pool } from 'pg';
import {
  Alert,
  AlertStatus,
  AuditLogEntry,
  EventSource,
  ForensicNote,
  Incident,
  NormalizedEvent,
  Severity,
  SocRole,
  TimelineEntry,
  TimelineEntryKind,
} from '@sentinelops/shared';
import { AlertFilter, ISocRepository } from './socRepository.js';

interface EventRow {
  id: string;
  occurred_at: Date | string;
  ingested_at: Date | string;
  source: EventSource;
  event_type: string;
  severity_hint: Severity | null;
  source_ip: string;
  target_ip: string | null;
  source_port: number | null;
  target_port: number | null;
  protocol: string | null;
  username: string | null;
  http_method: string | null;
  http_path: string | null;
  http_status: number | null;
  user_agent: string | null;
  action: string | null;
  raw_payload: string;
  metadata: Record<string, string | number | boolean | null> | null;
}

interface AlertRow {
  id: string;
  incident_id: string;
  rule_id: string;
  rule_title: string;
  severity: Severity;
  status: AlertStatus;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
  source_ip: string;
  target_ip: string | null;
  username: string | null;
  event_count: number;
  first_seen_at: Date | string;
  last_seen_at: Date | string;
  created_at: Date | string;
  first_triaged_at: Date | string | null;
  contained_at: Date | string | null;
  resolved_at: Date | string | null;
  assigned_to: string | null;
  summary: string;
  sample_event_ids: string[];
  raw_payload_sample: string;
  playbook_id: string;
}

interface IncidentRow {
  id: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
  primary_source_ip: string;
  affected_targets: string[];
  assigned_to: string | null;
  created_at: Date | string;
  updated_at: Date | string;
  first_triaged_at: Date | string | null;
  contained_at: Date | string | null;
  resolved_at: Date | string | null;
  playbook_id: string;
  alert_ids?: string[];
}

interface TimelineRow {
  id: string;
  incident_id: string;
  alert_id: string | null;
  timestamp: Date | string;
  kind: TimelineEntryKind;
  actor: string;
  actor_role: SocRole | null;
  summary: string;
  payload: string | null;
}

interface NoteRow {
  id: string;
  incident_id: string;
  author: string;
  author_role: SocRole;
  content: string;
  created_at: Date | string;
}

interface AuditRow {
  id: string;
  timestamp: Date | string;
  actor: string;
  actor_role: AuditLogEntry['actorRole'];
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: AuditLogEntry['outcome'];
  details: string;
}

const toIso = (value: Date | string): string =>
  value instanceof Date ? value.toISOString() : new Date(value).toISOString();

const toOptionalIso = (value: Date | string | null): string | undefined =>
  value ? toIso(value) : undefined;

const mapEventRow = (row: EventRow): NormalizedEvent => ({
  id: row.id,
  occurredAt: toIso(row.occurred_at),
  ingestedAt: toIso(row.ingested_at),
  source: row.source,
  eventType: row.event_type,
  severityHint: row.severity_hint ?? undefined,
  sourceIp: row.source_ip,
  targetIp: row.target_ip ?? undefined,
  sourcePort: row.source_port ?? undefined,
  targetPort: row.target_port ?? undefined,
  protocol: row.protocol ?? undefined,
  username: row.username ?? undefined,
  httpMethod: row.http_method ?? undefined,
  httpPath: row.http_path ?? undefined,
  httpStatus: row.http_status ?? undefined,
  userAgent: row.user_agent ?? undefined,
  action: row.action ?? undefined,
  rawPayload: row.raw_payload,
  metadata: row.metadata ?? undefined,
});

const mapAlertRow = (row: AlertRow): Alert => ({
  id: row.id,
  incidentId: row.incident_id,
  ruleId: row.rule_id,
  ruleTitle: row.rule_title,
  severity: row.severity,
  status: row.status,
  mitre: {
    tactic: row.mitre_tactic,
    techniqueId: row.mitre_technique_id,
    techniqueName: row.mitre_technique_name,
  },
  sourceIp: row.source_ip,
  targetIp: row.target_ip ?? undefined,
  username: row.username ?? undefined,
  eventCount: row.event_count,
  firstSeenAt: toIso(row.first_seen_at),
  lastSeenAt: toIso(row.last_seen_at),
  createdAt: toIso(row.created_at),
  firstTriagedAt: toOptionalIso(row.first_triaged_at),
  containedAt: toOptionalIso(row.contained_at),
  resolvedAt: toOptionalIso(row.resolved_at),
  assignedTo: row.assigned_to ?? undefined,
  summary: row.summary,
  sampleEventIds: Array.isArray(row.sample_event_ids) ? row.sample_event_ids : [],
  rawPayloadSample: row.raw_payload_sample,
  playbookId: row.playbook_id,
});

const mapIncidentRow = (row: IncidentRow): Incident => ({
  id: row.id,
  title: row.title,
  severity: row.severity,
  status: row.status,
  mitre: {
    tactic: row.mitre_tactic,
    techniqueId: row.mitre_technique_id,
    techniqueName: row.mitre_technique_name,
  },
  primarySourceIp: row.primary_source_ip,
  affectedTargets: Array.isArray(row.affected_targets) ? row.affected_targets : [],
  assignedTo: row.assigned_to ?? undefined,
  createdAt: toIso(row.created_at),
  updatedAt: toIso(row.updated_at),
  firstTriagedAt: toOptionalIso(row.first_triaged_at),
  containedAt: toOptionalIso(row.contained_at),
  resolvedAt: toOptionalIso(row.resolved_at),
  alertIds: Array.isArray(row.alert_ids) ? row.alert_ids.filter(Boolean) : [],
  playbookId: row.playbook_id,
});

export class PostgresSocRepository implements ISocRepository {
  public readonly mode = 'postgres' as const;
  private readonly pool: Pool;
  private readonly migrationsDir: string;

  constructor(databaseUrl: string, migrationsDir: string) {
    this.pool = new Pool({
      connectionString: databaseUrl,
      max: 15,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    this.migrationsDir = migrationsDir;
  }

  public async initialize(): Promise<void> {
    const entries = await fs.readdir(this.migrationsDir);
    const sqlFiles = entries.filter((name) => name.endsWith('.sql')).sort();
    for (const file of sqlFiles) {
      const sql = await fs.readFile(path.join(this.migrationsDir, file), 'utf8');
      await this.pool.query(sql);
    }
  }

  public async close(): Promise<void> {
    await this.pool.end();
  }

  public async checkHealth(): Promise<{ ok: boolean; latencyMs: number }> {
    const start = Date.now();
    try {
      await this.pool.query('SELECT 1');
      return { ok: true, latencyMs: Date.now() - start };
    } catch {
      return { ok: false, latencyMs: Date.now() - start };
    }
  }

  public async insertEvents(events: NormalizedEvent[]): Promise<void> {
    if (events.length === 0) return;
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      for (const e of events) {
        await client.query(
          `INSERT INTO events (
            id, occurred_at, ingested_at, source, event_type, severity_hint,
            source_ip, target_ip, source_port, target_port, protocol, username,
            http_method, http_path, http_status, user_agent, action, raw_payload, metadata
          ) VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17, $18, $19::jsonb
          ) ON CONFLICT (id) DO NOTHING`,
          [
            e.id,
            e.occurredAt,
            e.ingestedAt,
            e.source,
            e.eventType,
            e.severityHint ?? null,
            e.sourceIp,
            e.targetIp ?? null,
            e.sourcePort ?? null,
            e.targetPort ?? null,
            e.protocol ?? null,
            e.username ?? null,
            e.httpMethod ?? null,
            e.httpPath ?? null,
            e.httpStatus ?? null,
            e.userAgent ?? null,
            e.action ?? null,
            e.rawPayload,
            e.metadata ? JSON.stringify(e.metadata) : null,
          ],
        );
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  public async getRecentEventsSince(sinceIso: string, limit = 5000): Promise<NormalizedEvent[]> {
    const result = await this.pool.query<EventRow>(
      `SELECT * FROM events
       WHERE occurred_at >= $1
       ORDER BY occurred_at DESC
       LIMIT $2`,
      [sinceIso, limit],
    );
    return result.rows.map(mapEventRow);
  }

  public async getEventsBySourceIp(ip: string, limit = 100): Promise<NormalizedEvent[]> {
    const result = await this.pool.query<EventRow>(
      `SELECT * FROM events
       WHERE source_ip = $1 OR target_ip = $1
       ORDER BY occurred_at DESC
       LIMIT $2`,
      [ip, limit],
    );
    return result.rows.map(mapEventRow);
  }

  public async countEventsSince(sinceIso: string): Promise<number> {
    const result = await this.pool.query<{ count: string }>(
      `SELECT COUNT(*)::text AS count FROM events WHERE ingested_at >= $1`,
      [sinceIso],
    );
    return Number.parseInt(result.rows[0]?.count ?? '0', 10);
  }

  public async createAlert(alert: Alert): Promise<Alert> {
    await this.pool.query(
      `INSERT INTO alerts (
        id, incident_id, rule_id, rule_title, severity, status,
        mitre_tactic, mitre_technique_id, mitre_technique_name,
        source_ip, target_ip, username, event_count,
        first_seen_at, last_seen_at, created_at, first_triaged_at, contained_at, resolved_at,
        assigned_to, summary, sample_event_ids, raw_payload_sample, playbook_id
      ) VALUES (
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9,
        $10, $11, $12, $13,
        $14, $15, $16, $17, $18, $19,
        $20, $21, $22::jsonb, $23, $24
      )`,
      [
        alert.id,
        alert.incidentId,
        alert.ruleId,
        alert.ruleTitle,
        alert.severity,
        alert.status,
        alert.mitre.tactic,
        alert.mitre.techniqueId,
        alert.mitre.techniqueName,
        alert.sourceIp,
        alert.targetIp ?? null,
        alert.username ?? null,
        alert.eventCount,
        alert.firstSeenAt,
        alert.lastSeenAt,
        alert.createdAt,
        alert.firstTriagedAt ?? null,
        alert.containedAt ?? null,
        alert.resolvedAt ?? null,
        alert.assignedTo ?? null,
        alert.summary,
        JSON.stringify(alert.sampleEventIds),
        alert.rawPayloadSample,
        alert.playbookId,
      ],
    );
    return alert;
  }

  public async updateAlert(alert: Alert): Promise<Alert> {
    await this.pool.query(
      `UPDATE alerts SET
        status = $2,
        event_count = $3,
        last_seen_at = $4,
        first_triaged_at = $5,
        contained_at = $6,
        resolved_at = $7,
        assigned_to = $8,
        summary = $9,
        sample_event_ids = $10::jsonb,
        raw_payload_sample = $11
       WHERE id = $1`,
      [
        alert.id,
        alert.status,
        alert.eventCount,
        alert.lastSeenAt,
        alert.firstTriagedAt ?? null,
        alert.containedAt ?? null,
        alert.resolvedAt ?? null,
        alert.assignedTo ?? null,
        alert.summary,
        JSON.stringify(alert.sampleEventIds),
        alert.rawPayloadSample,
      ],
    );
    return alert;
  }

  public async getAlertById(id: string): Promise<Alert | null> {
    const result = await this.pool.query<AlertRow>(`SELECT * FROM alerts WHERE id = $1`, [id]);
    const row = result.rows[0];
    return row ? mapAlertRow(row) : null;
  }

  public async findOpenAlertByRuleAndSource(
    ruleId: string,
    sourceIp: string,
  ): Promise<Alert | null> {
    const result = await this.pool.query<AlertRow>(
      `SELECT * FROM alerts
       WHERE rule_id = $1 AND source_ip = $2
         AND status IN ('new', 'triaging', 'investigating', 'contained')
       ORDER BY last_seen_at DESC
       LIMIT 1`,
      [ruleId, sourceIp],
    );
    const row = result.rows[0];
    return row ? mapAlertRow(row) : null;
  }

  public async listAlerts(filter: AlertFilter = {}): Promise<Alert[]> {
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (filter.openOnly) {
      conditions.push(`status IN ('new', 'triaging', 'investigating', 'contained')`);
    }
    if (filter.severity) {
      params.push(filter.severity);
      conditions.push(`severity = $${params.length}`);
    }
    if (filter.status) {
      params.push(filter.status);
      conditions.push(`status = $${params.length}`);
    }
    if (filter.tactic) {
      params.push(`%${filter.tactic}%`);
      conditions.push(`mitre_tactic ILIKE $${params.length}`);
    }
    if (filter.search) {
      params.push(`%${filter.search}%`);
      const idx = params.length;
      conditions.push(
        `(source_ip ILIKE $${idx} OR COALESCE(target_ip, '') ILIKE $${idx} OR rule_title ILIKE $${idx} OR summary ILIKE $${idx} OR mitre_technique_id ILIKE $${idx} OR raw_payload_sample ILIKE $${idx})`,
      );
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const limit = filter.limit ?? 200;
    params.push(limit);

    const result = await this.pool.query<AlertRow>(
      `SELECT * FROM alerts ${whereClause} ORDER BY last_seen_at DESC LIMIT $${params.length}`,
      params,
    );
    return result.rows.map(mapAlertRow);
  }

  public async listAlertsByIncidentId(incidentId: string): Promise<Alert[]> {
    const result = await this.pool.query<AlertRow>(
      `SELECT * FROM alerts
       WHERE incident_id = $1
       ORDER BY last_seen_at DESC`,
      [incidentId],
    );
    return result.rows.map(mapAlertRow);
  }

  public async listAlertsByIp(ip: string, limit = 500): Promise<Alert[]> {
    const result = await this.pool.query<AlertRow>(
      `SELECT * FROM alerts
       WHERE source_ip = $1 OR target_ip = $1
       ORDER BY last_seen_at DESC
       LIMIT $2`,
      [ip, limit],
    );
    return result.rows.map(mapAlertRow);
  }

  public async createIncident(incident: Incident): Promise<Incident> {
    await this.pool.query(
      `INSERT INTO incidents (
        id, title, severity, status,
        mitre_tactic, mitre_technique_id, mitre_technique_name,
        primary_source_ip, affected_targets, assigned_to,
        created_at, updated_at, first_triaged_at, contained_at, resolved_at, playbook_id
      ) VALUES (
        $1, $2, $3, $4,
        $5, $6, $7,
        $8, $9::jsonb, $10,
        $11, $12, $13, $14, $15, $16
      )`,
      [
        incident.id,
        incident.title,
        incident.severity,
        incident.status,
        incident.mitre.tactic,
        incident.mitre.techniqueId,
        incident.mitre.techniqueName,
        incident.primarySourceIp,
        JSON.stringify(incident.affectedTargets),
        incident.assignedTo ?? null,
        incident.createdAt,
        incident.updatedAt,
        incident.firstTriagedAt ?? null,
        incident.containedAt ?? null,
        incident.resolvedAt ?? null,
        incident.playbookId,
      ],
    );
    return incident;
  }

  public async updateIncident(incident: Incident): Promise<Incident> {
    await this.pool.query(
      `UPDATE incidents SET
        status = $2,
        affected_targets = $3::jsonb,
        assigned_to = $4,
        updated_at = $5,
        first_triaged_at = $6,
        contained_at = $7,
        resolved_at = $8
       WHERE id = $1`,
      [
        incident.id,
        incident.status,
        JSON.stringify(incident.affectedTargets),
        incident.assignedTo ?? null,
        incident.updatedAt,
        incident.firstTriagedAt ?? null,
        incident.containedAt ?? null,
        incident.resolvedAt ?? null,
      ],
    );
    return incident;
  }

  public async getIncidentById(id: string): Promise<Incident | null> {
    const result = await this.pool.query<IncidentRow>(
      `SELECT i.*, COALESCE(array_agg(a.id) FILTER (WHERE a.id IS NOT NULL), '{}') AS alert_ids
       FROM incidents i
       LEFT JOIN alerts a ON a.incident_id = i.id
       WHERE i.id = $1
       GROUP BY i.id`,
      [id],
    );
    const row = result.rows[0];
    return row ? mapIncidentRow(row) : null;
  }

  public async listIncidents(limit = 100): Promise<Incident[]> {
    const result = await this.pool.query<IncidentRow>(
      `SELECT i.*, COALESCE(array_agg(a.id) FILTER (WHERE a.id IS NOT NULL), '{}') AS alert_ids
       FROM incidents i
       LEFT JOIN alerts a ON a.incident_id = i.id
       GROUP BY i.id
       ORDER BY i.updated_at DESC
       LIMIT $1`,
      [limit],
    );
    return result.rows.map(mapIncidentRow);
  }

  public async appendTimelineEntry(entry: TimelineEntry): Promise<TimelineEntry> {
    await this.pool.query(
      `INSERT INTO timeline_entries (
        id, incident_id, alert_id, timestamp, kind, actor, actor_role, summary, payload
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        entry.id,
        entry.incidentId,
        entry.alertId ?? null,
        entry.timestamp,
        entry.kind,
        entry.actor,
        entry.actorRole ?? null,
        entry.summary,
        entry.payload ?? null,
      ],
    );
    return entry;
  }

  public async getTimelineByIncidentId(incidentId: string, limit = 100): Promise<TimelineEntry[]> {
    const result = await this.pool.query<TimelineRow>(
      `SELECT * FROM timeline_entries
       WHERE incident_id = $1
       ORDER BY timestamp DESC
       LIMIT $2`,
      [incidentId, limit],
    );
    return result.rows.map((row) => ({
      id: row.id,
      incidentId: row.incident_id,
      alertId: row.alert_id ?? undefined,
      timestamp: toIso(row.timestamp),
      kind: row.kind,
      actor: row.actor,
      actorRole: row.actor_role ?? undefined,
      summary: row.summary,
      payload: row.payload ?? undefined,
    }));
  }

  public async addForensicNote(note: ForensicNote): Promise<ForensicNote> {
    await this.pool.query(
      `INSERT INTO forensic_notes (id, incident_id, author, author_role, content, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [note.id, note.incidentId, note.author, note.authorRole, note.content, note.createdAt],
    );
    return note;
  }

  public async getNotesByIncidentId(incidentId: string): Promise<ForensicNote[]> {
    const result = await this.pool.query<NoteRow>(
      `SELECT * FROM forensic_notes
       WHERE incident_id = $1
       ORDER BY created_at DESC`,
      [incidentId],
    );
    return result.rows.map((row) => ({
      id: row.id,
      incidentId: row.incident_id,
      author: row.author,
      authorRole: row.author_role,
      content: row.content,
      createdAt: toIso(row.created_at),
    }));
  }

  public async appendAuditLog(entry: AuditLogEntry): Promise<AuditLogEntry> {
    await this.pool.query(
      `INSERT INTO audit_logs (
        id, timestamp, actor, actor_role, action, resource_type, resource_id, outcome, details
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        entry.id,
        entry.timestamp,
        entry.actor,
        entry.actorRole,
        entry.action,
        entry.resourceType,
        entry.resourceId,
        entry.outcome,
        entry.details,
      ],
    );
    return entry;
  }

  public async listAuditLogs(limit = 100): Promise<AuditLogEntry[]> {
    const result = await this.pool.query<AuditRow>(
      `SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT $1`,
      [limit],
    );
    return result.rows.map((row) => ({
      id: row.id,
      timestamp: toIso(row.timestamp),
      actor: row.actor,
      actorRole: row.actor_role,
      action: row.action,
      resourceType: row.resource_type,
      resourceId: row.resource_id,
      outcome: row.outcome,
      details: row.details,
    }));
  }
}
