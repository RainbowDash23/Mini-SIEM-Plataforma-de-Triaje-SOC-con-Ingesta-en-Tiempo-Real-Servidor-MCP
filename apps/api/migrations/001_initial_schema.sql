-- SentinelOps Mini-SIEM Initial PostgreSQL Schema
-- Normalized schema with temporal, IP, and SOC triage composite indexes.

CREATE TABLE IF NOT EXISTS events (
  id UUID PRIMARY KEY,
  occurred_at TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('ssh', 'http_nginx', 'network_firewall', 'auth')),
  event_type TEXT NOT NULL,
  severity_hint TEXT CHECK (severity_hint IN ('low', 'medium', 'high', 'critical')),
  source_ip TEXT NOT NULL,
  target_ip TEXT,
  source_port INTEGER CHECK (source_port BETWEEN 0 AND 65535),
  target_port INTEGER CHECK (target_port BETWEEN 0 AND 65535),
  protocol TEXT,
  username TEXT,
  http_method TEXT,
  http_path TEXT,
  http_status INTEGER,
  user_agent TEXT,
  action TEXT,
  raw_payload TEXT NOT NULL,
  metadata JSONB
);

CREATE INDEX IF NOT EXISTS idx_events_occurred_at_desc ON events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_ingested_at_desc ON events (ingested_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_ip_occurred ON events (source_ip, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_target_ip ON events (target_ip) WHERE target_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_source_type ON events (source, event_type, occurred_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
  id UUID PRIMARY KEY,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  status TEXT NOT NULL CHECK (status IN ('new', 'triaging', 'investigating', 'contained', 'resolved', 'false_positive')),
  mitre_tactic TEXT NOT NULL,
  mitre_technique_id TEXT NOT NULL,
  mitre_technique_name TEXT NOT NULL,
  primary_source_ip TEXT NOT NULL,
  affected_targets JSONB NOT NULL DEFAULT '[]'::jsonb,
  assigned_to TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  first_triaged_at TIMESTAMPTZ,
  contained_at TIMESTAMPTZ,
  resolved_at TIMESTAMPTZ,
  playbook_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at_desc ON incidents (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_status_severity ON incidents (status, severity);
CREATE INDEX IF NOT EXISTS idx_incidents_primary_source_ip ON incidents (primary_source_ip);

CREATE TABLE IF NOT EXISTS alerts (
  id UUID PRIMARY KEY,
  incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  rule_title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  status TEXT NOT NULL CHECK (status IN ('new', 'triaging', 'investigating', 'contained', 'resolved', 'false_positive')),
  mitre_tactic TEXT NOT NULL,
  mitre_technique_id TEXT NOT NULL,
  mitre_technique_name TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  target_ip TEXT,
  username TEXT,
  event_count INTEGER NOT NULL CHECK (event_count >= 1),
  first_seen_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  first_triaged_at TIMESTAMPTZ,
  contained_at TIMESTAMPTZ,
  resolved_at TIMESTAMPTZ,
  assigned_to TEXT,
  summary TEXT NOT NULL,
  sample_event_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  raw_payload_sample TEXT NOT NULL,
  playbook_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at_desc ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status_severity ON alerts (status, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts (source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_target_ip ON alerts (target_ip) WHERE target_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alerts_incident_id ON alerts (incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_source_open ON alerts (rule_id, source_ip)
  WHERE status IN ('new', 'triaging', 'investigating', 'contained');

CREATE TABLE IF NOT EXISTS timeline_entries (
  id UUID PRIMARY KEY,
  incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  alert_id UUID REFERENCES alerts(id) ON DELETE SET NULL,
  timestamp TIMESTAMPTZ NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('event', 'alert', 'status_change', 'assignment', 'note', 'playbook')),
  actor TEXT NOT NULL,
  actor_role TEXT,
  summary TEXT NOT NULL,
  payload TEXT
);

CREATE INDEX IF NOT EXISTS idx_timeline_incident_ts ON timeline_entries (incident_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS forensic_notes (
  id UUID PRIMARY KEY,
  incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  author TEXT NOT NULL,
  author_role TEXT NOT NULL CHECK (author_role IN ('analyst', 'lead', 'admin')),
  content TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notes_incident_created ON forensic_notes (incident_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY,
  timestamp TIMESTAMPTZ NOT NULL,
  actor TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
  details TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp_desc ON audit_logs (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs (actor, timestamp DESC);
