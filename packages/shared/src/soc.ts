import { z } from 'zod';
import { NormalizedEventSchema, SeveritySchema } from './events.js';
import { MitreMappingSchema } from './sigma.js';

export const SocRoleSchema = z.enum(['analyst', 'lead', 'admin']);
export type SocRole = z.infer<typeof SocRoleSchema>;

export const AlertStatusSchema = z.enum([
  'new',
  'triaging',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
]);
export type AlertStatus = z.infer<typeof AlertStatusSchema>;

export const OPEN_ALERT_STATUSES: readonly AlertStatus[] = [
  'new',
  'triaging',
  'investigating',
  'contained',
] as const;

export const ALLOWED_STATUS_TRANSITIONS: Record<AlertStatus, readonly AlertStatus[]> = {
  new: ['triaging'],
  triaging: ['investigating', 'false_positive'],
  investigating: ['contained', 'resolved', 'false_positive'],
  contained: ['resolved', 'false_positive'],
  resolved: [],
  false_positive: [],
};

export const isValidStatusTransition = (from: AlertStatus, to: AlertStatus): boolean => {
  return ALLOWED_STATUS_TRANSITIONS[from].includes(to);
};

export const PlaybookPhaseSchema = z.enum([
  'triage',
  'containment',
  'eradication',
  'recovery',
  'lessons_learned',
]);
export type PlaybookPhase = z.infer<typeof PlaybookPhaseSchema>;

export const PlaybookStepSchema = z
  .object({
    order: z.number().int().min(1),
    phase: PlaybookPhaseSchema,
    action: z.string().min(3).max(300),
    commandHint: z.string().max(300).optional(),
    requiresApproval: z.boolean(),
  })
  .strict();

export type PlaybookStep = z.infer<typeof PlaybookStepSchema>;

export const PlaybookSchema = z
  .object({
    id: z.string().min(2).max(80),
    title: z.string().min(3).max(180),
    mitreTechniqueId: z.string().min(4).max(20),
    severity: SeveritySchema,
    summary: z.string().min(5).max(600),
    steps: z.array(PlaybookStepSchema).min(1),
  })
  .strict();

export type Playbook = z.infer<typeof PlaybookSchema>;

export const ForensicNoteSchema = z
  .object({
    id: z.string().uuid(),
    incidentId: z.string().uuid(),
    author: z.string().min(1).max(120),
    authorRole: SocRoleSchema,
    content: z.string().min(1).max(4000),
    createdAt: z.string().datetime(),
  })
  .strict();

export type ForensicNote = z.infer<typeof ForensicNoteSchema>;

export const TimelineEntryKindSchema = z.enum([
  'event',
  'alert',
  'status_change',
  'assignment',
  'note',
  'playbook',
]);
export type TimelineEntryKind = z.infer<typeof TimelineEntryKindSchema>;

export const TimelineEntrySchema = z
  .object({
    id: z.string().uuid(),
    incidentId: z.string().uuid(),
    alertId: z.string().uuid().optional(),
    timestamp: z.string().datetime(),
    kind: TimelineEntryKindSchema,
    actor: z.string().min(1).max(120),
    actorRole: SocRoleSchema.optional(),
    summary: z.string().min(1).max(600),
    payload: z.string().max(8192).optional(),
  })
  .strict();

export type TimelineEntry = z.infer<typeof TimelineEntrySchema>;

export const AlertSchema = z
  .object({
    id: z.string().uuid(),
    incidentId: z.string().uuid(),
    ruleId: z.string().min(2).max(80),
    ruleTitle: z.string().min(2).max(180),
    severity: SeveritySchema,
    status: AlertStatusSchema,
    mitre: MitreMappingSchema,
    sourceIp: z.string().min(3).max(64),
    targetIp: z.string().min(3).max(64).optional(),
    username: z.string().min(1).max(128).optional(),
    eventCount: z.number().int().min(1),
    firstSeenAt: z.string().datetime(),
    lastSeenAt: z.string().datetime(),
    createdAt: z.string().datetime(),
    firstTriagedAt: z.string().datetime().optional(),
    containedAt: z.string().datetime().optional(),
    resolvedAt: z.string().datetime().optional(),
    assignedTo: z.string().min(1).max(120).optional(),
    summary: z.string().min(1).max(600),
    sampleEventIds: z.array(z.string().uuid()),
    rawPayloadSample: z.string().max(8192),
    playbookId: z.string().min(2).max(80),
  })
  .strict();

export type Alert = z.infer<typeof AlertSchema>;

export const IncidentSchema = z
  .object({
    id: z.string().uuid(),
    title: z.string().min(3).max(200),
    severity: SeveritySchema,
    status: AlertStatusSchema,
    mitre: MitreMappingSchema,
    primarySourceIp: z.string().min(3).max(64),
    affectedTargets: z.array(z.string()),
    assignedTo: z.string().min(1).max(120).optional(),
    createdAt: z.string().datetime(),
    updatedAt: z.string().datetime(),
    firstTriagedAt: z.string().datetime().optional(),
    containedAt: z.string().datetime().optional(),
    resolvedAt: z.string().datetime().optional(),
    alertIds: z.array(z.string().uuid()),
    playbookId: z.string().min(2).max(80),
  })
  .strict();

export type Incident = z.infer<typeof IncidentSchema>;

export const IncidentDetailSchema = IncidentSchema.extend({
  alerts: z.array(AlertSchema),
  timeline: z.array(TimelineEntrySchema),
  notes: z.array(ForensicNoteSchema),
  playbook: PlaybookSchema,
});

export type IncidentDetail = z.infer<typeof IncidentDetailSchema>;

export const IpCorrelationSchema = z
  .object({
    ip: z.string().min(3).max(64),
    riskScore: z.number().int().min(0).max(100),
    totalEvents: z.number().int().min(0),
    totalAlerts: z.number().int().min(0),
    openAlerts: z.number().int().min(0),
    firstSeenAt: z.string().datetime().optional(),
    lastSeenAt: z.string().datetime().optional(),
    targetedAssets: z.array(z.string()),
    usernamesObserved: z.array(z.string()),
    mitreTechniques: z.array(MitreMappingSchema),
    alerts: z.array(AlertSchema),
    recentEvents: z.array(NormalizedEventSchema),
    recommendedPlaybookIds: z.array(z.string()),
  })
  .strict();

export type IpCorrelation = z.infer<typeof IpCorrelationSchema>;

export const AuditLogEntrySchema = z
  .object({
    id: z.string().uuid(),
    timestamp: z.string().datetime(),
    actor: z.string().min(1).max(120),
    actorRole: z.union([SocRoleSchema, z.enum(['system', 'ingest_sensor', 'mcp_agent'])]),
    action: z.string().min(2).max(120),
    resourceType: z.string().min(2).max(64),
    resourceId: z.string().min(1).max(128),
    outcome: z.enum(['success', 'denied', 'error']),
    details: z.string().max(1000),
  })
  .strict();

export type AuditLogEntry = z.infer<typeof AuditLogEntrySchema>;

export const SocMetricsSchema = z
  .object({
    openAlerts: z.number().int().min(0),
    criticalAndHighOpen: z.number().int().min(0),
    totalAlerts: z.number().int().min(0),
    mttaSeconds: z.number().min(0).nullable(),
    mttrSeconds: z.number().min(0).nullable(),
    eventsPerMinute: z.number().min(0),
    alertsBySeverity: z.object({
      low: z.number().int().min(0),
      medium: z.number().int().min(0),
      high: z.number().int().min(0),
      critical: z.number().int().min(0),
    }),
    alertsByStatus: z.object({
      new: z.number().int().min(0),
      triaging: z.number().int().min(0),
      investigating: z.number().int().min(0),
      contained: z.number().int().min(0),
      resolved: z.number().int().min(0),
      false_positive: z.number().int().min(0),
    }),
    activeSseClients: z.number().int().min(0),
    generatedAt: z.string().datetime(),
  })
  .strict();

export type SocMetrics = z.infer<typeof SocMetricsSchema>;

export const SimulatorScenarioSchema = z.enum([
  'ssh_brute_force',
  'port_scan',
  'http_auth_spike',
  'sqli_xss_probe',
  'privileged_account_anomaly',
]);
export type SimulatorScenario = z.infer<typeof SimulatorScenarioSchema>;

export const TriggerSimulatorRequestSchema = z
  .object({
    scenario: SimulatorScenarioSchema,
    sourceIp: z
      .string()
      .trim()
      .regex(/^[0-9a-fA-F.:]+$/)
      .optional(),
  })
  .strict();

export type TriggerSimulatorRequest = z.infer<typeof TriggerSimulatorRequestSchema>;

export const UpdateAlertStatusRequestSchema = z
  .object({
    status: AlertStatusSchema,
    reason: z.string().trim().min(1).max(500).optional(),
  })
  .strict();

export type UpdateAlertStatusRequest = z.infer<typeof UpdateAlertStatusRequestSchema>;

export const AssignIncidentRequestSchema = z
  .object({
    assignedTo: z.string().trim().min(1).max(120),
  })
  .strict();

export type AssignIncidentRequest = z.infer<typeof AssignIncidentRequestSchema>;

export const CreateForensicNoteRequestSchema = z
  .object({
    content: z.string().trim().min(1).max(4000),
  })
  .strict();

export type CreateForensicNoteRequest = z.infer<typeof CreateForensicNoteRequestSchema>;

export const LoginRequestSchema = z
  .object({
    username: z.string().trim().min(1).max(64),
    password: z.string().min(1).max(128),
  })
  .strict();

export type LoginRequest = z.infer<typeof LoginRequestSchema>;

export const DemoSessionRequestSchema = z
  .object({
    role: SocRoleSchema,
  })
  .strict();

export type DemoSessionRequest = z.infer<typeof DemoSessionRequestSchema>;

export const AuthenticatedUserSchema = z
  .object({
    id: z.string(),
    username: z.string(),
    displayName: z.string(),
    role: SocRoleSchema,
  })
  .strict();

export type AuthenticatedUser = z.infer<typeof AuthenticatedUserSchema>;

export const StreamEventSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('alert.created'),
    timestamp: z.string().datetime(),
    data: AlertSchema,
  }),
  z.object({
    type: z.literal('alert.updated'),
    timestamp: z.string().datetime(),
    data: AlertSchema,
  }),
  z.object({
    type: z.literal('incident.updated'),
    timestamp: z.string().datetime(),
    data: IncidentSchema,
  }),
  z.object({
    type: z.literal('metrics.updated'),
    timestamp: z.string().datetime(),
    data: SocMetricsSchema,
  }),
  z.object({
    type: z.literal('heartbeat'),
    timestamp: z.string().datetime(),
    data: z.object({ serverTime: z.string().datetime() }),
  }),
]);

export type StreamEvent = z.infer<typeof StreamEventSchema>;
