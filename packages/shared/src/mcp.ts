import { z } from 'zod';
import { SeveritySchema } from './events.js';
import { AlertStatusSchema, PlaybookSchema } from './soc.js';
import { MitreMappingSchema } from './sigma.js';

export const SecurityMetadataSchema = z
  .object({
    readOnly: z.literal(true),
    untrustedDataNotice: z.string(),
    promptInjectionSignalsDetected: z.number().int().min(0),
    flaggedFields: z.array(z.string()),
  })
  .strict();

export type SecurityMetadata = z.infer<typeof SecurityMetadataSchema>;

export const ListOpenAlertsInputSchema = z
  .object({
    severity: SeveritySchema.optional(),
    status: AlertStatusSchema.optional(),
    tactic: z.string().trim().min(1).max(120).optional(),
    limit: z.number().int().min(1).max(50).default(20),
  })
  .strict();

export type ListOpenAlertsInput = z.infer<typeof ListOpenAlertsInputSchema>;

export const ListOpenAlertsOutputSchema = z
  .object({
    count: z.number().int().min(0),
    alerts: z.array(
      z.object({
        id: z.string().uuid(),
        incidentId: z.string().uuid(),
        ruleId: z.string(),
        ruleTitle: z.string(),
        severity: SeveritySchema,
        status: AlertStatusSchema,
        mitre: MitreMappingSchema,
        sourceIp: z.string(),
        targetIp: z.string().optional(),
        eventCount: z.number().int(),
        assignedTo: z.string().optional(),
        createdAt: z.string().datetime(),
        untrustedSummary: z.string(),
        untrustedRawPayloadSample: z.string(),
      }),
    ),
    security: SecurityMetadataSchema,
  })
  .strict();

export type ListOpenAlertsOutput = z.infer<typeof ListOpenAlertsOutputSchema>;

export const CorrelateIpInputSchema = z
  .object({
    ip: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(/^[0-9a-fA-F.:]+$/, 'Must be a valid IPv4 or IPv6 address'),
  })
  .strict();

export type CorrelateIpInput = z.infer<typeof CorrelateIpInputSchema>;

export const CorrelateIpOutputSchema = z
  .object({
    ip: z.string(),
    riskScore: z.number().int().min(0).max(100),
    totalEvents: z.number().int().min(0),
    totalAlerts: z.number().int().min(0),
    openAlerts: z.number().int().min(0),
    firstSeenAt: z.string().datetime().optional(),
    lastSeenAt: z.string().datetime().optional(),
    targetedAssets: z.array(z.string()),
    usernamesObserved: z.array(z.string()),
    mitreTechniques: z.array(MitreMappingSchema),
    recommendedPlaybookIds: z.array(z.string()),
    recentUntrustedPayloads: z.array(
      z.object({
        eventId: z.string().uuid(),
        occurredAt: z.string().datetime(),
        source: z.string(),
        eventType: z.string(),
        untrustedRawPayload: z.string(),
      }),
    ),
    security: SecurityMetadataSchema,
  })
  .strict();

export type CorrelateIpOutput = z.infer<typeof CorrelateIpOutputSchema>;

export const GetIncidentTimelineInputSchema = z
  .object({
    incidentId: z.string().uuid(),
    limit: z.number().int().min(1).max(100).default(50),
  })
  .strict();

export type GetIncidentTimelineInput = z.infer<typeof GetIncidentTimelineInputSchema>;

export const GetIncidentTimelineOutputSchema = z
  .object({
    incident: z.object({
      id: z.string().uuid(),
      title: z.string(),
      severity: SeveritySchema,
      status: AlertStatusSchema,
      mitre: MitreMappingSchema,
      primarySourceIp: z.string(),
      assignedTo: z.string().optional(),
      createdAt: z.string().datetime(),
      updatedAt: z.string().datetime(),
    }),
    entriesCount: z.number().int().min(0),
    timeline: z.array(
      z.object({
        id: z.string().uuid(),
        timestamp: z.string().datetime(),
        kind: z.string(),
        actor: z.string(),
        untrustedSummary: z.string(),
        untrustedPayload: z.string().optional(),
      }),
    ),
    security: SecurityMetadataSchema,
  })
  .strict();

export type GetIncidentTimelineOutput = z.infer<typeof GetIncidentTimelineOutputSchema>;

export const SuggestPlaybookBaseSchema = z.object({
  incidentId: z.string().uuid().optional(),
  techniqueId: z
    .string()
    .trim()
    .regex(/^T\d{4}(\.\d{3})?$/)
    .optional(),
});

export const SuggestPlaybookInputSchema = SuggestPlaybookBaseSchema.strict().refine(
  (data) => Boolean(data.incidentId || data.techniqueId),
  {
    message: 'Either incidentId or techniqueId must be provided',
  },
);

export type SuggestPlaybookInput = z.infer<typeof SuggestPlaybookInputSchema>;

export const SuggestPlaybookOutputSchema = z
  .object({
    matchedBy: z.enum(['incident', 'technique', 'fallback']),
    incidentContext: z
      .object({
        incidentId: z.string().uuid(),
        status: AlertStatusSchema,
        severity: SeveritySchema,
        primarySourceIp: z.string(),
      })
      .optional(),
    playbook: PlaybookSchema,
    security: SecurityMetadataSchema,
  })
  .strict();

export type SuggestPlaybookOutput = z.infer<typeof SuggestPlaybookOutputSchema>;
