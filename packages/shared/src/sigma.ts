import { z } from 'zod';
import { EventSourceSchema, SeveritySchema } from './events.js';

export const MitreMappingSchema = z
  .object({
    tactic: z.string().trim().min(1).max(120),
    techniqueId: z
      .string()
      .trim()
      .regex(/^T\d{4}(\.\d{3})?$/, 'Must be a valid MITRE ATT&CK technique ID (e.g. T1110 or T1110.003)'),
    techniqueName: z.string().trim().min(1).max(160),
  })
  .strict();

export type MitreMapping = z.infer<typeof MitreMappingSchema>;

export const SigmaThresholdSchema = z
  .object({
    groupBy: z.enum(['sourceIp', 'username', 'sourceIp_targetIp']),
    distinctField: z.enum(['targetPort', 'httpPath', 'username']).optional(),
    count: z.number().int().min(1).max(10000),
    windowSeconds: z.number().int().min(1).max(86400),
  })
  .strict();

export type SigmaThreshold = z.infer<typeof SigmaThresholdSchema>;

export const SigmaDetectionSchema = z
  .object({
    fieldEquals: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
    fieldIn: z.record(z.string(), z.array(z.union([z.string(), z.number()])).min(1)).optional(),
    fieldContainsAny: z.record(z.string(), z.array(z.string().min(1)).min(1)).optional(),
    fieldRegex: z.record(z.string(), z.string().min(1).max(512)).optional(),
    threshold: SigmaThresholdSchema.optional(),
  })
  .strict();

export type SigmaDetection = z.infer<typeof SigmaDetectionSchema>;

export const SigmaRuleSchema = z
  .object({
    id: z.string().trim().min(3).max(80),
    title: z.string().trim().min(3).max(180),
    description: z.string().trim().min(5).max(1000),
    status: z.enum(['experimental', 'test', 'stable']),
    severity: SeveritySchema,
    logsource: z
      .object({
        category: EventSourceSchema,
      })
      .strict(),
    mitre: MitreMappingSchema,
    detection: SigmaDetectionSchema,
    playbookId: z.string().trim().min(2).max(80),
    tags: z.array(z.string().trim().min(1).max(64)).default([]),
  })
  .strict();

export type SigmaRule = z.infer<typeof SigmaRuleSchema>;
