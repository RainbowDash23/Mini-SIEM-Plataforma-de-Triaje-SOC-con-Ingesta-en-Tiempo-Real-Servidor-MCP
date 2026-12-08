import { z } from 'zod';

export const EventSourceSchema = z.enum([
  'ssh',
  'http_nginx',
  'network_firewall',
  'auth',
]);
export type EventSource = z.infer<typeof EventSourceSchema>;

export const SeveritySchema = z.enum(['low', 'medium', 'high', 'critical']);
export type Severity = z.infer<typeof SeveritySchema>;

const IpAddressSchema = z
  .string()
  .trim()
  .min(3)
  .max(64)
  .regex(/^[0-9a-fA-F.:]+$/, 'Must be a valid IPv4 or IPv6 address literal');

export const NormalizedEventInputSchema = z
  .object({
    occurredAt: z.string().datetime().optional(),
    source: EventSourceSchema,
    eventType: z.string().trim().min(1).max(120),
    severityHint: SeveritySchema.optional(),
    sourceIp: IpAddressSchema,
    targetIp: IpAddressSchema.optional(),
    sourcePort: z.number().int().min(0).max(65535).optional(),
    targetPort: z.number().int().min(0).max(65535).optional(),
    protocol: z.string().trim().min(1).max(32).optional(),
    username: z.string().trim().min(1).max(128).optional(),
    httpMethod: z.string().trim().min(1).max(16).optional(),
    httpPath: z.string().max(2048).optional(),
    httpStatus: z.number().int().min(100).max(599).optional(),
    userAgent: z.string().max(512).optional(),
    action: z.string().trim().min(1).max(64).optional(),
    rawPayload: z.string().min(1).max(8192),
    metadata: z
      .record(z.string(), z.union([z.string(), z.number(), z.boolean(), z.null()]))
      .optional(),
  })
  .strict();

export type NormalizedEventInput = z.infer<typeof NormalizedEventInputSchema>;

export const NormalizedEventSchema = NormalizedEventInputSchema.extend({
  id: z.string().uuid(),
  occurredAt: z.string().datetime(),
  ingestedAt: z.string().datetime(),
});

export type NormalizedEvent = z.infer<typeof NormalizedEventSchema>;

export const IngestEventsRequestSchema = z.union([
  NormalizedEventInputSchema,
  z
    .object({
      events: z.array(NormalizedEventInputSchema).min(1).max(200),
    })
    .strict(),
]);

export type IngestEventsRequest = z.infer<typeof IngestEventsRequestSchema>;
