import { NormalizedEvent, SigmaRule } from '@sentinelops/shared';

export interface DetectionMatch {
  rule: SigmaRule;
  triggerEvent: NormalizedEvent;
  matchedEvents: NormalizedEvent[];
  groupKey: string;
}

export interface SigmaEngineOptions {
  maxStateBuckets?: number;
  maxEventsPerBucket?: number;
  pruneIntervalEvaluations?: number;
}

interface StateWindowBucket {
  events: NormalizedEvent[];
  windowMs: number;
  lastEventMs: number;
}

const DEFAULT_MAX_STATE_BUCKETS = 10_000;
const DEFAULT_MAX_EVENTS_PER_BUCKET = 1_000;
const DEFAULT_PRUNE_INTERVAL_EVALUATIONS = 250;

const getEventFieldValue = (
  event: NormalizedEvent,
  field: string,
): string | number | boolean | undefined => {
  switch (field) {
    case 'source':
      return event.source;
    case 'eventType':
      return event.eventType;
    case 'sourceIp':
      return event.sourceIp;
    case 'targetIp':
      return event.targetIp;
    case 'sourcePort':
      return event.sourcePort;
    case 'targetPort':
      return event.targetPort;
    case 'protocol':
      return event.protocol;
    case 'username':
      return event.username;
    case 'httpMethod':
      return event.httpMethod;
    case 'httpPath':
      return event.httpPath;
    case 'httpStatus':
      return event.httpStatus;
    case 'userAgent':
      return event.userAgent;
    case 'action':
      return event.action;
    case 'rawPayload':
      return event.rawPayload;
    default: {
      const metaValue = event.metadata?.[field];
      return metaValue === null ? undefined : metaValue;
    }
  }
};

const computeGroupKey = (
  event: NormalizedEvent,
  groupBy: 'sourceIp' | 'username' | 'sourceIp_targetIp',
): string => {
  if (groupBy === 'username') {
    return event.username ?? event.sourceIp;
  }
  if (groupBy === 'sourceIp_targetIp') {
    return `${event.sourceIp}->${event.targetIp ?? 'unknown'}`;
  }
  return event.sourceIp;
};

export class SigmaDetectionEngine {
  private readonly rules: readonly SigmaRule[];
  private readonly compiledRegexes = new Map<string, RegExp>();
  private readonly stateWindows = new Map<string, StateWindowBucket>();
  private readonly maxStateBuckets: number;
  private readonly maxEventsPerBucket: number;
  private readonly pruneIntervalEvaluations: number;
  private evaluationCount = 0;

  constructor(rules: SigmaRule[], options: SigmaEngineOptions = {}) {
    this.rules = rules;
    this.maxStateBuckets = Math.max(1, options.maxStateBuckets ?? DEFAULT_MAX_STATE_BUCKETS);
    this.maxEventsPerBucket = Math.max(
      1,
      options.maxEventsPerBucket ?? DEFAULT_MAX_EVENTS_PER_BUCKET,
    );
    this.pruneIntervalEvaluations = Math.max(
      1,
      options.pruneIntervalEvaluations ?? DEFAULT_PRUNE_INTERVAL_EVALUATIONS,
    );

    for (const rule of rules) {
      if (!rule.detection.fieldRegex) continue;
      for (const [field, pattern] of Object.entries(rule.detection.fieldRegex)) {
        this.compiledRegexes.set(`${rule.id}:${field}`, new RegExp(pattern, 'i'));
      }
    }
  }

  public getRules(): readonly SigmaRule[] {
    return this.rules;
  }

  public getStateWindowCount(): number {
    return this.stateWindows.size;
  }

  public resetState(): void {
    this.stateWindows.clear();
    this.evaluationCount = 0;
  }

  public pruneExpiredWindows(referenceTimeMs = Date.now()): void {
    for (const [bucketKey, bucket] of this.stateWindows.entries()) {
      const cutoff = referenceTimeMs - bucket.windowMs;
      if (bucket.lastEventMs < cutoff) {
        this.stateWindows.delete(bucketKey);
        continue;
      }
      const inWindow = bucket.events.filter((e) => Date.parse(e.occurredAt) >= cutoff);
      if (inWindow.length === 0) {
        this.stateWindows.delete(bucketKey);
      } else {
        bucket.events = inWindow;
      }
    }
  }

  public evaluate(event: NormalizedEvent): DetectionMatch[] {
    const matches: DetectionMatch[] = [];
    const parsedTime = Date.parse(event.occurredAt);
    const eventTimeMs = Number.isNaN(parsedTime) ? Date.now() : parsedTime;

    this.evaluationCount += 1;
    if (this.evaluationCount % this.pruneIntervalEvaluations === 0) {
      this.pruneExpiredWindows(eventTimeMs);
    }

    for (const rule of this.rules) {
      if (rule.logsource.category !== event.source) {
        continue;
      }
      if (!this.matchesFieldPredicates(rule, event)) {
        continue;
      }

      const threshold = rule.detection.threshold;
      if (!threshold || threshold.count <= 1) {
        matches.push({
          rule,
          triggerEvent: event,
          matchedEvents: [event],
          groupKey: threshold ? computeGroupKey(event, threshold.groupBy) : event.sourceIp,
        });
        continue;
      }

      const groupKey = computeGroupKey(event, threshold.groupBy);
      const bucketKey = `${rule.id}::${groupKey}`;
      const windowMs = threshold.windowSeconds * 1000;
      const windowStartMs = eventTimeMs - windowMs;

      const existing = this.stateWindows.get(bucketKey);
      const inWindow = existing
        ? existing.events.filter((e) => Date.parse(e.occurredAt) >= windowStartMs)
        : [];
      inWindow.push(event);
      const boundedEvents =
        inWindow.length > this.maxEventsPerBucket
          ? inWindow.slice(-this.maxEventsPerBucket)
          : inWindow;

      if (existing) {
        this.stateWindows.delete(bucketKey);
      } else if (this.stateWindows.size >= this.maxStateBuckets) {
        this.pruneExpiredWindows(eventTimeMs);
        while (this.stateWindows.size >= this.maxStateBuckets) {
          const oldestKey = this.stateWindows.keys().next().value;
          if (oldestKey === undefined) break;
          this.stateWindows.delete(oldestKey);
        }
      }

      this.stateWindows.set(bucketKey, {
        events: boundedEvents,
        windowMs,
        lastEventMs: Math.max(existing?.lastEventMs ?? 0, eventTimeMs),
      });

      const metricCount = threshold.distinctField
        ? new Set(
            boundedEvents
              .map((e) => getEventFieldValue(e, threshold.distinctField!))
              .filter((v) => v !== undefined)
              .map(String),
          ).size
        : boundedEvents.length;

      if (metricCount >= threshold.count) {
        matches.push({
          rule,
          triggerEvent: event,
          matchedEvents: [...boundedEvents],
          groupKey,
        });
      }
    }

    return matches;
  }

  private matchesFieldPredicates(rule: SigmaRule, event: NormalizedEvent): boolean {
    const { fieldEquals, fieldIn, fieldContainsAny, fieldRegex } = rule.detection;

    if (fieldEquals) {
      for (const [field, expected] of Object.entries(fieldEquals)) {
        const actual = getEventFieldValue(event, field);
        if (actual !== expected) {
          return false;
        }
      }
    }

    if (fieldIn) {
      for (const [field, allowedValues] of Object.entries(fieldIn)) {
        const actual = getEventFieldValue(event, field);
        if (actual === undefined || !allowedValues.includes(actual as string | number)) {
          return false;
        }
      }
    }

    if (fieldContainsAny) {
      for (const [field, needles] of Object.entries(fieldContainsAny)) {
        const actual = getEventFieldValue(event, field);
        if (typeof actual !== 'string') {
          return false;
        }
        const lower = actual.toLowerCase();
        const hit = needles.some((needle) => lower.includes(needle.toLowerCase()));
        if (!hit) {
          return false;
        }
      }
    }

    if (fieldRegex) {
      for (const field of Object.keys(fieldRegex)) {
        const regex = this.compiledRegexes.get(`${rule.id}:${field}`);
        const actual = getEventFieldValue(event, field);
        if (!regex || typeof actual !== 'string' || !regex.test(actual)) {
          return false;
        }
      }
    }

    return true;
  }
}
