import { NormalizedEvent, SigmaRule } from '@sentinelops/shared';

export interface DetectionMatch {
  rule: SigmaRule;
  triggerEvent: NormalizedEvent;
  matchedEvents: NormalizedEvent[];
  groupKey: string;
}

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
  private readonly stateWindows = new Map<string, NormalizedEvent[]>();

  constructor(rules: SigmaRule[]) {
    this.rules = rules;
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

  public evaluate(event: NormalizedEvent): DetectionMatch[] {
    const matches: DetectionMatch[] = [];
    const eventTimeMs = Date.parse(event.occurredAt);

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
      const windowStartMs = eventTimeMs - threshold.windowSeconds * 1000;

      const existing = this.stateWindows.get(bucketKey) ?? [];
      const inWindow = existing.filter((e) => Date.parse(e.occurredAt) >= windowStartMs);
      inWindow.push(event);
      this.stateWindows.set(bucketKey, inWindow);

      const metricCount = threshold.distinctField
        ? new Set(
            inWindow
              .map((e) => getEventFieldValue(e, threshold.distinctField!))
              .filter((v) => v !== undefined)
              .map(String),
          ).size
        : inWindow.length;

      if (metricCount >= threshold.count) {
        matches.push({
          rule,
          triggerEvent: event,
          matchedEvents: [...inWindow],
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
