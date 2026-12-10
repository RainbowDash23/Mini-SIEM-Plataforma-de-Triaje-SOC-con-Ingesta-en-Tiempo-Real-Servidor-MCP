import type { Alert, Severity } from '@sentinelops/shared';

export interface TopSourceIpItem {
  ip: string;
  alertCount: number;
  eventCount: number;
  highestSeverity: Severity;
  sharePercent: number;
  barPercent: number;
}

export interface MitreTacticDistributionItem {
  tactic: string;
  count: number;
  percentage: number;
}

export interface ThreatAnalyticsSummary {
  totalAlerts: number;
  topSourceIps: TopSourceIpItem[];
  mitreTactics: MitreTacticDistributionItem[];
}

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const computeTopSourceIps = (
  alerts: readonly Alert[],
  maxItems = 5,
): TopSourceIpItem[] => {
  if (alerts.length === 0 || maxItems <= 0) {
    return [];
  }

  const buckets = new Map<
    string,
    { alertCount: number; eventCount: number; highestSeverity: Severity }
  >();

  let validAlertTotal = 0;
  for (const alert of alerts) {
    const ip = alert.sourceIp.trim();
    if (!ip) continue;
    validAlertTotal += 1;

    const existing = buckets.get(ip);
    if (!existing) {
      buckets.set(ip, {
        alertCount: 1,
        eventCount: alert.eventCount,
        highestSeverity: alert.severity,
      });
    } else {
      existing.alertCount += 1;
      existing.eventCount += alert.eventCount;
      if (SEVERITY_RANK[alert.severity] > SEVERITY_RANK[existing.highestSeverity]) {
        existing.highestSeverity = alert.severity;
      }
    }
  }

  if (buckets.size === 0 || validAlertTotal === 0) {
    return [];
  }

  const sorted = Array.from(buckets.entries())
    .sort((a, b) => b[1].alertCount - a[1].alertCount || a[0].localeCompare(b[0], 'en'))
    .slice(0, maxItems);

  const maxAlertCount = sorted[0]?.[1].alertCount ?? 1;

  return sorted.map(([ip, data]) => ({
    ip,
    alertCount: data.alertCount,
    eventCount: data.eventCount,
    highestSeverity: data.highestSeverity,
    sharePercent: Math.round((data.alertCount / validAlertTotal) * 100),
    barPercent: Math.max(8, Math.round((data.alertCount / maxAlertCount) * 100)),
  }));
};

export const computeMitreTacticDistribution = (
  alerts: readonly Alert[],
): MitreTacticDistributionItem[] => {
  if (alerts.length === 0) {
    return [];
  }

  const counts = new Map<string, number>();
  let totalValid = 0;

  for (const alert of alerts) {
    const tactic = alert.mitre.tactic.trim();
    if (!tactic) continue;
    totalValid += 1;
    counts.set(tactic, (counts.get(tactic) ?? 0) + 1);
  }

  if (counts.size === 0 || totalValid === 0) {
    return [];
  }

  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], 'en'))
    .map(([tactic, count]) => ({
      tactic,
      count,
      percentage: Math.round((count / totalValid) * 100),
    }));
};

export const buildThreatAnalytics = (
  alerts: readonly Alert[],
  maxTopIps = 5,
): ThreatAnalyticsSummary => ({
  totalAlerts: alerts.length,
  topSourceIps: computeTopSourceIps(alerts, maxTopIps),
  mitreTactics: computeMitreTacticDistribution(alerts),
});
