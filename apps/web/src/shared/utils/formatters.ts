import type { AlertStatus, Severity } from '@sentinelops/shared';

export const formatDurationSeconds = (seconds: number | null | undefined): string => {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) {
    return 'N/A';
  }
  if (seconds < 60) {
    return `${Math.round(seconds)}s`;
  }
  const minutes = Math.floor(seconds / 60);
  const remSec = Math.round(seconds % 60);
  if (minutes < 60) {
    return `${minutes}m ${String(remSec).padStart(2, '0')}s`;
  }
  const hours = Math.floor(minutes / 60);
  const remMin = minutes % 60;
  return `${hours}h ${String(remMin).padStart(2, '0')}m`;
};

export const formatUtcTimestamp = (iso: string): string => {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

export const SEVERITY_BADGE_CLASSES: Record<Severity, string> = {
  critical: 'bg-hazard-surface text-hazard-ink border-hazard',
  high: 'bg-high-surface text-high-ink border-high-border',
  medium: 'bg-warn-surface text-warn-ink border-warn-border',
  low: 'bg-info-surface text-info-ink border-info-border',
};

export const SEVERITY_DOT_CLASSES: Record<Severity, string> = {
  critical: 'bg-hazard-ink',
  high: 'bg-high-ink',
  medium: 'bg-warn-ink',
  low: 'bg-info-ink',
};

export const STATUS_LABELS: Record<AlertStatus, string> = {
  new: 'NEW',
  triaging: 'TRIAGING',
  investigating: 'INVESTIGATING',
  contained: 'CONTAINED',
  resolved: 'RESOLVED',
  false_positive: 'FALSE POSITIVE',
};

export const STATUS_BADGE_CLASSES: Record<AlertStatus, string> = {
  new: 'bg-hazard-surface text-hazard-ink border-hazard',
  triaging: 'bg-warn-surface text-warn-ink border-warn-border',
  investigating: 'bg-investigating-surface text-investigating-ink border-investigating-border',
  contained: 'bg-contained-surface text-contained-ink border-contained-border',
  resolved: 'bg-live-surface text-live-ink border-live-border',
  false_positive: 'bg-neutral-surface text-neutral-ink border-neutral-border',
};

export const STATUS_DOT_CLASSES: Record<AlertStatus, string> = {
  new: 'bg-hazard-ink',
  triaging: 'bg-warn-ink',
  investigating: 'bg-investigating-ink',
  contained: 'bg-contained-ink',
  resolved: 'bg-live',
  false_positive: 'bg-neutral-ink',
};
