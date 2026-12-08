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
  critical: 'bg-[#2E0B0E] text-[#FF8585] border-[#E61919]',
  high: 'bg-[#2C1606] text-[#FFB067] border-[#D96B1B]',
  medium: 'bg-[#272006] text-[#F4D35E] border-[#B89614]',
  low: 'bg-[#0D2129] text-[#7AD3F0] border-[#2E8EB0]',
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
  new: 'bg-[#2E0B0E] text-[#FF8585] border-[#E61919]',
  triaging: 'bg-[#272006] text-[#F4D35E] border-[#B89614]',
  investigating: 'bg-[#111E33] text-[#8CC2FF] border-[#3B82F6]',
  contained: 'bg-[#1D1533] text-[#C8A8FF] border-[#8B5CF6]',
  resolved: 'bg-[#0B2913] text-[#6DF562] border-[#22C55E]',
  false_positive: 'bg-[#1E232B] text-[#C4CDD9] border-[#525D6E]',
};
