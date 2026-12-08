import type { AlertStatus } from './soc.js';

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

export const TERMINAL_ALERT_STATUSES: readonly AlertStatus[] = [
  'resolved',
  'false_positive',
] as const;

export const isValidStatusTransition = (from: AlertStatus, to: AlertStatus): boolean => {
  return ALLOWED_STATUS_TRANSITIONS[from].includes(to);
};
