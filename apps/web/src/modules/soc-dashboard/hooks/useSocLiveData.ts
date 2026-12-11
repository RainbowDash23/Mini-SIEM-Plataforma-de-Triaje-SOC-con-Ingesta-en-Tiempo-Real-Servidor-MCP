import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { Alert, SocMetrics, StreamEvent } from '@sentinelops/shared';
import { AlertQueryFilters, socApiClient } from '../../../shared/api/socApiClient';
import { isAbortError, LatestRequestGuard } from '../../../shared/utils/asyncRequestGuard';

export type StreamConnectionState = 'connected' | 'reconnecting';

export interface UseSocLiveDataResult {
  alerts: Alert[];
  analyticsAlerts: Alert[];
  metrics: SocMetrics | null;
  loading: boolean;
  error: string | null;
  streamState: StreamConnectionState;
  lastUpdatedAt: string | null;
  refresh: () => Promise<void>;
}

const SEARCH_DEBOUNCE_MS = 250;

const matchesClientFilters = (alert: Alert, filters: AlertQueryFilters): boolean => {
  if (filters.severity && alert.severity !== filters.severity) return false;
  if (filters.status && alert.status !== filters.status) return false;
  if (
    filters.tactic?.trim() &&
    !alert.mitre.tactic.toLowerCase().includes(filters.tactic.trim().toLowerCase())
  ) {
    return false;
  }
  if (filters.search?.trim()) {
    const q = filters.search.trim().toLowerCase();
    const haystack = [
      alert.ruleTitle,
      alert.sourceIp,
      alert.targetIp ?? '',
      alert.username ?? '',
      alert.mitre.techniqueId,
      alert.summary,
      alert.rawPayloadSample,
    ]
      .join(' ')
      .toLowerCase();
    if (!haystack.includes(q)) return false;
  }
  return true;
};

export const useSocLiveData = (
  token: string | null,
  filters: AlertQueryFilters,
): UseSocLiveDataResult => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [analyticsAlerts, setAnalyticsAlerts] = useState<Alert[]>([]);
  const [metrics, setMetrics] = useState<SocMetrics | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [streamState, setStreamState] = useState<StreamConnectionState>('reconnecting');
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);

  const [debouncedSearch, setDebouncedSearch] = useState<string>(filters.search ?? '');
  const [alertsGuard] = useState(() => new LatestRequestGuard());
  const [metricsGuard] = useState(() => new LatestRequestGuard());

  useEffect(() => {
    const rawSearch = filters.search ?? '';
    const timer = window.setTimeout(() => {
      setDebouncedSearch(rawSearch);
    }, SEARCH_DEBOUNCE_MS);
    return () => {
      window.clearTimeout(timer);
    };
  }, [filters.search]);

  const effectiveFilters = useMemo<AlertQueryFilters>(
    () => ({
      severity: filters.severity,
      status: filters.status,
      tactic: filters.tactic,
      search: debouncedSearch || undefined,
    }),
    [filters.severity, filters.status, filters.tactic, debouncedSearch],
  );

  const filtersRef = useRef<AlertQueryFilters>(effectiveFilters);
  filtersRef.current = effectiveFilters;

  // Fetch metrics and unfiltered analytics snapshot independently of queue filters (kept live by SSE)
  useEffect(() => {
    if (!token) {
      metricsGuard.abort();
      return;
    }
    const req = metricsGuard.next();
    const loadMetricsAndSnapshot = async () => {
      try {
        const [metricsRes, snapshotRes] = await Promise.all([
          socApiClient.getMetrics(token, req.signal),
          socApiClient.listAlerts(token, { limit: 100 }, req.signal),
        ]);
        if (!req.isCurrent()) return;
        setMetrics(metricsRes.metrics);
        setAnalyticsAlerts(snapshotRes.alerts);
        setLastUpdatedAt(new Date().toISOString());
      } catch (err) {
        if (isAbortError(err) || !req.isCurrent()) return;
        setError(err instanceof Error ? err.message : 'Error consultando métricas SOC');
      }
    };
    void loadMetricsAndSnapshot();
    return () => {
      metricsGuard.abort();
    };
  }, [token, metricsGuard]);

  // Fetch alerts with LatestRequestGuard cancellation whenever token or debounced filters change
  useEffect(() => {
    if (!token) {
      alertsGuard.abort();
      return;
    }
    const req = alertsGuard.next();
    const loadAlerts = async () => {
      setLoading(true);
      setError(null);
      try {
        const alertsRes = await socApiClient.listAlerts(
          token,
          { ...effectiveFilters, limit: 100 },
          req.signal,
        );
        if (!req.isCurrent()) return;
        setAlerts(alertsRes.alerts);
        setLastUpdatedAt(new Date().toISOString());
      } catch (err) {
        if (isAbortError(err) || !req.isCurrent()) return;
        setError(err instanceof Error ? err.message : 'Error consultando telemetría SOC');
      } finally {
        if (req.isCurrent()) {
          setLoading(false);
        }
      }
    };
    void loadAlerts();
    return () => {
      alertsGuard.abort();
    };
  }, [token, effectiveFilters, alertsGuard]);

  const refresh = useCallback(async () => {
    if (!token) return;
    const alertsReq = alertsGuard.next();
    const metricsReq = metricsGuard.next();
    setLoading(true);
    setError(null);
    try {
      const activeFilters = filtersRef.current;
      const hasQueueFilters = Boolean(
        activeFilters.severity ||
          activeFilters.status ||
          activeFilters.tactic?.trim() ||
          activeFilters.search?.trim(),
      );
      const [alertsRes, metricsRes, snapshotRes] = await Promise.all([
        socApiClient.listAlerts(token, { ...activeFilters, limit: 100 }, alertsReq.signal),
        socApiClient.getMetrics(token, metricsReq.signal),
        hasQueueFilters
          ? socApiClient.listAlerts(token, { limit: 100 }, metricsReq.signal)
          : Promise.resolve(null),
      ]);
      if (alertsReq.isCurrent()) {
        setAlerts(alertsRes.alerts);
      }
      if (metricsReq.isCurrent()) {
        setMetrics(metricsRes.metrics);
        setAnalyticsAlerts(snapshotRes ? snapshotRes.alerts : alertsRes.alerts);
      }
      if (alertsReq.isCurrent() || metricsReq.isCurrent()) {
        setLastUpdatedAt(new Date().toISOString());
      }
    } catch (err) {
      if (isAbortError(err) || (!alertsReq.isCurrent() && !metricsReq.isCurrent())) return;
      setError(err instanceof Error ? err.message : 'Error consultando telemetría SOC');
    } finally {
      if (alertsReq.isCurrent()) {
        setLoading(false);
      }
    }
  }, [token, alertsGuard, metricsGuard]);

  useEffect(() => {
    if (!token) {
      setStreamState('reconnecting');
      return;
    }

    let cancelled = false;
    let eventSource: EventSource | null = null;
    let reconnectTimer: number | null = null;
    let attempt = 0;

    const cleanup = () => {
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const scheduleReconnect = () => {
      if (cancelled) return;
      setStreamState('reconnecting');
      attempt += 1;
      const delayMs = Math.min(10_000, 1200 * attempt);
      reconnectTimer = window.setTimeout(() => {
        void connect();
      }, delayMs);
    };

    const upsertAlert = (incoming: Alert) => {
      setAlerts((prev) => {
        const filteredOut = !matchesClientFilters(incoming, filtersRef.current);
        const without = prev.filter((item) => item.id !== incoming.id);
        if (filteredOut) {
          return without;
        }
        return [incoming, ...without].sort(
          (a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt),
        );
      });
      setAnalyticsAlerts((prev) => {
        const without = prev.filter((item) => item.id !== incoming.id);
        return [incoming, ...without]
          .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
          .slice(0, 100);
      });
      setLastUpdatedAt(new Date().toISOString());
    };

    const handleStreamPayload = (rawData: string) => {
      try {
        const parsed = JSON.parse(rawData) as StreamEvent;
        if (parsed.type === 'alert.created' || parsed.type === 'alert.updated') {
          upsertAlert(parsed.data);
        } else if (parsed.type === 'metrics.updated') {
          setMetrics(parsed.data);
          setLastUpdatedAt(parsed.timestamp);
        }
      } catch {
        // Ignore malformed SSE frame
      }
    };

    const connect = async () => {
      cleanup();
      if (cancelled) return;
      try {
        const { ticket } = await socApiClient.requestStreamTicket(token);
        if (cancelled) return;

        const streamUrl = socApiClient.buildStreamUrl(ticket);
        eventSource = new EventSource(streamUrl);

        eventSource.onopen = () => {
          if (cancelled) return;
          attempt = 0;
          setStreamState('connected');
        };

        eventSource.addEventListener('alert.created', (e) => {
          handleStreamPayload((e as MessageEvent<string>).data);
        });
        eventSource.addEventListener('alert.updated', (e) => {
          handleStreamPayload((e as MessageEvent<string>).data);
        });
        eventSource.addEventListener('metrics.updated', (e) => {
          handleStreamPayload((e as MessageEvent<string>).data);
        });
        eventSource.addEventListener('heartbeat', () => {
          if (!cancelled) setStreamState('connected');
        });

        eventSource.onerror = () => {
          cleanup();
          scheduleReconnect();
        };
      } catch {
        scheduleReconnect();
      }
    };

    void connect();

    return () => {
      cancelled = true;
      cleanup();
    };
  }, [token]);

  return {
    alerts,
    analyticsAlerts,
    metrics,
    loading,
    error,
    streamState,
    lastUpdatedAt,
    refresh,
  };
};
