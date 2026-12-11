import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Terminal, X } from 'lucide-react';
import type { AuditLogEntry } from '@sentinelops/shared';
import { socApiClient } from '../../../shared/api/socApiClient';
import { isAbortError, LatestRequestGuard } from '../../../shared/utils/asyncRequestGuard';
import { formatUtcTimestamp } from '../../../shared/utils/formatters';

interface AuditLogPanelProps {
  token: string | null;
  onClose: () => void;
}

const VISIBLE_AUDIT_LIMIT = 30;

export const AuditLogPanel = ({ token, onClose }: AuditLogPanelProps) => {
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [loadGuard] = useState(() => new LatestRequestGuard());

  const load = useCallback(async () => {
    if (!token) {
      loadGuard.abort();
      setLoading(false);
      return;
    }
    const req = loadGuard.next();
    setLoading(true);
    setError(null);
    try {
      const res = await socApiClient.listAuditLogs(token, req.signal);
      if (!req.isCurrent()) return;
      setEntries(res.entries);
    } catch (err) {
      if (isAbortError(err) || !req.isCurrent()) return;
      setError(err instanceof Error ? err.message : 'No autorizado o error cargando auditoría');
    } finally {
      if (req.isCurrent()) {
        setLoading(false);
      }
    }
  }, [token, loadGuard]);

  useEffect(() => {
    void load();
    return () => {
      loadGuard.abort();
    };
  }, [load, loadGuard]);

  const visibleEntries = entries.slice(0, VISIBLE_AUDIT_LIMIT);
  const isTruncated = entries.length > VISIBLE_AUDIT_LIMIT;

  return (
    <section
      aria-label="Bitácora inmutable de auditoría"
      className="surface-panel rounded-2xl border border-grid-line bg-panel p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-grid-line pb-3.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-live-border/70 bg-live-surface text-live-ink">
            <Terminal className="h-4 w-4" aria-hidden="true" />
          </div>
          <h2 className="text-sm font-semibold tracking-tight text-ink-primary">
            Bitácora inmutable de auditoría SOC
          </h2>
          <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-secondary">
            {entries.length}
          </span>
          {isTruncated && (
            <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-secondary">
              Mostrando últimas {VISIBLE_AUDIT_LIMIT} de {entries.length}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-xs font-semibold text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary hover:bg-panel-elevated active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 motion-reduce:animate-none ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Actualizar</span>
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Cerrar bitácora de auditoría"
            className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl border border-grid-strong bg-panel-inset text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary hover:bg-panel-elevated active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </div>

      {error ? (
        <p role="alert" className="mt-3.5 rounded-xl border border-hazard bg-hazard-surface p-3.5 text-xs text-hazard-ink">
          {error}
        </p>
      ) : loading ? (
        <p className="tabular-telemetry mt-3.5 text-xs text-ink-secondary">Cargando bitácora...</p>
      ) : (
        <>
          <ul className="mt-3.5 max-h-72 divide-y divide-grid-line overflow-y-auto rounded-xl border border-grid-line bg-panel-inset">
            {visibleEntries.map((entry) => (
              <li
                key={entry.id}
                className="flex flex-col gap-1.5 px-3.5 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`tabular-telemetry inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        entry.outcome === 'success'
                          ? 'border-live-border bg-live-surface text-live-ink'
                          : 'border-hazard bg-hazard-surface text-hazard-ink'
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          entry.outcome === 'success' ? 'bg-live' : 'bg-hazard-ink'
                        }`}
                        aria-hidden="true"
                      />
                      {entry.outcome}
                    </span>
                    <span className="tabular-telemetry font-semibold text-ink-primary">{entry.action}</span>
                    <span className="text-ink-secondary">
                      por {entry.actor} ({entry.actorRole})
                    </span>
                  </div>
                  <p className="mt-1 break-words text-[11px] text-ink-secondary">{entry.details}</p>
                </div>
                <span className="tabular-telemetry shrink-0 text-[11px] text-ink-muted">
                  {formatUtcTimestamp(entry.timestamp)}
                </span>
              </li>
            ))}
          </ul>
          {isTruncated && (
            <p className="mt-2.5 text-[11px] text-ink-secondary">
              Vista acotada a las {VISIBLE_AUDIT_LIMIT} entradas más recientes de {entries.length} recuperadas desde{' '}
              <code className="tabular-telemetry rounded-md border border-grid-line bg-panel-inset px-1.5 py-0.5 text-ink-primary">
                /api/v1/audit
              </code>
              .
            </p>
          )}
        </>
      )}
    </section>
  );
};
