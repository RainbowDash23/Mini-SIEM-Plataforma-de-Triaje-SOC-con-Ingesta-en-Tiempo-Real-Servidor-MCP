import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Terminal, X } from 'lucide-react';
import type { AuditLogEntry } from '@sentinelops/shared';
import { socApiClient } from '../../../shared/api/socApiClient';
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

  const load = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setError(null);
    try {
      const res = await socApiClient.listAuditLogs(token);
      setEntries(res.entries);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No autorizado o error cargando auditoría');
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

  const visibleEntries = entries.slice(0, VISIBLE_AUDIT_LIMIT);
  const isTruncated = entries.length > VISIBLE_AUDIT_LIMIT;

  return (
    <section
      aria-label="Bitácora inmutable de auditoría"
      className="border-b border-[#2B313A] bg-[#13161B] px-4 py-4"
    >
      <div className="mx-auto max-w-[1600px]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#2B313A] pb-3">
          <div className="tabular-telemetry flex flex-wrap items-center gap-2 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase">
            <Terminal className="h-4 w-4 text-[#6DF562]" aria-hidden="true" />
            <span>BITÁCORA INMUTABLE DE AUDITORÍA SOC ({entries.length})</span>
            {isTruncated && (
              <span className="border border-grid-strong bg-[#0B0D10] px-2 py-0.5 text-[11px] font-semibold text-[#ADB7C4]">
                MOSTRANDO ÚLTIMAS {VISIBLE_AUDIT_LIMIT} DE {entries.length}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void load()}
              className="tabular-telemetry inline-flex min-h-[44px] items-center gap-1.5 border border-grid-strong bg-[#0B0D10] px-3 text-xs font-semibold text-[#F1F3F5] uppercase hover:border-[#F1F3F5]"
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
              className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center border border-grid-strong bg-[#0B0D10] text-[#F1F3F5] hover:border-[#F1F3F5]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {error ? (
          <p role="alert" className="mt-3 border border-[#E61919] bg-[#2E0B0E] p-3 text-xs text-[#FF8585]">
            {error}
          </p>
        ) : loading ? (
          <p className="tabular-telemetry mt-3 text-xs text-[#ADB7C4]">Cargando bitácora...</p>
        ) : (
          <>
            <ul className="mt-3 max-h-72 divide-y divide-[#2B313A] overflow-y-auto border border-[#2B313A] bg-[#0B0D10]">
              {visibleEntries.map((entry) => (
                <li key={entry.id} className="tabular-telemetry flex flex-col gap-1 px-3 py-2 text-xs sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <span
                      className={`mr-2 inline-block border px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                        entry.outcome === 'success'
                          ? 'border-[#22C55E] bg-[#0B2913] text-[#6DF562]'
                          : 'border-[#E61919] bg-[#2E0B0E] text-[#FF8585]'
                      }`}
                    >
                      {entry.outcome}
                    </span>
                    <span className="font-bold text-[#F1F3F5]">{entry.action}</span>
                    <span className="ml-2 text-[#ADB7C4]">
                      por {entry.actor} [{entry.actorRole}]
                    </span>
                    <p className="mt-0.5 break-words text-[11px] text-[#ADB7C4]">{entry.details}</p>
                  </div>
                  <span className="shrink-0 text-[11px] text-[#8B96A6]">
                    {formatUtcTimestamp(entry.timestamp)}
                  </span>
                </li>
              ))}
            </ul>
            {isTruncated && (
              <p className="tabular-telemetry mt-2 text-[11px] text-[#ADB7C4]">
                Vista acotada a las {VISIBLE_AUDIT_LIMIT} entradas más recientes de {entries.length} recuperadas desde <code>/api/v1/audit</code>.
              </p>
            )}
          </>
        )}
      </div>
    </section>
  );
};
