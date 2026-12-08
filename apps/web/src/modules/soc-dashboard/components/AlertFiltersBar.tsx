import { RefreshCw, Search, X } from 'lucide-react';
import type { AlertStatus, Severity } from '@sentinelops/shared';
import type { AlertQueryFilters } from '../../../shared/api/socApiClient';

interface AlertFiltersBarProps {
  filters: AlertQueryFilters;
  totalCount: number;
  loading: boolean;
  onChange: (next: AlertQueryFilters) => void;
  onRefresh: () => void;
}

const MITRE_TACTICS = [
  'Initial Access',
  'Credential Access',
  'Discovery',
  'Privilege Escalation',
];

export const AlertFiltersBar = ({
  filters,
  totalCount,
  loading,
  onChange,
  onRefresh,
}: AlertFiltersBarProps) => {
  const hasFilters = Boolean(
    filters.severity || filters.status || filters.tactic || filters.search,
  );

  return (
    <section
      aria-label="Filtros de cola de alertas"
      className="border-b border-[#2B313A] bg-[#13161B] px-4 py-3"
    >
      <div className="mx-auto flex max-w-[1600px] flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="tabular-telemetry flex items-center gap-2 text-xs font-bold tracking-[0.08em] text-[#F1F3F5] uppercase">
            <span>/// COLA DE ALERTAS EN VIVO</span>
            <span className="border border-grid-strong bg-[#0B0D10] px-2 py-0.5 text-[#ADB7C4]">
              {totalCount} REGISTROS
            </span>
          </div>

          <div className="flex items-center gap-2">
            {hasFilters && (
              <button
                type="button"
                onClick={() => onChange({})}
                className="tabular-telemetry inline-flex min-h-[44px] items-center gap-1.5 border border-grid-strong bg-[#0B0D10] px-3 text-xs font-semibold text-[#ADB7C4] uppercase hover:border-[#F1F3F5] hover:text-[#F1F3F5]"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Limpiar</span>
              </button>
            )}
            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              className="tabular-telemetry inline-flex min-h-[44px] items-center gap-1.5 border border-grid-strong bg-[#1A1F26] px-3 text-xs font-semibold text-[#F1F3F5] uppercase hover:border-[#F1F3F5] disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 motion-reduce:animate-none ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Refrescar</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {/* Search by IP / text */}
          <label className="relative flex min-h-[44px] items-center border border-grid-strong bg-[#0B0D10] px-3 focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-ink-primary">
            <Search className="mr-2 h-4 w-4 shrink-0 text-[#ADB7C4]" aria-hidden="true" />
            <input
              type="search"
              aria-label="Buscar por IP, técnica MITRE o texto"
              placeholder="Buscar IP, regla, payload..."
              value={filters.search ?? ''}
              onChange={(e) => onChange({ ...filters, search: e.target.value })}
              className="tabular-telemetry w-full min-w-0 bg-transparent text-base text-[#F1F3F5] placeholder-[#8B96A6] focus:outline-none sm:text-xs"
            />
          </label>

          {/* Severity */}
          <select
            aria-label="Filtrar por severidad"
            value={filters.severity ?? ''}
            onChange={(e) =>
              onChange({ ...filters, severity: (e.target.value || undefined) as Severity | undefined })
            }
            className="tabular-telemetry min-h-[44px] border border-grid-strong bg-[#0B0D10] px-3 text-base font-semibold text-[#F1F3F5] uppercase sm:text-xs"
          >
            <option value="">SEVERIDAD: TODAS</option>
            <option value="critical">CRITICAL</option>
            <option value="high">HIGH</option>
            <option value="medium">MEDIUM</option>
            <option value="low">LOW</option>
          </select>

          {/* SOC Status */}
          <select
            aria-label="Filtrar por estado SOC"
            value={filters.status ?? ''}
            onChange={(e) =>
              onChange({ ...filters, status: (e.target.value || undefined) as AlertStatus | undefined })
            }
            className="tabular-telemetry min-h-[44px] border border-grid-strong bg-[#0B0D10] px-3 text-base font-semibold text-[#F1F3F5] uppercase sm:text-xs"
          >
            <option value="">ESTADO SOC: TODOS</option>
            <option value="new">NEW</option>
            <option value="triaging">TRIAGING</option>
            <option value="investigating">INVESTIGATING</option>
            <option value="contained">CONTAINED</option>
            <option value="resolved">RESOLVED</option>
            <option value="false_positive">FALSE POSITIVE</option>
          </select>

          {/* MITRE Tactic */}
          <select
            aria-label="Filtrar por táctica MITRE"
            value={filters.tactic ?? ''}
            onChange={(e) =>
              onChange({ ...filters, tactic: e.target.value || undefined })
            }
            className="tabular-telemetry min-h-[44px] border border-grid-strong bg-[#0B0D10] px-3 text-base font-semibold text-[#F1F3F5] uppercase sm:text-xs"
          >
            <option value="">TÁCTICA MITRE: TODAS</option>
            {MITRE_TACTICS.map((tactic) => (
              <option key={tactic} value={tactic}>
                {tactic}
              </option>
            ))}
          </select>
        </div>
      </div>
    </section>
  );
};
