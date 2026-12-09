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
      className="surface-panel rounded-2xl border border-grid-line bg-panel p-4 sm:px-5"
    >
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-sm font-semibold tracking-tight text-ink-primary">
              Cola de alertas en vivo
            </h2>
            <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-secondary">
              {totalCount} registros
            </span>
          </div>

          <div className="flex items-center gap-2">
            {hasFilters && (
              <button
                type="button"
                onClick={() => onChange({})}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-xs font-semibold text-ink-secondary transition-[background-color,border-color,color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary hover:text-ink-primary active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Limpiar</span>
              </button>
            )}
            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-grid-strong bg-panel-elevated px-3.5 text-xs font-semibold text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 motion-reduce:animate-none ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Refrescar</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {/* Search by IP / text */}
          <label className="relative flex min-h-[44px] items-center rounded-xl border border-grid-strong bg-panel-inset px-3.5 transition-colors duration-150 hover:border-ink-secondary focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-ink-primary motion-reduce:transition-none">
            <Search className="mr-2 h-4 w-4 shrink-0 text-ink-secondary" aria-hidden="true" />
            <input
              type="search"
              aria-label="Buscar por IP, técnica MITRE o texto"
              placeholder="Buscar IP, regla, payload..."
              value={filters.search ?? ''}
              onChange={(e) => onChange({ ...filters, search: e.target.value })}
              className="tabular-telemetry w-full min-w-0 bg-transparent text-base text-ink-primary placeholder:text-ink-muted focus:outline-none sm:text-xs"
            />
          </label>

          {/* Severity */}
          <select
            aria-label="Filtrar por severidad"
            value={filters.severity ?? ''}
            onChange={(e) =>
              onChange({ ...filters, severity: (e.target.value || undefined) as Severity | undefined })
            }
            className="min-h-[44px] rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-base font-medium text-ink-primary transition-colors duration-150 hover:border-ink-secondary motion-reduce:transition-none sm:text-xs"
          >
            <option value="">Severidad: Todas</option>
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
            className="min-h-[44px] rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-base font-medium text-ink-primary transition-colors duration-150 hover:border-ink-secondary motion-reduce:transition-none sm:text-xs"
          >
            <option value="">Estado SOC: Todos</option>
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
            className="min-h-[44px] rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-base font-medium text-ink-primary transition-colors duration-150 hover:border-ink-secondary motion-reduce:transition-none sm:text-xs"
          >
            <option value="">Táctica MITRE: Todas</option>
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
