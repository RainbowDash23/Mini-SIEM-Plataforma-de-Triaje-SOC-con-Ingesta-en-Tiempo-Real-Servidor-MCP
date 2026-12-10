import { useMemo } from 'react';
import { Globe, Layers } from 'lucide-react';
import type { Alert, Severity } from '@sentinelops/shared';
import { SEVERITY_DOT_CLASSES } from '../../../shared/utils/formatters';
import { buildThreatAnalytics } from '../utils/threatAnalytics';

interface ThreatAnalyticsPanelProps {
  alerts: readonly Alert[];
  activeSearch: string | undefined;
  activeTactic: string | undefined;
  loading: boolean;
  onToggleIp: (ip: string) => void;
  onToggleTactic: (tactic: string) => void;
}

const SEVERITY_BAR_FILL_CLASSES: Record<Severity, string> = {
  critical: 'bg-hazard',
  high: 'bg-high-border',
  medium: 'bg-warn-border',
  low: 'bg-info-border',
};

const getTacticBarClass = (tactic: string): string => {
  const normalized = tactic.toLowerCase();
  if (normalized.includes('initial')) return 'bg-hazard';
  if (normalized.includes('privilege')) return 'bg-high-border';
  if (normalized.includes('credential')) return 'bg-warn-border';
  if (normalized.includes('discovery')) return 'bg-info-border';
  return 'bg-contained-border';
};

export const ThreatAnalyticsPanel = ({
  alerts,
  activeSearch,
  activeTactic,
  loading,
  onToggleIp,
  onToggleTactic,
}: ThreatAnalyticsPanelProps) => {
  const analytics = useMemo(() => buildThreatAnalytics(alerts, 5), [alerts]);
  const normalizedSearch = activeSearch?.trim() ?? '';
  const normalizedTactic = activeTactic?.trim().toLowerCase() ?? '';

  return (
    <section
      aria-label="Analítica táctica de amenazas"
      className="grid grid-cols-1 gap-3 sm:gap-4 lg:grid-cols-2"
    >
      {/* Top Source IPs */}
      <div className="surface-panel min-w-0 rounded-2xl border border-grid-line bg-panel p-4 sm:px-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-ink-primary uppercase">
            <Globe className="h-4 w-4 shrink-0 text-hazard-ink" aria-hidden="true" />
            <span>Top IPs origen</span>
          </h2>
          <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-secondary">
            {analytics.topSourceIps.length} / {analytics.totalAlerts} alertas
          </span>
        </div>

        {loading && analytics.topSourceIps.length === 0 ? (
          <div className="mt-3 space-y-2" aria-busy="true" aria-label="Cargando top IPs origen">
            {[1, 2, 3].map((row) => (
              <div key={row} className="h-11 rounded-xl bg-panel-elevated" />
            ))}
          </div>
        ) : analytics.topSourceIps.length === 0 ? (
          <p className="mt-3 rounded-xl border border-grid-line bg-panel-inset px-3 py-3 text-xs text-ink-secondary">
            Sin IPs origen registradas todavía.
          </p>
        ) : (
          <ul className="mt-3 space-y-2" aria-label="Top IPs origen">
            {analytics.topSourceIps.map((item) => {
              const isActive = normalizedSearch === item.ip;
              return (
                <li key={item.ip}>
                  <button
                    type="button"
                    aria-pressed={isActive}
                    onClick={() => onToggleIp(item.ip)}
                    className={`group flex min-h-[44px] w-full flex-col justify-center gap-1.5 rounded-xl border px-3 py-2 text-left transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] active:scale-[0.99] motion-reduce:transition-none motion-reduce:transform-none ${
                      isActive
                        ? 'border-info-border bg-info-surface'
                        : 'border-grid-strong/70 bg-panel-inset hover:border-ink-primary hover:bg-panel-elevated'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex min-w-0 items-center gap-2">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT_CLASSES[item.highestSeverity]}`}
                          aria-hidden="true"
                        />
                        <span className="tabular-telemetry truncate text-xs font-semibold text-ink-primary">
                          {item.ip}
                        </span>
                      </span>
                      <span className="tabular-telemetry shrink-0 text-[11px] font-semibold text-ink-secondary">
                        {item.alertCount} {item.alertCount === 1 ? 'alerta' : 'alertas'} ·{' '}
                        {item.eventCount} evt
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-panel-elevated">
                      <div
                        className={`h-full rounded-full transition-[width] duration-200 ease-[var(--ease-ui)] motion-reduce:transition-none ${SEVERITY_BAR_FILL_CLASSES[item.highestSeverity]}`}
                        style={{ width: `${item.barPercent}%` }}
                      />
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* MITRE ATT&CK Tactics */}
      <div className="surface-panel min-w-0 rounded-2xl border border-grid-line bg-panel p-4 sm:px-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-ink-primary uppercase">
            <Layers className="h-4 w-4 shrink-0 text-info-ink" aria-hidden="true" />
            <span>Tácticas MITRE ATT&amp;CK</span>
          </h2>
          <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-secondary">
            {analytics.mitreTactics.length} tácticas
          </span>
        </div>

        {loading && analytics.mitreTactics.length === 0 ? (
          <div
            className="mt-3 space-y-2"
            aria-busy="true"
            aria-label="Cargando distribución MITRE ATT&CK"
          >
            {[1, 2, 3].map((row) => (
              <div key={row} className="h-11 rounded-xl bg-panel-elevated" />
            ))}
          </div>
        ) : analytics.mitreTactics.length === 0 ? (
          <p className="mt-3 rounded-xl border border-grid-line bg-panel-inset px-3 py-3 text-xs text-ink-secondary">
            Sin tácticas MITRE ATT&amp;CK activas todavía.
          </p>
        ) : (
          <ul className="mt-3 space-y-2" aria-label="Tácticas MITRE ATT&CK">
            {analytics.mitreTactics.map((item) => {
              const isActive = normalizedTactic === item.tactic.toLowerCase();
              return (
                <li key={item.tactic}>
                  <button
                    type="button"
                    aria-pressed={isActive}
                    onClick={() => onToggleTactic(item.tactic)}
                    className={`group flex min-h-[44px] w-full flex-col justify-center gap-1.5 rounded-xl border px-3 py-2 text-left transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] active:scale-[0.99] motion-reduce:transition-none motion-reduce:transform-none ${
                      isActive
                        ? 'border-info-border bg-info-surface'
                        : 'border-grid-strong/70 bg-panel-inset hover:border-ink-primary hover:bg-panel-elevated'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-ink-primary">
                        {item.tactic}
                      </span>
                      <span className="tabular-telemetry shrink-0 text-[11px] font-semibold text-ink-secondary">
                        {item.count} · {item.percentage}%
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-panel-elevated">
                      <div
                        className={`h-full rounded-full transition-[width] duration-200 ease-[var(--ease-ui)] motion-reduce:transition-none ${getTacticBarClass(item.tactic)}`}
                        style={{ width: `${Math.max(item.percentage, 6)}%` }}
                      />
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
};
