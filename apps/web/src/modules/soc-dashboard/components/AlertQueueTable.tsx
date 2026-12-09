import { AlertTriangle, ChevronRight, Inbox, RotateCcw } from 'lucide-react';
import type { Alert } from '@sentinelops/shared';
import {
  formatUtcTimestamp,
  SEVERITY_BADGE_CLASSES,
  SEVERITY_DOT_CLASSES,
  SEVERITY_LABELS,
  STATUS_BADGE_CLASSES,
  STATUS_DOT_CLASSES,
  STATUS_LABELS,
} from '../../../shared/utils/formatters';

interface AlertQueueTableProps {
  alerts: Alert[];
  loading: boolean;
  error: string | null;
  selectedAlertId: string | null;
  onSelectAlert: (alert: Alert) => void;
  onRetry: () => void;
}

export const AlertQueueTable = ({
  alerts,
  loading,
  error,
  selectedAlertId,
  onSelectAlert,
  onRetry,
}: AlertQueueTableProps) => {
  if (error) {
    return (
      <div
        role="alert"
        className="surface-panel mx-auto my-2 w-full max-w-2xl rounded-2xl border border-hazard bg-hazard-surface p-6 text-ink-primary"
      >
        <div className="flex items-start gap-3.5">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-hazard/60 bg-panel-inset text-hazard-ink">
            <AlertTriangle className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="text-sm font-semibold tracking-tight text-hazard-ink">
              Error de telemetría SOC
            </h2>
            <p className="mt-1 text-sm text-ink-primary">{error}</p>
            <button
              type="button"
              onClick={onRetry}
              className="mt-4 inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-hazard-ink bg-panel-inset px-4 text-xs font-semibold text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:bg-panel-elevated active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
            >
              <RotateCcw className="h-4 w-4" aria-hidden="true" />
              <span>Reintentar conexión</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (loading && alerts.length === 0) {
    return (
      <div
        aria-busy="true"
        aria-label="Cargando alertas"
        className="surface-panel divide-y divide-grid-line overflow-hidden rounded-2xl border border-grid-line bg-panel"
      >
        {[1, 2, 3, 4].map((row) => (
          <div key={row} className="flex flex-col gap-2.5 p-4 sm:px-5">
            <div className="flex items-center gap-2">
              <div className="h-5 w-20 rounded-full bg-panel-elevated" />
              <div className="h-5 w-24 rounded-full bg-panel-elevated" />
              <div className="h-4 w-48 rounded-lg bg-panel-elevated" />
            </div>
            <div className="h-3.5 w-full max-w-lg rounded-md bg-panel-inset" />
          </div>
        ))}
      </div>
    );
  }

  if (alerts.length === 0) {
    return (
      <div className="surface-panel rounded-2xl border border-grid-line bg-panel p-10 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-grid-line bg-panel-inset text-ink-secondary">
          <Inbox className="h-6 w-6" aria-hidden="true" />
        </div>
        <h2 className="mt-4 text-sm font-semibold tracking-tight text-ink-primary">
          Sin alertas coincidentes
        </h2>
        <p className="mx-auto mt-1.5 max-w-md text-sm text-ink-secondary">
          Ajusta los filtros activos o utiliza &quot;Simular ataque&quot; en la barra superior para generar telemetría en tiempo real.
        </p>
      </div>
    );
  }

  return (
    <div className="surface-panel overflow-hidden rounded-2xl border border-grid-line bg-panel">
      {/* Desktop Table Header */}
      <div className="hidden border-b border-grid-line bg-panel-inset/90 px-5 py-3 text-[11px] font-semibold tracking-wider text-ink-secondary uppercase lg:grid lg:grid-cols-[112px_142px_1.6fr_155px_145px_70px_165px_32px] lg:gap-3">
        <span>Severidad</span>
        <span>Estado</span>
        <span>Regla / Payload</span>
        <span>MITRE ATT&amp;CK</span>
        <span>IP origen</span>
        <span className="text-right">Evt</span>
        <span>Última vez (UTC)</span>
        <span className="sr-only">Detalle</span>
      </div>

      <ul className="divide-y divide-grid-line" aria-label="Lista de alertas SOC">
        {alerts.map((alert) => {
          const isSelected = alert.id === selectedAlertId;
          return (
            <li key={alert.id}>
              <button
                type="button"
                onClick={() => onSelectAlert(alert)}
                className={`group block min-h-[44px] w-full text-left transition-colors duration-150 ease-[var(--ease-ui)] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ink-primary motion-reduce:transition-none ${
                  isSelected
                    ? 'bg-panel-elevated shadow-[inset_3px_0_0_0_var(--color-hazard)]'
                    : 'bg-panel hover:bg-panel-elevated/80'
                }`}
              >
                {/* Mobile & Tablet Card Layout (< lg) */}
                <div className="flex flex-col gap-2.5 px-4 py-4 lg:hidden">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`tabular-telemetry inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide uppercase ${SEVERITY_BADGE_CLASSES[alert.severity]}`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT_CLASSES[alert.severity]}`}
                          aria-hidden="true"
                        />
                        {SEVERITY_LABELS[alert.severity]}
                      </span>
                      <span
                        className={`tabular-telemetry inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide uppercase ${STATUS_BADGE_CLASSES[alert.status]}`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${STATUS_DOT_CLASSES[alert.status]}`}
                          aria-hidden="true"
                        />
                        {STATUS_LABELS[alert.status]}
                      </span>
                      <span className="tabular-telemetry inline-flex items-center rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-primary">
                        {alert.mitre.techniqueId}
                      </span>
                    </div>
                    <ChevronRight
                      className="h-4 w-4 shrink-0 text-ink-secondary transition-transform duration-150 ease-[var(--ease-ui)] group-hover:translate-x-0.5 motion-reduce:transition-none motion-reduce:transform-none"
                      aria-hidden="true"
                    />
                  </div>

                  <p className="text-sm font-semibold text-ink-primary">{alert.ruleTitle}</p>

                  <div className="tabular-telemetry flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-secondary">
                    <span>SRC: {alert.sourceIp}</span>
                    <span>EVT: {alert.eventCount}</span>
                    <span>{formatUtcTimestamp(alert.lastSeenAt)}</span>
                  </div>

                  {/* Strictly auto-escaped plain text payload preview */}
                  <p className="tabular-telemetry truncate rounded-xl border border-grid-line bg-panel-inset px-3 py-1.5 text-[11px] text-ink-secondary">
                    {alert.rawPayloadSample}
                  </p>
                </div>

                {/* Desktop High-Density Telemetry Row (>= lg) */}
                <div className="hidden items-center gap-3 px-5 py-3.5 lg:grid lg:grid-cols-[112px_142px_1.6fr_155px_145px_70px_165px_32px]">
                  <div>
                    <span
                      className={`tabular-telemetry inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide uppercase ${SEVERITY_BADGE_CLASSES[alert.severity]}`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT_CLASSES[alert.severity]}`}
                        aria-hidden="true"
                      />
                      {SEVERITY_LABELS[alert.severity]}
                    </span>
                  </div>

                  <div>
                    <span
                      className={`tabular-telemetry inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide uppercase ${STATUS_BADGE_CLASSES[alert.status]}`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${STATUS_DOT_CLASSES[alert.status]}`}
                        aria-hidden="true"
                      />
                      {STATUS_LABELS[alert.status]}
                    </span>
                  </div>

                  <div className="min-w-0">
                    <p className="truncate text-sm font-semibold text-ink-primary">{alert.ruleTitle}</p>
                    <p className="tabular-telemetry mt-0.5 truncate text-[11px] text-ink-secondary">
                      {alert.rawPayloadSample}
                    </p>
                  </div>

                  <div className="min-w-0">
                    <span className="tabular-telemetry inline-flex items-center rounded-full border border-grid-strong bg-panel-inset px-2 py-0.5 text-[11px] font-semibold text-ink-primary">
                      {alert.mitre.techniqueId}
                    </span>
                    <p className="mt-0.5 truncate text-[11px] text-ink-secondary">{alert.mitre.tactic}</p>
                  </div>

                  <div className="min-w-0">
                    <p className="tabular-telemetry truncate text-xs font-semibold text-ink-primary">
                      {alert.sourceIp}
                    </p>
                    {alert.assignedTo && (
                      <p className="tabular-telemetry truncate text-[11px] text-ink-muted">
                        @{alert.assignedTo}
                      </p>
                    )}
                  </div>

                  <div className="tabular-telemetry text-right text-xs font-semibold text-ink-primary">
                    {alert.eventCount}
                  </div>

                  <div className="tabular-telemetry text-xs text-ink-secondary">
                    {formatUtcTimestamp(alert.lastSeenAt)}
                  </div>

                  <div className="flex justify-end">
                    <ChevronRight
                      className="h-4 w-4 text-ink-secondary transition-transform duration-150 ease-[var(--ease-ui)] group-hover:translate-x-0.5 group-hover:text-ink-primary motion-reduce:transition-none motion-reduce:transform-none"
                      aria-hidden="true"
                    />
                  </div>
                </div>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
};
