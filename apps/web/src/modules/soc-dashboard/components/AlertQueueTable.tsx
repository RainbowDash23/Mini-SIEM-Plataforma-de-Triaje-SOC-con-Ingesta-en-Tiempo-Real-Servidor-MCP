import { AlertTriangle, ChevronRight, Inbox, RotateCcw } from 'lucide-react';
import type { Alert } from '@sentinelops/shared';
import {
  formatUtcTimestamp,
  SEVERITY_BADGE_CLASSES,
  SEVERITY_LABELS,
  STATUS_BADGE_CLASSES,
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
        className="mx-auto my-6 max-w-2xl border border-[#E61919] bg-[#2E0B0E] p-6 text-[#F1F3F5]"
      >
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#FF8585]" aria-hidden="true" />
          <div className="min-w-0 flex-1">
            <h2 className="tabular-telemetry text-sm font-bold tracking-wider text-[#FF8585] uppercase">
              ERROR DE TELEMETRÍA SOC
            </h2>
            <p className="mt-1 text-sm text-[#F1F3F5]">{error}</p>
            <button
              type="button"
              onClick={onRetry}
              className="tabular-telemetry mt-4 inline-flex min-h-[44px] items-center gap-2 border border-[#FF8585] bg-[#0B0D10] px-4 text-xs font-bold text-[#F1F3F5] uppercase hover:bg-[#1A1F26]"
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
      <div aria-busy="true" aria-label="Cargando alertas" className="divide-y divide-[#2B313A] border-b border-[#2B313A]">
        {[1, 2, 3, 4].map((row) => (
          <div key={row} className="flex flex-col gap-2 bg-[#13161B] p-4">
            <div className="h-4 w-48 bg-[#2B313A]" />
            <div className="h-3 w-full max-w-lg bg-[#1A1F26]" />
          </div>
        ))}
      </div>
    );
  }

  if (alerts.length === 0) {
    return (
      <div className="mx-auto my-8 max-w-xl border border-grid-strong bg-[#13161B] p-8 text-center">
        <Inbox className="mx-auto h-8 w-8 text-[#ADB7C4]" aria-hidden="true" />
        <h2 className="tabular-telemetry mt-3 text-sm font-bold tracking-wider text-[#F1F3F5] uppercase">
          SIN ALERTAS COINCIDENTES
        </h2>
        <p className="mt-1 text-sm text-[#ADB7C4]">
          Ajusta los filtros activos o utiliza &quot;Simular ataque&quot; en la barra superior para generar telemetría en tiempo real.
        </p>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-[1600px]">
      {/* Desktop Table Header */}
      <div className="tabular-telemetry hidden border-b border-[#2B313A] bg-[#0B0D10] px-4 py-2.5 text-[11px] font-bold tracking-[0.08em] text-[#ADB7C4] uppercase lg:grid lg:grid-cols-[105px_125px_1.6fr_150px_145px_75px_165px_36px] lg:gap-3">
        <span>SEVERIDAD</span>
        <span>ESTADO</span>
        <span>REGLA / PAYLOAD</span>
        <span>MITRE ATT&amp;CK</span>
        <span>IP ORIGEN</span>
        <span className="text-right">EVT</span>
        <span>ÚLTIMA VEZ (UTC)</span>
        <span className="sr-only">Detalle</span>
      </div>

      <ul className="divide-y divide-[#2B313A] border-b border-[#2B313A]" aria-label="Lista de alertas SOC">
        {alerts.map((alert) => {
          const isSelected = alert.id === selectedAlertId;
          return (
            <li key={alert.id}>
              <button
                type="button"
                onClick={() => onSelectAlert(alert)}
                className={`block min-h-[44px] w-full text-left transition-colors ${
                  isSelected
                    ? 'border-l-4 border-l-[#E61919] bg-[#1A1F26]'
                    : 'bg-[#13161B] hover:bg-[#1A1F26]'
                }`}
              >
                {/* Mobile & Tablet Card Layout (< lg) */}
                <div className="flex flex-col gap-2 px-4 py-3.5 lg:hidden">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`tabular-telemetry border px-2 py-0.5 text-[11px] font-bold tracking-wider uppercase ${SEVERITY_BADGE_CLASSES[alert.severity]}`}
                      >
                        {SEVERITY_LABELS[alert.severity]}
                      </span>
                      <span
                        className={`tabular-telemetry border px-2 py-0.5 text-[11px] font-bold tracking-wider uppercase ${STATUS_BADGE_CLASSES[alert.status]}`}
                      >
                        {STATUS_LABELS[alert.status]}
                      </span>
                      <span className="tabular-telemetry border border-grid-strong bg-[#0B0D10] px-2 py-0.5 text-[11px] font-semibold text-[#F1F3F5]">
                        {alert.mitre.techniqueId}
                      </span>
                    </div>
                    <ChevronRight className="h-4 w-4 shrink-0 text-[#ADB7C4]" aria-hidden="true" />
                  </div>

                  <p className="text-sm font-bold text-[#F1F3F5]">{alert.ruleTitle}</p>

                  <div className="tabular-telemetry flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#ADB7C4]">
                    <span>SRC: {alert.sourceIp}</span>
                    <span>EVT: {alert.eventCount}</span>
                    <span>{formatUtcTimestamp(alert.lastSeenAt)}</span>
                  </div>

                  {/* Strictly auto-escaped plain text payload preview */}
                  <p className="tabular-telemetry truncate border border-[#2B313A] bg-[#0B0D10] px-2 py-1 text-[11px] text-[#ADB7C4]">
                    {alert.rawPayloadSample}
                  </p>
                </div>

                {/* Desktop High-Density Telemetry Row (>= lg) */}
                <div className="hidden items-center gap-3 px-4 py-3 lg:grid lg:grid-cols-[105px_125px_1.6fr_150px_145px_75px_165px_36px]">
                  <div>
                    <span
                      className={`tabular-telemetry inline-block border px-2 py-0.5 text-[11px] font-bold tracking-wider uppercase ${SEVERITY_BADGE_CLASSES[alert.severity]}`}
                    >
                      {SEVERITY_LABELS[alert.severity]}
                    </span>
                  </div>

                  <div>
                    <span
                      className={`tabular-telemetry inline-block border px-2 py-0.5 text-[11px] font-bold tracking-wider uppercase ${STATUS_BADGE_CLASSES[alert.status]}`}
                    >
                      {STATUS_LABELS[alert.status]}
                    </span>
                  </div>

                  <div className="min-w-0">
                    <p className="truncate text-sm font-bold text-[#F1F3F5]">{alert.ruleTitle}</p>
                    <p className="tabular-telemetry mt-0.5 truncate text-[11px] text-[#ADB7C4]">
                      {alert.rawPayloadSample}
                    </p>
                  </div>

                  <div className="min-w-0">
                    <p className="tabular-telemetry text-xs font-bold text-[#F1F3F5]">
                      {alert.mitre.techniqueId}
                    </p>
                    <p className="truncate text-[11px] text-[#ADB7C4]">{alert.mitre.tactic}</p>
                  </div>

                  <div className="min-w-0">
                    <p className="tabular-telemetry truncate text-xs font-semibold text-[#F1F3F5]">
                      {alert.sourceIp}
                    </p>
                    {alert.assignedTo && (
                      <p className="tabular-telemetry truncate text-[11px] text-[#8B96A6]">
                        @{alert.assignedTo}
                      </p>
                    )}
                  </div>

                  <div className="tabular-telemetry text-right text-xs font-bold text-[#F1F3F5]">
                    {alert.eventCount}
                  </div>

                  <div className="tabular-telemetry text-xs text-[#ADB7C4]">
                    {formatUtcTimestamp(alert.lastSeenAt)}
                  </div>

                  <div className="flex justify-end">
                    <ChevronRight className="h-4 w-4 text-[#ADB7C4]" aria-hidden="true" />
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
