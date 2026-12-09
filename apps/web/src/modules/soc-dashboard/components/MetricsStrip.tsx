import type { SocMetrics } from '@sentinelops/shared';
import { formatDurationSeconds } from '../../../shared/utils/formatters';

interface MetricsStripProps {
  metrics: SocMetrics | null;
  loading: boolean;
}

export const MetricsStrip = ({ metrics, loading }: MetricsStripProps) => {
  const cards = [
    {
      label: 'Alertas abiertas',
      value: metrics ? String(metrics.openAlerts) : '—',
      sub: metrics ? `${metrics.totalAlerts} totales` : 'Cargando',
      accent: metrics && metrics.openAlerts > 0 ? 'text-ink-primary' : 'text-live-ink',
      dot: metrics && metrics.openAlerts > 0 ? 'bg-ink-secondary' : 'bg-live',
    },
    {
      label: 'Críticas / Altas',
      value: metrics ? String(metrics.criticalAndHighOpen) : '—',
      sub: metrics
        ? `CRIT ${metrics.alertsBySeverity.critical} · HIGH ${metrics.alertsBySeverity.high}`
        : 'Severidad P1–P2',
      accent:
        metrics && metrics.criticalAndHighOpen > 0 ? 'text-hazard-ink' : 'text-ink-primary',
      dot: metrics && metrics.criticalAndHighOpen > 0 ? 'bg-hazard-ink' : 'bg-ink-muted',
    },
    {
      label: 'MTTA',
      value: metrics ? formatDurationSeconds(metrics.mttaSeconds) : '—',
      sub: 'Tiempo medio triaje',
      accent: 'text-warn-ink',
      dot: 'bg-warn-ink',
    },
    {
      label: 'MTTR',
      value: metrics ? formatDurationSeconds(metrics.mttrSeconds) : '—',
      sub: 'Tiempo medio resolución',
      accent: 'text-info-ink',
      dot: 'bg-info-ink',
    },
    {
      label: 'Eventos / min',
      value: metrics ? metrics.eventsPerMinute.toFixed(1) : '—',
      sub: metrics ? `Ventana 5m · SSE ${metrics.activeSseClients}` : 'Ingesta activa',
      accent: 'text-live-ink',
      dot: 'bg-live',
    },
  ];

  return (
    <section aria-label="Métricas tácticas SOC">
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 sm:gap-4 lg:grid-cols-5">
        {cards.map((card) => (
          <div
            key={card.label}
            className="surface-panel flex flex-col justify-between rounded-2xl border border-grid-line bg-panel px-4 py-4 transition-colors duration-150 hover:border-grid-strong/80 motion-reduce:transition-none last:col-span-2 sm:last:col-span-1"
          >
            <dt className="flex items-center gap-2 text-xs font-medium text-ink-secondary">
              <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${card.dot}`} aria-hidden="true" />
              <span className="truncate">{card.label}</span>
            </dt>
            <dd className="mt-2.5 flex items-baseline justify-between gap-2">
              <data
                value={card.value}
                className={`tabular-telemetry text-2xl font-bold tracking-tight sm:text-3xl ${
                  loading && !metrics ? 'text-ink-muted' : card.accent
                }`}
              >
                {card.value}
              </data>
            </dd>
            <p className="tabular-telemetry mt-1.5 truncate text-[11px] text-ink-muted">
              {card.sub}
            </p>
          </div>
        ))}
      </dl>
    </section>
  );
};
