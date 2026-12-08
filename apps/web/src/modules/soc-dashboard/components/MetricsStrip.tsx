import type { SocMetrics } from '@sentinelops/shared';
import { formatDurationSeconds } from '../../../shared/utils/formatters';

interface MetricsStripProps {
  metrics: SocMetrics | null;
  loading: boolean;
}

export const MetricsStrip = ({ metrics, loading }: MetricsStripProps) => {
  const cards = [
    {
      label: 'ALERTAS ABIERTAS',
      value: metrics ? String(metrics.openAlerts) : '—',
      sub: metrics ? `${metrics.totalAlerts} TOTALES` : 'CARGANDO',
      accent: metrics && metrics.openAlerts > 0 ? 'text-[#F1F3F5]' : 'text-[#6DF562]',
    },
    {
      label: 'CRÍTICAS / ALTAS',
      value: metrics ? String(metrics.criticalAndHighOpen) : '—',
      sub: metrics
        ? `CRIT ${metrics.alertsBySeverity.critical} // HIGH ${metrics.alertsBySeverity.high}`
        : 'SEVERIDAD P1-P2',
      accent:
        metrics && metrics.criticalAndHighOpen > 0 ? 'text-[#FF8585]' : 'text-[#F1F3F5]',
    },
    {
      label: 'MTTA',
      value: metrics ? formatDurationSeconds(metrics.mttaSeconds) : '—',
      sub: 'TIEMPO MEDIO TRIAJE',
      accent: 'text-[#F4D35E]',
    },
    {
      label: 'MTTR',
      value: metrics ? formatDurationSeconds(metrics.mttrSeconds) : '—',
      sub: 'TIEMPO MEDIO RESOLUCIÓN',
      accent: 'text-[#7AD3F0]',
    },
    {
      label: 'EVENTOS / MIN',
      value: metrics ? metrics.eventsPerMinute.toFixed(1) : '—',
      sub: metrics ? `VENTANA 5M // SSE ${metrics.activeSseClients}` : 'INGESTA ACTIVA',
      accent: 'text-[#6DF562]',
    },
  ];

  return (
    <section aria-label="Métricas tácticas SOC" className="border-b border-[#2B313A] bg-[#2B313A]">
      <dl className="mx-auto grid max-w-[1600px] grid-cols-2 gap-[1px] sm:grid-cols-3 lg:grid-cols-5">
        {cards.map((card) => (
          <div
            key={card.label}
            className="flex flex-col justify-between bg-[#13161B] px-4 py-3.5 last:col-span-2 sm:last:col-span-1"
          >
            <dt className="tabular-telemetry text-[11px] font-semibold tracking-[0.09em] text-[#ADB7C4] uppercase">
              [ {card.label} ]
            </dt>
            <dd className="mt-2 flex items-baseline justify-between gap-2">
              <data
                value={card.value}
                className={`tabular-telemetry text-2xl font-extrabold tracking-tight sm:text-3xl ${
                  loading && !metrics ? 'text-[#8B96A6]' : card.accent
                }`}
              >
                {card.value}
              </data>
            </dd>
            <p className="tabular-telemetry mt-1 text-[11px] tracking-[0.05em] text-[#8B96A6] uppercase">
              {card.sub}
            </p>
          </div>
        ))}
      </dl>
    </section>
  );
};
