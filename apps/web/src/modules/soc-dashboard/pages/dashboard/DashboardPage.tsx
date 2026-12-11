import { useCallback, useMemo, useState } from 'react';
import type { Alert, SimulatorScenario } from '@sentinelops/shared';
import { AlertQueryFilters, socApiClient } from '../../../../shared/api/socApiClient';
import { AlertFiltersBar } from '../../components/AlertFiltersBar';
import { AlertQueueTable } from '../../components/AlertQueueTable';
import { AuditLogPanel } from '../../components/AuditLogPanel';
import { IncidentDrawer } from '../../components/IncidentDrawer';
import { MetricsStrip } from '../../components/MetricsStrip';
import { ThreatAnalyticsPanel } from '../../components/ThreatAnalyticsPanel';
import { TopCommandBar } from '../../components/TopCommandBar';
import { useSocLiveData } from '../../hooks/useSocLiveData';
import { useSocSession } from '../../hooks/useSocSession';

export const DashboardPage = () => {
  const session = useSocSession('lead');
  const [filters, setFilters] = useState<AlertQueryFilters>({});
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [simulating, setSimulating] = useState<boolean>(false);
  const [bannerMessage, setBannerMessage] = useState<string | null>(null);
  const [auditOpen, setAuditOpen] = useState<boolean>(false);

  const live = useSocLiveData(session.token, filters);
  const { refresh: refreshLive } = live;

  const selectedAlert: Alert | null = useMemo(() => {
    if (!selectedAlertId) return null;
    return live.alerts.find((a) => a.id === selectedAlertId) ?? null;
  }, [live.alerts, selectedAlertId]);

  const handleSimulateAttack = useCallback(
    async (scenario: SimulatorScenario) => {
      if (!session.token) return;
      setSimulating(true);
      setBannerMessage(null);
      try {
        const res = await socApiClient.triggerSimulator(session.token, scenario);
        setBannerMessage(
          `SIMULACIÓN INYECTADA: ${res.scenario} (${res.sourceIp}) — ${res.ingestedCount} eventos evaluados por el motor Sigma.`,
        );
        await refreshLive();
      } catch (err) {
        setBannerMessage(
          err instanceof Error ? `ERROR SIMULADOR: ${err.message}` : 'Error ejecutando simulador',
        );
      } finally {
        setSimulating(false);
      }
    },
    [session.token, refreshLive],
  );

  const handleToggleIpFilter = useCallback((ip: string) => {
    setFilters((prev) => ({
      ...prev,
      search: prev.search?.trim() === ip ? undefined : ip,
    }));
  }, []);

  const handleToggleTacticFilter = useCallback((tactic: string) => {
    setFilters((prev) => ({
      ...prev,
      tactic: prev.tactic?.trim().toLowerCase() === tactic.toLowerCase() ? undefined : tactic,
    }));
  }, []);

  const combinedError = session.error ?? live.error;

  return (
    <div className="min-h-[100dvh] bg-substrate text-ink-primary">
      <div className="mx-auto flex w-full max-w-[1600px] flex-col gap-3 px-3 py-3 sm:gap-4 sm:px-5 sm:py-4">
        <TopCommandBar
          user={session.user}
          streamState={live.streamState}
          simulating={simulating}
          onSwitchRole={async (role) => {
            setAuditOpen(false);
            await session.switchRole(role);
          }}
          onSimulateAttack={handleSimulateAttack}
          onToggleAudit={() => setAuditOpen((prev) => !prev)}
          auditOpen={auditOpen}
        />

        <main className="flex flex-col gap-3 sm:gap-4">
          <MetricsStrip metrics={live.metrics} loading={live.loading || session.loading} />

          {bannerMessage && (
            <div
              role="status"
              aria-live="polite"
              className="surface-panel rounded-2xl border border-warn-border bg-warn-surface px-4 py-2.5 sm:px-5"
            >
              <div className="flex items-center justify-between gap-3 text-xs font-medium text-warn-ink">
                <span className="tabular-telemetry break-words">{bannerMessage}</span>
                <button
                  type="button"
                  onClick={() => setBannerMessage(null)}
                  className="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center rounded-xl border border-warn-border/80 bg-panel-inset px-3 text-xs font-semibold text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary hover:bg-panel-elevated active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
                >
                  OK
                </button>
              </div>
            </div>
          )}

          {auditOpen && (session.user?.role === 'lead' || session.user?.role === 'admin') && (
            <AuditLogPanel token={session.token} onClose={() => setAuditOpen(false)} />
          )}

          <ThreatAnalyticsPanel
            alerts={live.analyticsAlerts}
            activeSearch={filters.search}
            activeTactic={filters.tactic}
            loading={session.loading || live.loading}
            onToggleIp={handleToggleIpFilter}
            onToggleTactic={handleToggleTacticFilter}
          />

          <AlertFiltersBar
            filters={filters}
            totalCount={live.alerts.length}
            loading={live.loading}
            onChange={setFilters}
            onRefresh={() => {
              void refreshLive();
            }}
          />

          <AlertQueueTable
            alerts={live.alerts}
            loading={session.loading || live.loading}
            error={combinedError}
            selectedAlertId={selectedAlertId}
            onSelectAlert={(alert) => setSelectedAlertId(alert.id)}
            onRetry={() => {
              if (session.error) {
                void session.retryAuth();
              } else {
                void refreshLive();
              }
            }}
          />
        </main>
      </div>

      <IncidentDrawer
        alert={selectedAlert}
        token={session.token}
        user={session.user}
        onClose={() => setSelectedAlertId(null)}
        onMutated={refreshLive}
      />
    </div>
  );
};
