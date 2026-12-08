import { useCallback, useMemo, useState } from 'react';
import type { Alert, SimulatorScenario } from '@sentinelops/shared';
import { AlertQueryFilters, socApiClient } from '../../../../shared/api/socApiClient';
import { AlertFiltersBar } from '../../components/AlertFiltersBar';
import { AlertQueueTable } from '../../components/AlertQueueTable';
import { AuditLogPanel } from '../../components/AuditLogPanel';
import { IncidentDrawer } from '../../components/IncidentDrawer';
import { MetricsStrip } from '../../components/MetricsStrip';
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
        await live.refresh();
      } catch (err) {
        setBannerMessage(
          err instanceof Error ? `ERROR SIMULADOR: ${err.message}` : 'Error ejecutando simulador',
        );
      } finally {
        setSimulating(false);
      }
    },
    [session.token, live],
  );

  const combinedError = session.error ?? live.error;

  return (
    <div className="scanline-subtle min-h-screen bg-[#0B0D10] text-[#F1F3F5]">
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

      <main>
        <MetricsStrip metrics={live.metrics} loading={live.loading || session.loading} />

        {bannerMessage && (
          <div
            role="status"
            aria-live="polite"
            className="border-b border-[#B89614] bg-[#272006] px-4 py-2.5"
          >
            <div className="tabular-telemetry mx-auto flex max-w-[1600px] items-center justify-between gap-2 text-xs font-semibold text-[#F4D35E]">
              <span className="break-words">{bannerMessage}</span>
              <button
                type="button"
                onClick={() => setBannerMessage(null)}
                className="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center px-2 text-xs font-bold text-[#F1F3F5] underline"
              >
                OK
              </button>
            </div>
          </div>
        )}

        {auditOpen && (session.user?.role === 'lead' || session.user?.role === 'admin') && (
          <AuditLogPanel token={session.token} onClose={() => setAuditOpen(false)} />
        )}

        <AlertFiltersBar
          filters={filters}
          totalCount={live.alerts.length}
          loading={live.loading}
          onChange={setFilters}
          onRefresh={() => {
            void live.refresh();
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
              void live.refresh();
            }
          }}
        />
      </main>

      <IncidentDrawer
        alert={selectedAlert}
        token={session.token}
        user={session.user}
        onClose={() => setSelectedAlertId(null)}
        onMutated={live.refresh}
      />
    </div>
  );
};
