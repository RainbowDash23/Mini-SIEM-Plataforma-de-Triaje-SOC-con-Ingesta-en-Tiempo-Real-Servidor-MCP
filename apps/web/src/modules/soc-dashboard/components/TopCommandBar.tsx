import { useState } from 'react';
import { Activity, ShieldAlert, Terminal, UserCheck, Zap } from 'lucide-react';
import type { AuthenticatedUser, SimulatorScenario, SocRole } from '@sentinelops/shared';
import type { StreamConnectionState } from '../hooks/useSocLiveData';

interface TopCommandBarProps {
  user: AuthenticatedUser | null;
  streamState: StreamConnectionState;
  simulating: boolean;
  onSwitchRole: (role: SocRole) => Promise<void>;
  onSimulateAttack: (scenario: SimulatorScenario) => Promise<void>;
  onToggleAudit: () => void;
  auditOpen: boolean;
}

const SCENARIO_OPTIONS: Array<{ value: SimulatorScenario; label: string }> = [
  { value: 'ssh_brute_force', label: 'Fuerza bruta SSH (T1110)' },
  { value: 'port_scan', label: 'Escaneo de puertos (T1046)' },
  { value: 'sqli_xss_probe', label: 'Probe SQLi / XSS (T1190)' },
  { value: 'http_auth_spike', label: 'Pico HTTP 401/403 (T1110.003)' },
  { value: 'privileged_account_anomaly', label: 'Cuenta privilegiada (T1078)' },
];

export const TopCommandBar = ({
  user,
  streamState,
  simulating,
  onSwitchRole,
  onSimulateAttack,
  onToggleAudit,
  auditOpen,
}: TopCommandBarProps) => {
  const [selectedScenario, setSelectedScenario] = useState<SimulatorScenario>('ssh_brute_force');
  const canViewAudit = user?.role === 'lead' || user?.role === 'admin';

  return (
    <header className="surface-panel rounded-2xl border border-grid-line bg-panel px-4 py-3.5 sm:px-5">
      <div className="flex flex-col gap-3.5 lg:flex-row lg:items-center lg:justify-between">
        {/* Brand + Live Stream Status */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-hazard bg-hazard-surface text-hazard-ink">
              <ShieldAlert className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-ink-primary sm:text-lg">
                  SentinelOps
                </h1>
                <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-ink-secondary">
                  SOC-MVP
                </span>
              </div>
              <p className="text-xs text-ink-secondary">
                Mini-SIEM · Telemetría y triaje en vivo
              </p>
            </div>
          </div>

          <div
            role="status"
            aria-live="polite"
            className={`tabular-telemetry inline-flex min-h-[44px] items-center gap-2 rounded-full border px-3.5 text-xs font-semibold tracking-wide uppercase ${
              streamState === 'connected'
                ? 'border-live-border bg-live-surface text-live-ink'
                : 'border-warn-border bg-warn-surface text-warn-ink'
            }`}
          >
            <span
              className={`inline-block h-2 w-2 rounded-full ${
                streamState === 'connected' ? 'bg-live' : 'bg-warn-ink'
              }`}
              aria-hidden="true"
            />
            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
            <span>SSE: {streamState === 'connected' ? 'Conectado' : 'Reconectando'}</span>
          </div>
        </div>

        {/* Right Controls: Role Switcher + Audit + Attack Simulator */}
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
          <label className="flex min-h-[44px] items-center gap-2 rounded-xl border border-grid-strong bg-panel-inset px-3 transition-colors duration-150 hover:border-ink-secondary focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-ink-primary motion-reduce:transition-none">
            <UserCheck className="h-4 w-4 shrink-0 text-ink-secondary" aria-hidden="true" />
            <span className="text-[11px] font-semibold tracking-wide text-ink-secondary uppercase">
              Rol
            </span>
            <select
              aria-label="Selector de rol SOC demo"
              value={user?.role ?? 'lead'}
              onChange={(e) => {
                void onSwitchRole(e.target.value as SocRole);
              }}
              className="tabular-telemetry min-h-[44px] flex-1 bg-panel-inset text-base font-semibold tracking-wide text-ink-primary uppercase focus:outline-none sm:text-xs"
            >
              <option value="analyst">ANALYST (L1)</option>
              <option value="lead">LEAD (SOC)</option>
              <option value="admin">ADMIN (SECOPS)</option>
            </select>
          </label>

          {canViewAudit && (
            <button
              type="button"
              onClick={onToggleAudit}
              aria-pressed={auditOpen}
              className={`inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border px-3.5 text-xs font-semibold tracking-wide transition-[background-color,border-color,color,transform] duration-150 ease-[var(--ease-ui)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none ${
                auditOpen
                  ? 'border-ink-primary bg-ink-primary text-substrate'
                  : 'border-grid-strong bg-panel-elevated text-ink-primary hover:border-ink-primary'
              }`}
            >
              <Terminal className="h-4 w-4" aria-hidden="true" />
              <span>Auditoría</span>
            </button>
          )}

          <div className="flex flex-col gap-2 sm:flex-row sm:items-stretch">
            <select
              aria-label="Escenario de ataque a simular"
              value={selectedScenario}
              onChange={(e) => setSelectedScenario(e.target.value as SimulatorScenario)}
              className="min-h-[44px] rounded-xl border border-grid-strong bg-panel-inset px-3 text-base font-medium text-ink-primary transition-colors duration-150 hover:border-ink-secondary motion-reduce:transition-none sm:text-xs"
            >
              {SCENARIO_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <button
              type="button"
              disabled={simulating || !user}
              onClick={() => {
                void onSimulateAttack(selectedScenario);
              }}
              className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border border-hazard bg-hazard-btn px-4 text-xs font-semibold tracking-wide text-white transition-[background-color,transform] duration-150 ease-[var(--ease-ui)] hover:bg-hazard-btn-hover active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Zap className="h-4 w-4" aria-hidden="true" />
              <span>{simulating ? 'Inyectando...' : 'Simular ataque'}</span>
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};
