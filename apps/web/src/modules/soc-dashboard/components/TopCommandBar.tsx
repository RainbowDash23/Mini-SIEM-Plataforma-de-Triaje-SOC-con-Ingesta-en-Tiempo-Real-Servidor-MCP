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
    <header className="border-b border-[#2B313A] bg-[#13161B]">
      <div className="mx-auto flex max-w-[1600px] flex-col gap-3 px-4 py-3 lg:flex-row lg:items-center lg:justify-between">
        {/* Brand + Live Stream Status */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center border border-[#E61919] bg-[#2E0B0E] text-[#FF8585]">
              <ShieldAlert className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-base font-extrabold tracking-[0.08em] text-[#F1F3F5] uppercase sm:text-lg">
                  SENTINELOPS
                </h1>
                <span className="tabular-telemetry border border-grid-strong bg-[#0B0D10] px-1.5 py-0.5 text-[11px] font-semibold tracking-wider text-[#ADB7C4]">
                  SOC-MVP
                </span>
              </div>
              <p className="tabular-telemetry text-[11px] tracking-[0.06em] text-[#ADB7C4] uppercase">
                MINI-SIEM // TELEMETRÍA Y TRIAJE EN VIVO
              </p>
            </div>
          </div>

          <div
            role="status"
            aria-live="polite"
            className={`tabular-telemetry inline-flex min-h-[44px] items-center gap-2 border px-3 text-xs font-semibold tracking-[0.08em] uppercase ${
              streamState === 'connected'
                ? 'border-[#22C55E] bg-[#0B2913] text-[#6DF562]'
                : 'border-[#B89614] bg-[#272006] text-[#F4D35E]'
            }`}
          >
            <span
              className={`inline-block h-2.5 w-2.5 ${
                streamState === 'connected' ? 'bg-[#5CF642]' : 'bg-[#F4D35E]'
              }`}
              aria-hidden="true"
            />
            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
            <span>SSE: {streamState === 'connected' ? 'Conectado' : 'Reconectando'}</span>
          </div>
        </div>

        {/* Right Controls: Role Switcher + Audit + Attack Simulator */}
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
          <label className="flex min-h-[44px] items-center gap-2 border border-grid-strong bg-[#0B0D10] px-3 focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-ink-primary">
            <UserCheck className="h-4 w-4 shrink-0 text-[#ADB7C4]" aria-hidden="true" />
            <span className="tabular-telemetry text-[11px] font-semibold tracking-wider text-[#ADB7C4] uppercase">
              ROL:
            </span>
            <select
              aria-label="Selector de rol SOC demo"
              value={user?.role ?? 'lead'}
              onChange={(e) => {
                void onSwitchRole(e.target.value as SocRole);
              }}
              className="tabular-telemetry flex-1 min-h-[44px] bg-[#0B0D10] text-base font-bold tracking-wider text-[#F1F3F5] uppercase focus:outline-none sm:text-xs"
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
              className={`tabular-telemetry inline-flex min-h-[44px] items-center justify-center gap-2 border px-3 text-xs font-semibold tracking-[0.06em] uppercase transition-colors ${
                auditOpen
                  ? 'border-[#F1F3F5] bg-[#F1F3F5] text-[#0B0D10]'
                  : 'border-grid-strong bg-[#1A1F26] text-[#F1F3F5] hover:border-[#F1F3F5]'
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
              className="tabular-telemetry min-h-[44px] border border-grid-strong bg-[#0B0D10] px-3 text-base font-medium text-[#F1F3F5] sm:text-xs"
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
              className="tabular-telemetry inline-flex min-h-[44px] items-center justify-center gap-2 border border-[#E61919] bg-[#B91C1C] px-4 text-xs font-bold tracking-[0.08em] text-white uppercase transition-colors hover:bg-[#991B1B] disabled:cursor-not-allowed disabled:opacity-50"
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
