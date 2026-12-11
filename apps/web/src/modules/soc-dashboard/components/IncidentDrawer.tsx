import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  Clock,
  Download,
  FileText,
  Network,
  Shield,
  UserPlus,
  X,
} from 'lucide-react';
import type {
  Alert,
  AlertStatus,
  AuthenticatedUser,
  IncidentDetail,
  IpCorrelation,
} from '@sentinelops/shared';
import {
  ALLOWED_STATUS_TRANSITIONS,
  TERMINAL_ALERT_STATUSES,
} from '@sentinelops/shared/constants';
import { socApiClient } from '../../../shared/api/socApiClient';
import { isAbortError, LatestRequestGuard } from '../../../shared/utils/asyncRequestGuard';
import {
  formatUtcTimestamp,
  SEVERITY_BADGE_CLASSES,
  SEVERITY_DOT_CLASSES,
  SEVERITY_LABELS,
  STATUS_BADGE_CLASSES,
  STATUS_DOT_CLASSES,
  STATUS_LABELS,
} from '../../../shared/utils/formatters';
import {
  buildForensicReportFilename,
  buildIncidentForensicReportJson,
  buildIncidentForensicReportMarkdown,
  triggerFileDownload,
} from '../utils/forensicReport';

interface IncidentDrawerProps {
  alert: Alert | null;
  token: string | null;
  user: AuthenticatedUser | null;
  onClose: () => void;
  onMutated: () => Promise<void>;
}

const ASSIGNEE_OPTIONS = ['analyst', 'lead', 'admin'] as const;

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export const IncidentDrawer = ({
  alert,
  token,
  user,
  onClose,
  onMutated,
}: IncidentDrawerProps) => {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [correlation, setCorrelation] = useState<IpCorrelation | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<boolean>(false);

  const [transitionReason, setTransitionReason] = useState<string>('');
  const [pendingTerminalStatus, setPendingTerminalStatus] = useState<AlertStatus | null>(null);
  const [assignee, setAssignee] = useState<string>('');
  const [noteContent, setNoteContent] = useState<string>('');
  const [loadGuard] = useState(() => new LatestRequestGuard());

  const drawerRef = useRef<HTMLElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const fallbackUsernameRef = useRef(user?.username ?? 'analyst');
  fallbackUsernameRef.current = user?.username ?? 'analyst';

  const alertId = alert?.id ?? null;
  const incidentId = alert?.incidentId ?? null;
  const sourceIp = alert?.sourceIp ?? null;
  const isOpen = alertId !== null;

  const loadIncidentData = useCallback(async () => {
    if (!incidentId || !sourceIp || !token) return;
    const req = loadGuard.next();
    setLoading(true);
    setError(null);
    try {
      const [incidentRes, correlationRes] = await Promise.all([
        socApiClient.getIncidentDetail(token, incidentId, req.signal),
        socApiClient.correlateIp(token, sourceIp, req.signal),
      ]);
      if (!req.isCurrent()) return;
      setDetail(incidentRes.incident);
      setCorrelation(correlationRes.correlation);
      setAssignee(incidentRes.incident.assignedTo ?? fallbackUsernameRef.current);
    } catch (err) {
      if (isAbortError(err) || !req.isCurrent()) return;
      setError(err instanceof Error ? err.message : 'Error cargando detalle del incidente');
    } finally {
      if (req.isCurrent()) {
        setLoading(false);
      }
    }
  }, [incidentId, sourceIp, token, loadGuard]);

  // Reset draft inputs strictly when switching to a different alert (NOT on SSE alert.updated)
  useEffect(() => {
    setActionError(null);
    setTransitionReason('');
    setPendingTerminalStatus(null);
    setNoteContent('');
  }, [alertId]);

  // Fetch incident detail and IP correlation using primitive dependencies
  useEffect(() => {
    if (!incidentId || !sourceIp || !token) {
      loadGuard.abort();
      setDetail(null);
      setCorrelation(null);
      setLoading(false);
      return;
    }
    void loadIncidentData();
    return () => {
      loadGuard.abort();
    };
  }, [incidentId, sourceIp, token, loadGuard, loadIncidentData]);

  // Modal focus management, Tab trap, Escape close, and body scroll lock
  useEffect(() => {
    if (!isOpen) return;

    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const focusTarget = closeButtonRef.current ?? drawerRef.current;
    focusTarget?.focus();

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onCloseRef.current();
        return;
      }

      if (event.key !== 'Tab') return;
      const container = drawerRef.current;
      if (!container) return;

      const focusables = Array.from(
        container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);

      if (focusables.length === 0) {
        event.preventDefault();
        container.focus();
        return;
      }

      const first = focusables[0]!;
      const last = focusables[focusables.length - 1]!;
      const active = document.activeElement;

      if (event.shiftKey) {
        if (active === first || !container.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last || !container.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = previousOverflow;
      const previousEl = previousFocusRef.current;
      previousFocusRef.current = null;
      if (previousEl && previousEl.isConnected) {
        previousEl.focus();
      }
    };
  }, [isOpen]);

  if (!alert) return null;

  const currentStatus: AlertStatus = detail?.status ?? alert.status;
  const nextStatuses = ALLOWED_STATUS_TRANSITIONS[currentStatus];
  const canAssignAnyone = user?.role === 'lead' || user?.role === 'admin';

  const executeStatusTransition = async (nextStatus: AlertStatus) => {
    if (!token || busyAction) return;
    const reasonToSubmit = transitionReason;
    setBusyAction(true);
    setActionError(null);
    try {
      await socApiClient.updateAlertStatus(token, alert.id, nextStatus, reasonToSubmit);
      setTransitionReason('');
      setPendingTerminalStatus(null);
      await Promise.all([loadIncidentData(), onMutated()]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'No se pudo cambiar el estado');
    } finally {
      setBusyAction(false);
    }
  };

  const handleStatusButtonClick = (nextStatus: AlertStatus) => {
    if (busyAction) return;
    if (TERMINAL_ALERT_STATUSES.includes(nextStatus)) {
      setPendingTerminalStatus(nextStatus);
      return;
    }
    setPendingTerminalStatus(null);
    void executeStatusTransition(nextStatus);
  };

  const handleAssignSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !detail || busyAction) return;
    const target = canAssignAnyone ? assignee : (user?.username ?? 'analyst');
    setBusyAction(true);
    setActionError(null);
    try {
      await socApiClient.assignIncident(token, detail.id, target);
      await Promise.all([loadIncidentData(), onMutated()]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'No se pudo asignar el incidente');
    } finally {
      setBusyAction(false);
    }
  };

  const handleAddNote = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedNote = noteContent.trim();
    if (!token || !detail || busyAction || !trimmedNote) return;
    setBusyAction(true);
    setActionError(null);
    try {
      await socApiClient.addForensicNote(token, detail.id, trimmedNote);
      setNoteContent('');
      await loadIncidentData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'No se pudo guardar la nota forense');
    } finally {
      setBusyAction(false);
    }
  };

  const handleExportMarkdown = () => {
    const filename = buildForensicReportFilename(alert, 'md');
    const content = buildIncidentForensicReportMarkdown(alert, detail, correlation);
    triggerFileDownload(filename, content, 'text/markdown;charset=utf-8');
  };

  const handleExportJson = () => {
    const filename = buildForensicReportFilename(alert, 'json');
    const content = buildIncidentForensicReportJson(alert, detail, correlation);
    triggerFileDownload(filename, content, 'application/json;charset=utf-8');
  };

  return (
    <div
      className="animate-soc-backdrop fixed inset-0 z-50 flex justify-end bg-substrate/80 motion-reduce:animate-none"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside
        ref={drawerRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={`Detalle del incidente ${alert.ruleTitle}`}
        className="surface-drawer animate-soc-drawer flex h-full w-full max-w-2xl flex-col overflow-hidden border-l border-grid-strong/60 bg-substrate text-ink-primary focus:outline-none motion-reduce:animate-none sm:rounded-l-2xl"
      >
        {/* Drawer Header */}
        <div className="flex items-start justify-between gap-3 border-b border-grid-line bg-panel px-4 py-4 sm:px-6 sm:py-5">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className={`tabular-telemetry inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${SEVERITY_BADGE_CLASSES[alert.severity]}`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT_CLASSES[alert.severity]}`}
                  aria-hidden="true"
                />
                {SEVERITY_LABELS[alert.severity]}
              </span>
              <span
                className={`tabular-telemetry inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${STATUS_BADGE_CLASSES[currentStatus]}`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${STATUS_DOT_CLASSES[currentStatus]}`}
                  aria-hidden="true"
                />
                {STATUS_LABELS[currentStatus]}
              </span>
              <span className="tabular-telemetry inline-flex items-center rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-primary">
                {alert.mitre.techniqueId} · {alert.mitre.tactic}
              </span>
            </div>
            <h2 className="mt-2.5 text-base font-bold tracking-tight text-ink-primary sm:text-lg">
              {alert.ruleTitle}
            </h2>
            <p className="tabular-telemetry mt-1 text-xs text-ink-secondary">
              INC {alert.incidentId.slice(0, 8)} · SRC {alert.sourceIp}
              {alert.targetIp ? ` -> DST ${alert.targetIp}` : ''}
            </p>
          </div>

          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Cerrar panel de incidente"
            className="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center rounded-xl border border-grid-strong bg-panel-elevated text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        {/* Forensic Export Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-grid-line bg-panel-inset px-4 py-2.5 sm:px-6">
          <span className="text-[11px] font-semibold tracking-wide text-ink-secondary uppercase">
            Exportación forense
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleExportMarkdown}
              className="inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl border border-grid-strong bg-panel-elevated px-3.5 text-xs font-semibold text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
            >
              <Download className="h-3.5 w-3.5 text-info-ink" aria-hidden="true" />
              <span>Exportar Markdown</span>
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl border border-grid-strong bg-panel-elevated px-3.5 text-xs font-semibold text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
            >
              <Download className="h-3.5 w-3.5 text-live-ink" aria-hidden="true" />
              <span>Exportar JSON</span>
            </button>
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-4 overflow-y-auto px-4 py-4 sm:px-6 sm:py-5">
          {error && (
            <div role="alert" className="rounded-xl border border-hazard bg-hazard-surface p-3.5 text-sm text-hazard-ink">
              {error}
            </div>
          )}

          {actionError && (
            <div role="alert" className="rounded-xl border border-hazard bg-hazard-surface p-3.5 text-xs text-hazard-ink">
              {actionError}
            </div>
          )}

          {/* Raw Payload Sample — Strictly Plain Text (XSS/SQLi safe) */}
          <section className="rounded-xl border border-grid-line bg-panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-ink-primary uppercase">
                <Shield className="h-4 w-4 text-hazard-ink" aria-hidden="true" />
                <span>Payload forense (texto plano escapado)</span>
              </h3>
              <span className="rounded-full border border-grid-line bg-panel-inset px-2.5 py-0.5 text-[11px] font-medium text-ink-secondary">
                Sin ejecución HTML
              </span>
            </div>
            <pre
              data-testid="forensic-payload-sample"
              className="tabular-telemetry mt-3 overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-grid-line bg-panel-inset p-3 text-xs leading-relaxed text-ink-primary"
            >
              <code>{alert.rawPayloadSample}</code>
            </pre>
          </section>

          {/* SOC Status Transition & Assignment */}
          <section className="grid grid-cols-1 gap-4 rounded-xl border border-grid-line bg-panel p-4 sm:grid-cols-2">
            <div>
              <h3 className="text-xs font-semibold tracking-wide text-ink-secondary uppercase">
                Flujo de estado SOC
              </h3>
              {nextStatuses.length === 0 ? (
                <p className="mt-2.5 rounded-lg border border-grid-line bg-panel-inset px-3 py-2.5 text-xs text-ink-secondary">
                  Estado terminal ({STATUS_LABELS[currentStatus]}). Sin transiciones pendientes.
                </p>
              ) : (
                <div className="mt-2.5 space-y-2.5">
                  <input
                    type="text"
                    disabled={busyAction}
                    value={transitionReason}
                    onChange={(e) => setTransitionReason(e.target.value)}
                    placeholder="Motivo de transición (opcional)..."
                    aria-label="Motivo de transición de estado"
                    className="min-h-[44px] w-full rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-base text-ink-primary placeholder:text-ink-muted transition-colors duration-150 hover:border-ink-secondary motion-reduce:transition-none disabled:cursor-not-allowed disabled:opacity-50 sm:text-xs"
                  />
                  <div className="flex flex-wrap gap-2">
                    {nextStatuses.map((status) => (
                      <button
                        key={status}
                        type="button"
                        disabled={busyAction}
                        onClick={() => handleStatusButtonClick(status)}
                        className="tabular-telemetry min-h-[44px] rounded-xl border border-ink-primary bg-panel-elevated px-3.5 text-xs font-semibold tracking-wide text-ink-primary uppercase transition-[background-color,color,transform] duration-150 ease-[var(--ease-ui)] hover:bg-ink-primary hover:text-substrate active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none disabled:opacity-50"
                      >
                        &rarr; {STATUS_LABELS[status]}
                      </button>
                    ))}
                  </div>

                  {pendingTerminalStatus && (
                    <div
                      role="region"
                      aria-live="polite"
                      aria-label="Confirmación de cierre terminal"
                      className="rounded-xl border border-warn-border bg-warn-surface p-3 text-xs text-warn-ink"
                    >
                      <p className="font-semibold">
                        Confirmar cierre irreversible a {STATUS_LABELS[pendingTerminalStatus]}. Este estado es terminal.
                      </p>
                      <div className="mt-2.5 flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={() => {
                            void executeStatusTransition(pendingTerminalStatus);
                          }}
                          className="min-h-[44px] rounded-xl border border-hazard bg-hazard-btn px-3.5 text-xs font-semibold tracking-wide text-white uppercase transition-[background-color,transform] duration-150 ease-[var(--ease-ui)] hover:bg-hazard-btn-hover active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none disabled:opacity-50"
                        >
                          Confirmar {STATUS_LABELS[pendingTerminalStatus]}
                        </button>
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={() => setPendingTerminalStatus(null)}
                          className="min-h-[44px] rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-xs font-semibold text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary hover:bg-panel-elevated active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none"
                        >
                          Cancelar
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div>
              <h3 className="text-xs font-semibold tracking-wide text-ink-secondary uppercase">
                Asignación de analista
              </h3>
              <form onSubmit={(e) => void handleAssignSubmit(e)} className="mt-2.5 space-y-2.5">
                {canAssignAnyone ? (
                  <select
                    aria-label="Seleccionar analista asignado"
                    disabled={busyAction}
                    value={assignee}
                    onChange={(e) => setAssignee(e.target.value)}
                    className="tabular-telemetry min-h-[44px] w-full rounded-xl border border-grid-strong bg-panel-inset px-3.5 text-base text-ink-primary transition-colors duration-150 hover:border-ink-secondary motion-reduce:transition-none disabled:cursor-not-allowed disabled:opacity-50 sm:text-xs"
                  >
                    {ASSIGNEE_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        @{opt}
                      </option>
                    ))}
                  </select>
                ) : (
                  <p className="tabular-telemetry rounded-xl border border-grid-line bg-panel-inset px-3.5 py-2.5 text-xs text-ink-secondary">
                    Asignado actual: {detail?.assignedTo ? `@${detail.assignedTo}` : 'Sin asignar'}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={busyAction || !detail}
                  className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl border border-grid-strong bg-panel-elevated px-3.5 text-xs font-semibold tracking-wide text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none disabled:opacity-50"
                >
                  <UserPlus className="h-4 w-4" aria-hidden="true" />
                  <span>{canAssignAnyone ? 'Asignar analista' : 'Autoasignarme'}</span>
                </button>
              </form>
            </div>
          </section>

          {/* IP Correlation Preview */}
          <section className="rounded-xl border border-grid-line bg-panel p-4">
            <h3 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-ink-primary uppercase">
              <Network className="h-4 w-4 text-info-ink" aria-hidden="true" />
              <span>Correlación de IP</span>
              <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-secondary normal-case">
                {alert.sourceIp}
              </span>
            </h3>

            {loading && !correlation ? (
              <p className="mt-2.5 text-xs text-ink-secondary">Correlacionando telemetría...</p>
            ) : correlation ? (
              <div className="mt-3 space-y-3">
                <div className="grid grid-cols-3 gap-2.5">
                  <div className="rounded-lg border border-grid-line bg-panel-inset p-3">
                    <span className="block text-[11px] font-medium text-ink-secondary">Riesgo</span>
                    <span className="tabular-telemetry mt-1 block text-lg font-bold text-hazard-ink">
                      {correlation.riskScore}/100
                    </span>
                  </div>
                  <div className="rounded-lg border border-grid-line bg-panel-inset p-3">
                    <span className="block text-[11px] font-medium text-ink-secondary">Eventos</span>
                    <span className="tabular-telemetry mt-1 block text-lg font-bold text-ink-primary">
                      {correlation.totalEvents}
                    </span>
                  </div>
                  <div className="rounded-lg border border-grid-line bg-panel-inset p-3">
                    <span className="block text-[11px] font-medium text-ink-secondary">Alertas</span>
                    <span className="tabular-telemetry mt-1 block text-lg font-bold text-warn-ink">
                      {correlation.totalAlerts}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2.5 text-xs text-ink-secondary sm:grid-cols-2">
                  <div className="rounded-lg border border-grid-line bg-panel-inset p-3">
                    <span className="block text-[11px] font-semibold text-ink-primary uppercase">
                      Activos objetivo
                    </span>
                    <span className="tabular-telemetry mt-1 block break-all">
                      {correlation.targetedAssets.length > 0
                        ? correlation.targetedAssets.join(', ')
                        : 'Ninguno registrado'}
                    </span>
                  </div>
                  <div className="rounded-lg border border-grid-line bg-panel-inset p-3">
                    <span className="block text-[11px] font-semibold text-ink-primary uppercase">
                      Usuarios observados
                    </span>
                    <span className="tabular-telemetry mt-1 block break-all">
                      {correlation.usernamesObserved.length > 0
                        ? correlation.usernamesObserved.join(', ')
                        : 'Ninguno'}
                    </span>
                  </div>
                </div>
              </div>
            ) : null}
          </section>

          {/* Suggested Response Playbook */}
          {detail?.playbook && (
            <section className="rounded-xl border border-grid-line bg-panel p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-ink-primary uppercase">
                  <BookOpen className="h-4 w-4 text-warn-ink" aria-hidden="true" />
                  <span>Playbook sugerido</span>
                  <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2.5 py-0.5 text-[11px] font-semibold text-ink-primary">
                    {detail.playbook.mitreTechniqueId}
                  </span>
                </h3>
                <span className="tabular-telemetry text-[11px] text-ink-muted">
                  {detail.playbook.id}
                </span>
              </div>
              <p className="mt-2.5 text-sm font-semibold text-ink-primary">{detail.playbook.title}</p>
              <p className="mt-1 text-xs leading-relaxed text-ink-secondary">{detail.playbook.summary}</p>
              <ol className="mt-3 space-y-2.5">
                {detail.playbook.steps.map((step) => (
                  <li key={step.order} className="rounded-lg border border-grid-line bg-panel-inset p-3">
                    <div className="flex flex-wrap items-center justify-between gap-1.5 text-[11px] font-semibold uppercase">
                      <span className="tabular-telemetry text-info-ink">
                        {String(step.order).padStart(2, '0')} · {step.phase}
                      </span>
                      {step.requiresApproval && (
                        <span className="rounded-full border border-warn-border bg-warn-surface px-2.5 py-0.5 text-[10px] font-semibold text-warn-ink">
                          Requiere aprobación
                        </span>
                      )}
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-ink-primary">{step.action}</p>
                    {step.commandHint && (
                      <pre className="tabular-telemetry mt-2 overflow-x-auto rounded-lg border border-grid-line bg-panel px-2.5 py-1.5 text-[11px] text-ink-secondary">
                        <code>{step.commandHint}</code>
                      </pre>
                    )}
                  </li>
                ))}
              </ol>
            </section>
          )}

          {/* Forensic Notes */}
          <section className="rounded-xl border border-grid-line bg-panel p-4">
            <h3 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-ink-primary uppercase">
              <FileText className="h-4 w-4 text-live-ink" aria-hidden="true" />
              <span>Notas forenses</span>
              <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2 py-0.5 text-[11px] font-semibold text-ink-secondary">
                {detail?.notes.length ?? 0}
              </span>
            </h3>

            <form onSubmit={(e) => void handleAddNote(e)} className="mt-3 space-y-2.5">
              <textarea
                rows={3}
                disabled={busyAction}
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Registrar hallazgo forense, IOC verificado o evidencia..."
                aria-label="Nueva nota forense"
                className="w-full rounded-xl border border-grid-strong bg-panel-inset p-3 text-base text-ink-primary placeholder:text-ink-muted transition-colors duration-150 hover:border-ink-secondary motion-reduce:transition-none disabled:cursor-not-allowed disabled:opacity-50 sm:text-xs"
              />
              <button
                type="submit"
                disabled={busyAction || !noteContent.trim() || !detail}
                className="min-h-[44px] rounded-xl border border-grid-strong bg-panel-elevated px-4 text-xs font-semibold tracking-wide text-ink-primary transition-[background-color,border-color,transform] duration-150 ease-[var(--ease-ui)] hover:border-ink-primary active:scale-[0.98] motion-reduce:transition-none motion-reduce:transform-none disabled:opacity-50"
              >
                Guardar nota forense
              </button>
            </form>

            {detail && detail.notes.length > 0 && (
              <ul className="mt-3 space-y-2.5">
                {detail.notes.map((note) => (
                  <li key={note.id} className="rounded-lg border border-grid-line bg-panel-inset p-3">
                    <div className="tabular-telemetry flex flex-wrap items-center justify-between gap-2 text-[11px] text-ink-secondary">
                      <span className="font-semibold text-ink-primary">
                        {note.author} ({note.authorRole.toUpperCase()})
                      </span>
                      <span className="text-ink-muted">{formatUtcTimestamp(note.createdAt)}</span>
                    </div>
                    <p className="mt-1.5 whitespace-pre-wrap break-words text-xs leading-relaxed text-ink-primary">
                      {note.content}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {/* Complete Chronological Timeline */}
          <section className="rounded-xl border border-grid-line bg-panel p-4">
            <h3 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-ink-primary uppercase">
              <Clock className="h-4 w-4 text-ink-secondary" aria-hidden="true" />
              <span>Línea de tiempo del incidente</span>
              <span className="tabular-telemetry rounded-full border border-grid-strong bg-panel-inset px-2 py-0.5 text-[11px] font-semibold text-ink-secondary">
                {detail?.timeline.length ?? 0}
              </span>
            </h3>

            {loading && !detail ? (
              <p className="mt-2.5 text-xs text-ink-secondary">Cargando eventos...</p>
            ) : detail && detail.timeline.length > 0 ? (
              <ol className="mt-3 space-y-2.5">
                {detail.timeline.map((entry) => (
                  <li
                    key={entry.id}
                    className="rounded-lg border border-grid-line border-l-2 border-l-info-border bg-panel-inset p-3"
                  >
                    <div className="tabular-telemetry flex flex-wrap items-center justify-between gap-2 text-[11px] text-ink-secondary">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="rounded-full border border-info-border bg-info-surface px-2 py-0.5 text-[10px] font-semibold text-info-ink uppercase">
                          {entry.kind}
                        </span>
                        <span className="font-semibold text-ink-primary">{entry.actor}</span>
                      </div>
                      <span className="text-ink-muted">{formatUtcTimestamp(entry.timestamp)}</span>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-ink-primary">{entry.summary}</p>
                    {entry.payload && (
                      <pre className="tabular-telemetry mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-grid-line bg-panel p-2.5 text-[11px] text-ink-secondary">
                        <code>{entry.payload}</code>
                      </pre>
                    )}
                  </li>
                ))}
              </ol>
            ) : (
              <div className="mt-2.5 flex items-center gap-2 text-xs text-ink-secondary">
                <AlertTriangle className="h-4 w-4" aria-hidden="true" />
                <span>Sin entradas de línea de tiempo todavía.</span>
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
};
