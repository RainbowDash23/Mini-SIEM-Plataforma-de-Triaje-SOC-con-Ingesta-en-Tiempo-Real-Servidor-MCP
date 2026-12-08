import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  Clock,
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
import {
  formatUtcTimestamp,
  SEVERITY_BADGE_CLASSES,
  SEVERITY_LABELS,
  STATUS_BADGE_CLASSES,
  STATUS_LABELS,
} from '../../../shared/utils/formatters';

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

const isAbortError = (err: unknown): boolean =>
  (err instanceof DOMException && err.name === 'AbortError') ||
  (typeof err === 'object' &&
    err !== null &&
    'name' in err &&
    (err as { name?: unknown }).name === 'AbortError');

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

  const loadIncidentData = useCallback(
    async (signal?: AbortSignal) => {
      if (!incidentId || !sourceIp || !token) return;
      setLoading(true);
      setError(null);
      try {
        const [incidentRes, correlationRes] = await Promise.all([
          socApiClient.getIncidentDetail(token, incidentId, signal),
          socApiClient.correlateIp(token, sourceIp, signal),
        ]);
        if (signal?.aborted) return;
        setDetail(incidentRes.incident);
        setCorrelation(correlationRes.correlation);
        setAssignee(incidentRes.incident.assignedTo ?? fallbackUsernameRef.current);
      } catch (err) {
        if (isAbortError(err) || signal?.aborted) return;
        setError(err instanceof Error ? err.message : 'Error cargando detalle del incidente');
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [incidentId, sourceIp, token],
  );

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
      setDetail(null);
      setCorrelation(null);
      return;
    }
    const controller = new AbortController();
    void loadIncidentData(controller.signal);
    return () => {
      controller.abort();
    };
  }, [incidentId, sourceIp, token, loadIncidentData]);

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
    if (!token) return;
    setBusyAction(true);
    setActionError(null);
    try {
      await socApiClient.updateAlertStatus(token, alert.id, nextStatus, transitionReason);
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
    if (TERMINAL_ALERT_STATUSES.includes(nextStatus)) {
      setPendingTerminalStatus(nextStatus);
      return;
    }
    setPendingTerminalStatus(null);
    void executeStatusTransition(nextStatus);
  };

  const handleAssignSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !detail) return;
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
    if (!token || !detail || !noteContent.trim()) return;
    setBusyAction(true);
    setActionError(null);
    try {
      await socApiClient.addForensicNote(token, detail.id, noteContent.trim());
      setNoteContent('');
      await loadIncidentData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'No se pudo guardar la nota forense');
    } finally {
      setBusyAction(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-[#000000]/75"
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
        className="flex h-full w-full max-w-2xl flex-col border-l-2 border-grid-strong bg-[#0B0D10] text-[#F1F3F5] focus:outline-none"
      >
        {/* Drawer Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[#2B313A] bg-[#13161B] px-4 py-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className={`tabular-telemetry border px-2 py-0.5 text-[11px] font-bold uppercase ${SEVERITY_BADGE_CLASSES[alert.severity]}`}
              >
                {SEVERITY_LABELS[alert.severity]}
              </span>
              <span
                className={`tabular-telemetry border px-2 py-0.5 text-[11px] font-bold uppercase ${STATUS_BADGE_CLASSES[currentStatus]}`}
              >
                {STATUS_LABELS[currentStatus]}
              </span>
              <span className="tabular-telemetry border border-grid-strong bg-[#0B0D10] px-2 py-0.5 text-[11px] font-bold text-[#F1F3F5]">
                {alert.mitre.techniqueId} // {alert.mitre.tactic}
              </span>
            </div>
            <h2 className="mt-2 text-base font-extrabold text-[#F1F3F5] sm:text-lg">
              {alert.ruleTitle}
            </h2>
            <p className="tabular-telemetry mt-1 text-xs text-[#ADB7C4]">
              INCIDENT: {alert.incidentId.slice(0, 8)} // SRC: {alert.sourceIp}
              {alert.targetIp ? ` -> DST: ${alert.targetIp}` : ''}
            </p>
          </div>

          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Cerrar panel de incidente"
            className="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center border border-grid-strong bg-[#1A1F26] text-[#F1F3F5] hover:border-[#F1F3F5]"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-5 overflow-y-auto px-4 py-4">
          {error && (
            <div role="alert" className="border border-[#E61919] bg-[#2E0B0E] p-3 text-sm text-[#FF8585]">
              {error}
            </div>
          )}

          {actionError && (
            <div role="alert" className="border border-[#E61919] bg-[#2E0B0E] p-3 text-xs text-[#FF8585]">
              {actionError}
            </div>
          )}

          {/* Raw Payload Sample — Strictly Plain Text (XSS/SQLi safe) */}
          <section className="border border-[#2B313A] bg-[#13161B] p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="tabular-telemetry flex items-center gap-2 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase">
                <Shield className="h-4 w-4 text-[#FF8585]" aria-hidden="true" />
                <span>PAYLOAD FORENSE (TEXTO PLANO ESCAPADO)</span>
              </h3>
              <span className="tabular-telemetry text-[11px] text-[#ADB7C4]">
                SIN EJECUCIÓN HTML
              </span>
            </div>
            <pre
              data-testid="forensic-payload-sample"
              className="tabular-telemetry mt-2.5 overflow-x-auto whitespace-pre-wrap break-all border border-[#2B313A] bg-[#0B0D10] p-3 text-xs leading-relaxed text-[#F1F3F5]"
            >
              <code>{alert.rawPayloadSample}</code>
            </pre>
          </section>

          {/* SOC Status Transition & Assignment */}
          <section className="grid grid-cols-1 gap-4 border border-[#2B313A] bg-[#13161B] p-3.5 sm:grid-cols-2">
            <div>
              <h3 className="tabular-telemetry text-xs font-bold tracking-wider text-[#ADB7C4] uppercase">
                [ FLUJO DE ESTADO SOC ]
              </h3>
              {nextStatuses.length === 0 ? (
                <p className="tabular-telemetry mt-2 text-xs text-[#ADB7C4]">
                  Estado terminal ({STATUS_LABELS[currentStatus]}). Sin transiciones pendientes.
                </p>
              ) : (
                <div className="mt-2.5 space-y-2">
                  <input
                    type="text"
                    value={transitionReason}
                    onChange={(e) => setTransitionReason(e.target.value)}
                    placeholder="Motivo de transición (opcional)..."
                    aria-label="Motivo de transición de estado"
                    className="tabular-telemetry min-h-[44px] w-full border border-grid-strong bg-[#0B0D10] px-3 text-base text-[#F1F3F5] placeholder-[#8B96A6] sm:text-xs"
                  />
                  <div className="flex flex-wrap gap-2">
                    {nextStatuses.map((status) => (
                      <button
                        key={status}
                        type="button"
                        disabled={busyAction}
                        onClick={() => handleStatusButtonClick(status)}
                        className="tabular-telemetry min-h-[44px] border border-[#F1F3F5] bg-[#1A1F26] px-3 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase hover:bg-[#F1F3F5] hover:text-[#0B0D10] disabled:opacity-50"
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
                      className="border border-[#B89614] bg-[#272006] p-2.5 text-xs text-[#F4D35E]"
                    >
                      <p className="tabular-telemetry font-semibold">
                        Confirmar cierre irreversible a {STATUS_LABELS[pendingTerminalStatus]}. Este estado es terminal.
                      </p>
                      <div className="mt-2 flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={() => {
                            void executeStatusTransition(pendingTerminalStatus);
                          }}
                          className="tabular-telemetry min-h-[44px] border border-[#E61919] bg-[#B91C1C] px-3 text-xs font-bold tracking-wider text-white uppercase hover:bg-[#991B1B] disabled:opacity-50"
                        >
                          Confirmar {STATUS_LABELS[pendingTerminalStatus]}
                        </button>
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={() => setPendingTerminalStatus(null)}
                          className="tabular-telemetry min-h-[44px] border border-grid-strong bg-[#0B0D10] px-3 text-xs font-semibold text-[#F1F3F5] uppercase hover:border-[#F1F3F5]"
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
              <h3 className="tabular-telemetry text-xs font-bold tracking-wider text-[#ADB7C4] uppercase">
                [ ASIGNACIÓN DE ANALISTA ]
              </h3>
              <form onSubmit={(e) => void handleAssignSubmit(e)} className="mt-2.5 space-y-2">
                {canAssignAnyone ? (
                  <select
                    aria-label="Seleccionar analista asignado"
                    value={assignee}
                    onChange={(e) => setAssignee(e.target.value)}
                    className="tabular-telemetry min-h-[44px] w-full border border-grid-strong bg-[#0B0D10] px-3 text-base text-[#F1F3F5] sm:text-xs"
                  >
                    {ASSIGNEE_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        @{opt}
                      </option>
                    ))}
                  </select>
                ) : (
                  <p className="tabular-telemetry border border-[#2B313A] bg-[#0B0D10] px-3 py-2.5 text-xs text-[#ADB7C4]">
                    Asignado actual: {detail?.assignedTo ? `@${detail.assignedTo}` : 'Sin asignar'}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={busyAction || !detail}
                  className="tabular-telemetry inline-flex min-h-[44px] w-full items-center justify-center gap-2 border border-grid-strong bg-[#1A1F26] px-3 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase hover:border-[#F1F3F5] disabled:opacity-50"
                >
                  <UserPlus className="h-4 w-4" aria-hidden="true" />
                  <span>{canAssignAnyone ? 'Asignar analista' : 'Autoasignarme'}</span>
                </button>
              </form>
            </div>
          </section>

          {/* IP Correlation Preview */}
          <section className="border border-[#2B313A] bg-[#13161B] p-3.5">
            <h3 className="tabular-telemetry flex items-center gap-2 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase">
              <Network className="h-4 w-4 text-[#7AD3F0]" aria-hidden="true" />
              <span>CORRELACIÓN DE IP // {alert.sourceIp}</span>
            </h3>

            {loading && !correlation ? (
              <p className="tabular-telemetry mt-2 text-xs text-[#ADB7C4]">Correlacionando telemetría...</p>
            ) : correlation ? (
              <div className="mt-3 space-y-3">
                <div className="grid grid-cols-3 gap-2">
                  <div className="border border-[#2B313A] bg-[#0B0D10] p-2.5">
                    <span className="tabular-telemetry block text-[11px] text-[#ADB7C4]">RIESGO</span>
                    <span className="tabular-telemetry text-lg font-extrabold text-[#FF8585]">
                      {correlation.riskScore}/100
                    </span>
                  </div>
                  <div className="border border-[#2B313A] bg-[#0B0D10] p-2.5">
                    <span className="tabular-telemetry block text-[11px] text-[#ADB7C4]">EVENTOS</span>
                    <span className="tabular-telemetry text-lg font-extrabold text-[#F1F3F5]">
                      {correlation.totalEvents}
                    </span>
                  </div>
                  <div className="border border-[#2B313A] bg-[#0B0D10] p-2.5">
                    <span className="tabular-telemetry block text-[11px] text-[#ADB7C4]">ALERTAS</span>
                    <span className="tabular-telemetry text-lg font-extrabold text-[#F4D35E]">
                      {correlation.totalAlerts}
                    </span>
                  </div>
                </div>

                <div className="tabular-telemetry grid grid-cols-1 gap-2 text-xs text-[#ADB7C4] sm:grid-cols-2">
                  <div className="border border-[#2B313A] bg-[#0B0D10] p-2.5">
                    <span className="block text-[11px] font-bold text-[#F1F3F5]">ACTIVOS OBJETIVO</span>
                    <span className="mt-1 block break-all">
                      {correlation.targetedAssets.length > 0
                        ? correlation.targetedAssets.join(', ')
                        : 'Ninguno registrado'}
                    </span>
                  </div>
                  <div className="border border-[#2B313A] bg-[#0B0D10] p-2.5">
                    <span className="block text-[11px] font-bold text-[#F1F3F5]">USUARIOS OBSERVADOS</span>
                    <span className="mt-1 block break-all">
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
            <section className="border border-[#2B313A] bg-[#13161B] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="tabular-telemetry flex items-center gap-2 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase">
                  <BookOpen className="h-4 w-4 text-[#F4D35E]" aria-hidden="true" />
                  <span>PLAYBOOK SUGERIDO // {detail.playbook.mitreTechniqueId}</span>
                </h3>
                <span className="tabular-telemetry text-[11px] text-[#ADB7C4]">
                  {detail.playbook.id}
                </span>
              </div>
              <p className="mt-2 text-sm font-bold text-[#F1F3F5]">{detail.playbook.title}</p>
              <p className="mt-1 text-xs text-[#ADB7C4]">{detail.playbook.summary}</p>
              <ol className="mt-3 space-y-2">
                {detail.playbook.steps.map((step) => (
                  <li key={step.order} className="border border-[#2B313A] bg-[#0B0D10] p-2.5">
                    <div className="tabular-telemetry flex flex-wrap items-center justify-between gap-1 text-[11px] font-bold uppercase">
                      <span className="text-[#7AD3F0]">
                        {String(step.order).padStart(2, '0')} // {step.phase}
                      </span>
                      {step.requiresApproval && (
                        <span className="border border-[#B89614] bg-[#272006] px-1.5 py-0.5 text-[#F4D35E]">
                          REQUIERE APROBACIÓN
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-xs text-[#F1F3F5]">{step.action}</p>
                    {step.commandHint && (
                      <pre className="tabular-telemetry mt-1.5 overflow-x-auto border border-[#2B313A] bg-[#13161B] px-2 py-1 text-[11px] text-[#ADB7C4]">
                        <code>{step.commandHint}</code>
                      </pre>
                    )}
                  </li>
                ))}
              </ol>
            </section>
          )}

          {/* Forensic Notes */}
          <section className="border border-[#2B313A] bg-[#13161B] p-3.5">
            <h3 className="tabular-telemetry flex items-center gap-2 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase">
              <FileText className="h-4 w-4 text-[#6DF562]" aria-hidden="true" />
              <span>NOTAS FORENSES ({detail?.notes.length ?? 0})</span>
            </h3>

            <form onSubmit={(e) => void handleAddNote(e)} className="mt-2.5 space-y-2">
              <textarea
                rows={3}
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Registrar hallazgo forense, IOC verificado o evidencia..."
                aria-label="Nueva nota forense"
                className="w-full border border-grid-strong bg-[#0B0D10] p-2.5 text-base text-[#F1F3F5] placeholder-[#8B96A6] sm:text-xs"
              />
              <button
                type="submit"
                disabled={busyAction || !noteContent.trim() || !detail}
                className="tabular-telemetry min-h-[44px] border border-grid-strong bg-[#1A1F26] px-4 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase hover:border-[#F1F3F5] disabled:opacity-50"
              >
                Guardar nota forense
              </button>
            </form>

            {detail && detail.notes.length > 0 && (
              <ul className="mt-3 space-y-2">
                {detail.notes.map((note) => (
                  <li key={note.id} className="border border-[#2B313A] bg-[#0B0D10] p-2.5">
                    <div className="tabular-telemetry flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#ADB7C4]">
                      <span className="font-bold text-[#F1F3F5]">
                        {note.author} [{note.authorRole.toUpperCase()}]
                      </span>
                      <span>{formatUtcTimestamp(note.createdAt)}</span>
                    </div>
                    <p className="mt-1 whitespace-pre-wrap break-words text-xs text-[#F1F3F5]">
                      {note.content}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {/* Complete Chronological Timeline */}
          <section className="border border-[#2B313A] bg-[#13161B] p-3.5">
            <h3 className="tabular-telemetry flex items-center gap-2 text-xs font-bold tracking-wider text-[#F1F3F5] uppercase">
              <Clock className="h-4 w-4 text-[#ADB7C4]" aria-hidden="true" />
              <span>LÍNEA DE TIEMPO DEL INCIDENTE ({detail?.timeline.length ?? 0})</span>
            </h3>

            {loading && !detail ? (
              <p className="tabular-telemetry mt-2 text-xs text-[#ADB7C4]">Cargando eventos...</p>
            ) : detail && detail.timeline.length > 0 ? (
              <ol className="mt-3 space-y-2">
                {detail.timeline.map((entry) => (
                  <li key={entry.id} className="border-l-2 border-grid-strong bg-[#0B0D10] p-2.5">
                    <div className="tabular-telemetry flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#ADB7C4]">
                      <span className="font-bold text-[#7AD3F0] uppercase">
                        [{entry.kind}] {entry.actor}
                      </span>
                      <span>{formatUtcTimestamp(entry.timestamp)}</span>
                    </div>
                    <p className="mt-1 text-xs text-[#F1F3F5]">{entry.summary}</p>
                    {entry.payload && (
                      <pre className="tabular-telemetry mt-1.5 overflow-x-auto whitespace-pre-wrap break-all border border-[#2B313A] bg-[#13161B] p-2 text-[11px] text-[#ADB7C4]">
                        <code>{entry.payload}</code>
                      </pre>
                    )}
                  </li>
                ))}
              </ol>
            ) : (
              <div className="mt-2 flex items-center gap-2 text-xs text-[#ADB7C4]">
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
