import type {
  Alert,
  AlertStatus,
  AuditLogEntry,
  AuthenticatedUser,
  ForensicNote,
  Incident,
  IncidentDetail,
  IpCorrelation,
  Severity,
  SimulatorScenario,
  SocMetrics,
  SocRole,
} from '@sentinelops/shared';

const API_BASE = (import.meta.env['VITE_API_URL'] as string | undefined)?.replace(/\/+$/, '') ?? '';

export class ApiRequestError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export interface SessionResponse {
  user: AuthenticatedUser;
  accessToken: string;
  expiresIn: number;
}

export interface AlertQueryFilters {
  severity?: Severity | '';
  status?: AlertStatus | '';
  tactic?: string;
  search?: string;
  limit?: number;
}

const requestJson = async <T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH';
    token?: string | null;
    body?: unknown;
    signal?: AbortSignal;
  } = {},
): Promise<T> => {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (options.token) {
    headers['Authorization'] = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal,
  });

  if (!response.ok) {
    let code = 'HTTP_ERROR';
    let message = `HTTP ${response.status}`;
    try {
      const parsed = (await response.json()) as { error?: { code?: string; message?: string } };
      if (parsed.error?.code) code = parsed.error.code;
      if (parsed.error?.message) message = parsed.error.message;
    } catch {
      // Keep default status message
    }
    throw new ApiRequestError(response.status, code, message);
  }

  return (await response.json()) as T;
};

export const socApiClient = {
  createDemoSession(role: SocRole, signal?: AbortSignal): Promise<SessionResponse> {
    return requestJson<SessionResponse>('/api/v1/auth/demo-session', {
      method: 'POST',
      body: { role },
      signal,
    });
  },

  requestStreamTicket(token: string): Promise<{ ticket: string; expiresInSeconds: number }> {
    return requestJson<{ ticket: string; expiresInSeconds: number }>('/api/v1/stream/ticket', {
      method: 'POST',
      token,
    });
  },

  buildStreamUrl(ticket: string): string {
    return `${API_BASE}/api/v1/stream?ticket=${encodeURIComponent(ticket)}`;
  },

  listAlerts(token: string, filters: AlertQueryFilters, signal?: AbortSignal): Promise<{ count: number; alerts: Alert[] }> {
    const params = new URLSearchParams();
    if (filters.severity) params.set('severity', filters.severity);
    if (filters.status) params.set('status', filters.status);
    if (filters.tactic?.trim()) params.set('tactic', filters.tactic.trim());
    if (filters.search?.trim()) params.set('search', filters.search.trim());
    if (filters.limit) params.set('limit', String(filters.limit));
    const qs = params.toString();
    return requestJson<{ count: number; alerts: Alert[] }>(
      `/api/v1/alerts${qs ? `?${qs}` : ''}`,
      { token, signal },
    );
  },

  getMetrics(token: string, signal?: AbortSignal): Promise<{ metrics: SocMetrics }> {
    return requestJson<{ metrics: SocMetrics }>('/api/v1/metrics', { token, signal });
  },

  getIncidentDetail(token: string, incidentId: string, signal?: AbortSignal): Promise<{ incident: IncidentDetail }> {
    return requestJson<{ incident: IncidentDetail }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
      { token, signal },
    );
  },

  correlateIp(token: string, ip: string, signal?: AbortSignal): Promise<{ correlation: IpCorrelation }> {
    return requestJson<{ correlation: IpCorrelation }>(
      `/api/v1/correlations/${encodeURIComponent(ip)}`,
      { token, signal },
    );
  },

  updateAlertStatus(
    token: string,
    alertId: string,
    status: AlertStatus,
    reason?: string,
  ): Promise<{ alert: Alert; incident: Incident }> {
    return requestJson<{ alert: Alert; incident: Incident }>(
      `/api/v1/alerts/${encodeURIComponent(alertId)}/status`,
      {
        method: 'PATCH',
        token,
        body: { status, ...(reason?.trim() ? { reason: reason.trim() } : {}) },
      },
    );
  },

  assignIncident(token: string, incidentId: string, assignedTo: string): Promise<{ incident: Incident }> {
    return requestJson<{ incident: Incident }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/assign`,
      {
        method: 'PATCH',
        token,
        body: { assignedTo },
      },
    );
  },

  addForensicNote(token: string, incidentId: string, content: string): Promise<{ note: ForensicNote }> {
    return requestJson<{ note: ForensicNote }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/notes`,
      {
        method: 'POST',
        token,
        body: { content },
      },
    );
  },

  triggerSimulator(
    token: string,
    scenario: SimulatorScenario,
  ): Promise<{ scenario: SimulatorScenario; sourceIp: string; ingestedCount: number; alertsCreated: Alert[] }> {
    return requestJson('/api/v1/simulator/trigger', {
      method: 'POST',
      token,
      body: { scenario },
    });
  },

  listAuditLogs(token: string, signal?: AbortSignal): Promise<{ count: number; entries: AuditLogEntry[] }> {
    return requestJson<{ count: number; entries: AuditLogEntry[] }>('/api/v1/audit', {
      token,
      signal,
    });
  },
};
