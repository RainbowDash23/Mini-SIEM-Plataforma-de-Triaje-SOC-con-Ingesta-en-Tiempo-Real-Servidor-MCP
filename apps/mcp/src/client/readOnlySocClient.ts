import {
  Alert,
  IncidentDetail,
  IpCorrelation,
  Playbook,
} from '@sentinelops/shared';

const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

export interface ReadOnlySocDataSource {
  listOpenAlerts(filters: {
    severity?: string;
    status?: string;
    tactic?: string;
    limit?: number;
  }): Promise<Alert[]>;
  correlateIp(ip: string): Promise<IpCorrelation>;
  getIncidentDetail(incidentId: string): Promise<IncidentDetail | null>;
  listPlaybooks(): Promise<Playbook[]>;
}

export class HttpReadOnlySocClient implements ReadOnlySocDataSource {
  private readonly baseUrl: string;
  private accessToken: string | null;
  private readonly allowDemoSession: boolean;
  private readonly timeoutMs: number;

  constructor(options: {
    baseUrl: string;
    accessToken?: string;
    allowDemoSession?: boolean;
    timeoutMs?: number;
  }) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.accessToken = options.accessToken?.trim() || null;
    this.allowDemoSession = options.allowDemoSession ?? true;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  }

  public async listOpenAlerts(filters: {
    severity?: string;
    status?: string;
    tactic?: string;
    limit?: number;
  }): Promise<Alert[]> {
    const query = new URLSearchParams({ openOnly: 'true' });
    if (filters.severity) query.set('severity', filters.severity);
    if (filters.status) query.set('status', filters.status);
    if (filters.tactic) query.set('tactic', filters.tactic);
    if (filters.limit) query.set('limit', String(filters.limit));

    const data = await this.getJson<{ alerts: Alert[] }>(`/api/v1/alerts?${query.toString()}`);
    return data.alerts;
  }

  public async correlateIp(ip: string): Promise<IpCorrelation> {
    const data = await this.getJson<{ correlation: IpCorrelation }>(
      `/api/v1/correlations/${encodeURIComponent(ip)}`,
    );
    return data.correlation;
  }

  public async getIncidentDetail(incidentId: string): Promise<IncidentDetail | null> {
    const response = await this.fetchWithAuth(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
    );

    if (response.status === 404) {
      return null;
    }
    if (!response.ok) {
      throw new Error(`SentinelOps API error ${response.status} fetching incident ${incidentId}`);
    }
    const body = (await response.json()) as { incident: IncidentDetail };
    return body.incident;
  }

  public async listPlaybooks(): Promise<Playbook[]> {
    const data = await this.getJson<{ playbooks: Playbook[] }>('/api/v1/playbooks');
    return data.playbooks;
  }

  private async getJson<T>(pathWithQuery: string): Promise<T> {
    const response = await this.fetchWithAuth(pathWithQuery);
    if (!response.ok) {
      throw new Error(`SentinelOps API GET ${pathWithQuery} failed with HTTP ${response.status}`);
    }
    return (await response.json()) as T;
  }

  private async fetchWithAuth(pathWithQuery: string, hasRetried = false): Promise<Response> {
    const token = await this.ensureToken();
    const response = await fetch(`${this.baseUrl}${pathWithQuery}`, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${token}`,
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (response.status === 401 && !hasRetried && this.allowDemoSession) {
      this.accessToken = null;
      return this.fetchWithAuth(pathWithQuery, true);
    }

    return response;
  }

  private async ensureToken(): Promise<string> {
    if (this.accessToken) {
      return this.accessToken;
    }
    if (!this.allowDemoSession) {
      throw new Error(
        'SENTINELOPS_MCP_TOKEN is required when SENTINELOPS_DEMO_MODE is false',
      );
    }

    const response = await fetch(`${this.baseUrl}/api/v1/auth/demo-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'analyst' }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!response.ok) {
      throw new Error(`Failed to obtain demo read-only token (HTTP ${response.status})`);
    }
    const body = (await response.json()) as { accessToken: string };
    this.accessToken = body.accessToken;
    return this.accessToken;
  }
}
