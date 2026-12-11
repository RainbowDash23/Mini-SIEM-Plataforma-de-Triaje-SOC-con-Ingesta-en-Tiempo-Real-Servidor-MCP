import { NormalizedEventInput, SimulatorScenario } from '@sentinelops/shared';

const RESERVED_SEED_IPS = new Set<string>([
  '185.220.101.44',
  '192.0.2.77',
  '198.51.100.62',
  '91.240.118.19',
]);

const SYNTHETIC_OCTET_MIN = 10;
const SYNTHETIC_OCTET_MAX = 240;

const makeSyntheticIp = (prefix: string): string => {
  const candidates: string[] = [];
  for (let octet = SYNTHETIC_OCTET_MIN; octet <= SYNTHETIC_OCTET_MAX; octet += 1) {
    const ip = `${prefix}.${octet}`;
    if (!RESERVED_SEED_IPS.has(ip)) {
      candidates.push(ip);
    }
  }
  const index = Math.floor(Math.random() * candidates.length);
  return candidates[index]!;
};

export const buildSimulatedScenarioEvents = (
  scenario: SimulatorScenario,
  customSourceIp?: string,
): { sourceIp: string; events: NormalizedEventInput[] } => {
  const now = Date.now();

  switch (scenario) {
    case 'ssh_brute_force': {
      const sourceIp = customSourceIp ?? makeSyntheticIp('185.220.101');
      const users = ['root', 'admin', 'ubuntu', 'deploy', 'postgres', 'root'];
      const events: NormalizedEventInput[] = users.map((username, idx) => ({
        occurredAt: new Date(now - (users.length - idx) * 2000).toISOString(),
        source: 'ssh',
        eventType: 'ssh_auth_failed',
        severityHint: 'high',
        sourceIp,
        targetIp: '10.20.0.14',
        sourcePort: 44100 + idx,
        targetPort: 22,
        protocol: 'TCP',
        username,
        action: 'deny',
        rawPayload: `sshd[1482${idx}]: Failed password for ${username} from ${sourceIp} port ${44100 + idx} ssh2`,
      }));
      return { sourceIp, events };
    }

    case 'port_scan': {
      const sourceIp = customSourceIp ?? makeSyntheticIp('198.51.100');
      const ports = [21, 22, 23, 80, 443, 445, 3389, 5432];
      const events: NormalizedEventInput[] = ports.map((targetPort, idx) => ({
        occurredAt: new Date(now - (ports.length - idx) * 1200).toISOString(),
        source: 'network_firewall',
        eventType: 'firewall_syn_probe',
        severityHint: 'medium',
        sourceIp,
        targetIp: '10.20.1.50',
        sourcePort: 51000 + idx,
        targetPort,
        protocol: 'TCP',
        action: 'drop',
        rawPayload: `FW-EDGE DROP IN=eth0 SRC=${sourceIp} DST=10.20.1.50 PROTO=TCP SPT=${51000 + idx} DPT=${targetPort} SYN`,
      }));
      return { sourceIp, events };
    }

    case 'http_auth_spike': {
      const sourceIp = customSourceIp ?? makeSyntheticIp('203.0.113');
      const usernames = ['finance', 'hr_admin', 'devops', 'support', 'billing', 'ops', 'cfo'];
      const events: NormalizedEventInput[] = usernames.map((username, idx) => ({
        occurredAt: new Date(now - (usernames.length - idx) * 1500).toISOString(),
        source: 'http_nginx',
        eventType: 'http_auth_failure',
        severityHint: 'high',
        sourceIp,
        targetIp: '10.20.2.8',
        targetPort: 443,
        protocol: 'HTTPS',
        username,
        httpMethod: 'POST',
        httpPath: '/api/auth/login',
        httpStatus: idx % 2 === 0 ? 401 : 403,
        userAgent: 'python-requests/2.32.3',
        action: 'deny',
        rawPayload: `${sourceIp} - ${username} "POST /api/auth/login HTTP/1.1" ${idx % 2 === 0 ? 401 : 403} 142 "-" "python-requests/2.32.3"`,
      }));
      return { sourceIp, events };
    }

    case 'sqli_xss_probe': {
      const sourceIp = customSourceIp ?? makeSyntheticIp('192.0.2');
      const events: NormalizedEventInput[] = [
        {
          occurredAt: new Date(now - 2000).toISOString(),
          source: 'http_nginx',
          eventType: 'http_waf_alert',
          severityHint: 'critical',
          sourceIp,
          targetIp: '10.20.2.15',
          targetPort: 443,
          protocol: 'HTTPS',
          httpMethod: 'GET',
          httpPath: `/api/search?q=' OR 1=1 UNION SELECT username,password FROM users--&x=<script>alert('sentinelops-xss-test')</script>`,
          httpStatus: 403,
          userAgent: 'sqlmap/1.8.4',
          action: 'blocked',
          rawPayload: `${sourceIp} "GET /api/search?q=' OR 1=1 UNION SELECT username,password FROM users--&x=<script>alert('sentinelops-xss-test')</script> HTTP/1.1" 403 512`,
        },
      ];
      return { sourceIp, events };
    }

    case 'privileged_account_anomaly': {
      const sourceIp = customSourceIp ?? makeSyntheticIp('91.240.118');
      const events: NormalizedEventInput[] = [
        {
          occurredAt: new Date(now - 1000).toISOString(),
          source: 'auth',
          eventType: 'sudo_escalation_anomaly',
          severityHint: 'critical',
          sourceIp,
          targetIp: '10.20.0.5',
          username: 'svc-backup',
          action: 'allow_flagged',
          rawPayload: `pam_unix(sudo:session): unusual sudo escalation by svc-backup from ${sourceIp} executing /bin/cat /etc/shadow`,
          metadata: { geoAnomaly: true, host: 'prod-db-01' },
        },
      ];
      return { sourceIp, events };
    }
  }
};
