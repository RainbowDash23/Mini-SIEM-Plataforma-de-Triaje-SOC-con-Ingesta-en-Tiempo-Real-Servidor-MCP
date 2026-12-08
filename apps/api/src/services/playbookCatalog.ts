import { Playbook } from '@sentinelops/shared';

const PLAYBOOKS: readonly Playbook[] = [
  {
    id: 'pb-ssh-brute-force',
    title: 'SSH Brute Force Containment & Hardening',
    mitreTechniqueId: 'T1110',
    severity: 'high',
    summary:
      'Validate whether any SSH login succeeded from the offending IP, isolate the source at perimeter firewall, and rotate potentially targeted credentials.',
    steps: [
      {
        order: 1,
        phase: 'triage',
        action: 'Verify if any ssh_auth_success events occurred for the same source IP or targeted usernames.',
        commandHint: 'grep "<source_ip>" /var/log/auth.log | grep -i "Accepted"',
        requiresApproval: false,
      },
      {
        order: 2,
        phase: 'containment',
        action: 'Apply temporary perimeter block (iptables / nftables / WAF ACL) for the source IP.',
        commandHint: 'nft add element inet filter soc_blocklist { <source_ip> timeout 24h }',
        requiresApproval: true,
      },
      {
        order: 3,
        phase: 'eradication',
        action: 'Enforce key-only SSH authentication and disable password login on exposed bastion hosts.',
        commandHint: 'sshd -T | grep -E "passwordauthentication|permitrootlogin"',
        requiresApproval: true,
      },
      {
        order: 4,
        phase: 'recovery',
        action: 'Monitor targeted accounts for anomalous post-auth sessions for 72 hours.',
        requiresApproval: false,
      },
    ],
  },
  {
    id: 'pb-port-scan',
    title: 'Network Port Scan & Reconnaissance Response',
    mitreTechniqueId: 'T1046',
    severity: 'medium',
    summary:
      'Correlate scanned ports against exposed production services, verify firewall drop efficacy, and watchlist the reconnaissance source.',
    steps: [
      {
        order: 1,
        phase: 'triage',
        action: 'Cross-check targeted ports against asset inventory to identify unintended exposed services.',
        requiresApproval: false,
      },
      {
        order: 2,
        phase: 'containment',
        action: 'Rate-limit or block source IP at edge firewall if scanning continues beyond threshold.',
        commandHint: 'fwctl block-ip <source_ip> --ttl 12h --reason T1046-port-scan',
        requiresApproval: true,
      },
      {
        order: 3,
        phase: 'recovery',
        action: 'Correlate source IP with subsequent HTTP/SSH exploitation attempts in the last 24h.',
        requiresApproval: false,
      },
    ],
  },
  {
    id: 'pb-http-auth-spike',
    title: 'HTTP Password Spraying & Auth Spike Response',
    mitreTechniqueId: 'T1110.003',
    severity: 'high',
    summary:
      'Throttle abusive HTTP authentication traffic, check for compromised accounts with sudden 200 OK transitions, and enforce MFA/lockout policies.',
    steps: [
      {
        order: 1,
        phase: 'triage',
        action: 'Inspect targeted endpoints and user agents to distinguish credential stuffing from misconfigured clients.',
        requiresApproval: false,
      },
      {
        order: 2,
        phase: 'containment',
        action: 'Enable strict WAF rate-limiting or IP challenge on authentication routes.',
        commandHint: 'wafctl rule enable auth-rate-limit --source <source_ip>',
        requiresApproval: true,
      },
      {
        order: 3,
        phase: 'eradication',
        action: 'Revoke active sessions and force password reset for any user with successful login from the offending IP.',
        requiresApproval: true,
      },
      {
        order: 4,
        phase: 'lessons_learned',
        action: 'Verify credential-stuffing alerts and adaptive throttling thresholds.',
        requiresApproval: false,
      },
    ],
  },
  {
    id: 'pb-sqli-xss-probe',
    title: 'Web Exploit Probe (SQLi / XSS) Incident Playbook',
    mitreTechniqueId: 'T1190',
    severity: 'critical',
    summary:
      'Preserve raw HTTP payloads as evidence, verify whether the application returned data or 5xx errors, block source IP, and patch injection sinks.',
    steps: [
      {
        order: 1,
        phase: 'triage',
        action: 'Inspect HTTP response status codes, response sizes, and DB error logs to assess exploitation success.',
        requiresApproval: false,
      },
      {
        order: 2,
        phase: 'containment',
        action: 'Block attacking IP at reverse proxy/WAF and verify CSP + parameterized query enforcement.',
        commandHint: 'wafctl block-ip <source_ip> --rule owasp-sqli-xss',
        requiresApproval: true,
      },
      {
        order: 3,
        phase: 'eradication',
        action: 'Audit affected endpoint code for dynamic SQL concatenation or unsafe HTML rendering.',
        requiresApproval: true,
      },
      {
        order: 4,
        phase: 'recovery',
        action: 'Rotate database credentials if SQLi exfiltration cannot be ruled out and re-run regression tests.',
        requiresApproval: true,
      },
    ],
  },
  {
    id: 'pb-privileged-account',
    title: 'Privileged Account Compromise / Escalation Playbook',
    mitreTechniqueId: 'T1078',
    severity: 'critical',
    summary:
      'Immediately verify authorization with account owner, preserve volatile forensic evidence, revoke sessions/tokens, and audit privilege changes.',
    steps: [
      {
        order: 1,
        phase: 'triage',
        action: 'Confirm with the privileged account owner via out-of-band channel whether the activity was scheduled.',
        requiresApproval: false,
      },
      {
        order: 2,
        phase: 'containment',
        action: 'Revoke active JWT/SSH/IAM sessions and temporarily suspend or isolate the affected host/account.',
        commandHint: 'iamctl revoke-sessions --user <username> --force',
        requiresApproval: true,
      },
      {
        order: 3,
        phase: 'eradication',
        action: 'Inspect sudoers, authorized_keys, cron jobs, and IAM policy diffs for persistence mechanisms.',
        requiresApproval: true,
      },
      {
        order: 4,
        phase: 'recovery',
        action: 'Rotate credentials and SSH keys, restore clean configuration, and record chain-of-custody report.',
        requiresApproval: true,
      },
    ],
  },
  {
    id: 'pb-generic-triage',
    title: 'Standard SOC Alert Triage Playbook',
    mitreTechniqueId: 'T1000',
    severity: 'medium',
    summary:
      'General-purpose incident response procedure when no technique-specific playbook is bound.',
    steps: [
      {
        order: 1,
        phase: 'triage',
        action: 'Correlate source IP and affected host activity across all telemetry sources.',
        requiresApproval: false,
      },
      {
        order: 2,
        phase: 'containment',
        action: 'Escalate to SOC Lead if malicious intent is confirmed and apply host/network containment.',
        requiresApproval: true,
      },
      {
        order: 3,
        phase: 'lessons_learned',
        action: 'Document forensic notes and close alert as resolved or false_positive with rationale.',
        requiresApproval: false,
      },
    ],
  },
];

export class PlaybookCatalog {
  private readonly byId = new Map<string, Playbook>();
  private readonly byTechnique = new Map<string, Playbook>();

  constructor() {
    for (const playbook of PLAYBOOKS) {
      this.byId.set(playbook.id, playbook);
      this.byTechnique.set(playbook.mitreTechniqueId.toUpperCase(), playbook);
    }
  }

  public listAll(): Playbook[] {
    return PLAYBOOKS.map((pb) => structuredClone(pb));
  }

  public getById(id: string): Playbook {
    const found = this.byId.get(id) ?? this.byId.get('pb-generic-triage')!;
    return structuredClone(found);
  }

  public getByTechniqueId(techniqueId: string): { playbook: Playbook; exact: boolean } {
    const normalized = techniqueId.trim().toUpperCase();
    const direct = this.byTechnique.get(normalized);
    if (direct) {
      return { playbook: structuredClone(direct), exact: true };
    }
    const baseTechnique = normalized.split('.')[0] ?? normalized;
    const parent = this.byTechnique.get(baseTechnique);
    if (parent) {
      return { playbook: structuredClone(parent), exact: true };
    }
    return { playbook: this.getById('pb-generic-triage'), exact: false };
  }
}
