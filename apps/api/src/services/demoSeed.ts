import crypto from 'node:crypto';
import { ISocRepository } from '../repositories/socRepository.js';
import { SocService } from './socService.js';
import { buildSimulatedScenarioEvents } from '../simulator/attackSimulator.js';

export const seedDemoDataIfEmpty = async (
  repository: ISocRepository,
  socService: SocService,
): Promise<void> => {
  const existing = await repository.listAlerts({ limit: 1 });
  if (existing.length > 0) {
    return;
  }

  // 1. Seed a realistic resolved SSH Brute Force incident (provides real historical MTTA/MTTR)
  const now = Date.now();
  const createdHistorical = new Date(now - 42 * 60_000).toISOString();
  const triagedHistorical = new Date(now - 37 * 60_000).toISOString();
  const containedHistorical = new Date(now - 24 * 60_000).toISOString();
  const resolvedHistorical = new Date(now - 16 * 60_000).toISOString();
  const historicalIncidentId = crypto.randomUUID();
  const historicalAlertId = crypto.randomUUID();
  const historicalEventId = crypto.randomUUID();

  await repository.insertEvents([
    {
      id: historicalEventId,
      occurredAt: createdHistorical,
      ingestedAt: createdHistorical,
      source: 'ssh',
      eventType: 'ssh_auth_failed',
      severityHint: 'high',
      sourceIp: '185.220.101.44',
      targetIp: '10.20.0.14',
      targetPort: 22,
      protocol: 'TCP',
      username: 'root',
      action: 'deny',
      rawPayload:
        'sshd[9910]: Failed password for root from 185.220.101.44 port 55210 ssh2 (burst x14)',
    },
  ]);

  await repository.createIncident({
    id: historicalIncidentId,
    title: '[T1110] SSH Brute Force Authentication Burst — 185.220.101.44',
    severity: 'high',
    status: 'resolved',
    mitre: {
      tactic: 'Credential Access',
      techniqueId: 'T1110',
      techniqueName: 'Brute Force',
    },
    primarySourceIp: '185.220.101.44',
    affectedTargets: ['10.20.0.14'],
    assignedTo: 'lead',
    createdAt: createdHistorical,
    updatedAt: resolvedHistorical,
    firstTriagedAt: triagedHistorical,
    containedAt: containedHistorical,
    resolvedAt: resolvedHistorical,
    alertIds: [historicalAlertId],
    playbookId: 'pb-ssh-brute-force',
  });

  await repository.createAlert({
    id: historicalAlertId,
    incidentId: historicalIncidentId,
    ruleId: 'sigma-ssh-brute-force',
    ruleTitle: 'SSH Brute Force Authentication Burst',
    severity: 'high',
    status: 'resolved',
    mitre: {
      tactic: 'Credential Access',
      techniqueId: 'T1110',
      techniqueName: 'Brute Force',
    },
    sourceIp: '185.220.101.44',
    targetIp: '10.20.0.14',
    username: 'root',
    eventCount: 14,
    firstSeenAt: createdHistorical,
    lastSeenAt: triagedHistorical,
    createdAt: createdHistorical,
    firstTriagedAt: triagedHistorical,
    containedAt: containedHistorical,
    resolvedAt: resolvedHistorical,
    assignedTo: 'lead',
    summary: 'SSH Brute Force Authentication Burst from 185.220.101.44 (14 correlated events)',
    sampleEventIds: [historicalEventId],
    rawPayloadSample:
      'sshd[9910]: Failed password for root from 185.220.101.44 port 55210 ssh2 (burst x14)',
    playbookId: 'pb-ssh-brute-force',
  });

  await repository.appendTimelineEntry({
    id: crypto.randomUUID(),
    incidentId: historicalIncidentId,
    alertId: historicalAlertId,
    timestamp: createdHistorical,
    kind: 'alert',
    actor: 'sigma-engine',
    summary: 'Alert triggered by rule sigma-ssh-brute-force (Credential Access / T1110)',
    payload: 'sshd[9910]: Failed password for root from 185.220.101.44 port 55210 ssh2',
  });

  await repository.appendTimelineEntry({
    id: crypto.randomUUID(),
    incidentId: historicalIncidentId,
    alertId: historicalAlertId,
    timestamp: resolvedHistorical,
    kind: 'status_change',
    actor: 'Marcus Chen (SOC Lead)',
    actorRole: 'lead',
    summary: 'Status changed from contained to resolved — Perimeter IP blocked and no successful login observed',
  });

  // 2. Seed live active alerts through the real Sigma detection pipeline
  const sqliBatch = buildSimulatedScenarioEvents('sqli_xss_probe', '192.0.2.77');
  await socService.ingestEvents(sqliBatch.events, 'demo-seed', 'system');

  const portScanBatch = buildSimulatedScenarioEvents('port_scan', '198.51.100.62');
  await socService.ingestEvents(portScanBatch.events, 'demo-seed', 'system');

  const privBatch = buildSimulatedScenarioEvents('privileged_account_anomaly', '91.240.118.19');
  await socService.ingestEvents(privBatch.events, 'demo-seed', 'system');

  // Move the port scan alert into triaging so MTTA has multiple real samples
  const openAlerts = await repository.listAlerts({ openOnly: true });
  const scanAlert = openAlerts.find((a) => a.ruleId === 'sigma-port-scan-discovery');
  if (scanAlert) {
    await socService.updateAlertStatus({
      alertId: scanAlert.id,
      nextStatus: 'triaging',
      reason: 'Initial perimeter firewall correlation started',
      user: {
        id: 'usr-analyst-01',
        username: 'analyst',
        displayName: 'Elena Vance (L1 Analyst)',
        role: 'analyst',
      },
    });
  }
};
