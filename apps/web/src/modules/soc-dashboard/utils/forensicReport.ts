import type { Alert, IncidentDetail, IpCorrelation } from '@sentinelops/shared';

const MARKDOWN_INLINE_SPECIAL_RE = /([`[\]()#*_!|~])/g;
const MAX_FILENAME_BASE_LENGTH = 80;

export const stripDangerousControlChars = (
  input: string,
  options?: { preserveNewlinesAndTabs?: boolean },
): string => {
  const preserveNewlinesAndTabs = options?.preserveNewlinesAndTabs ?? false;
  const normalized = preserveNewlinesAndTabs
    ? input.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
    : input;

  let out = '';
  let pendingWhitespace = false;

  for (let i = 0; i < normalized.length; i += 1) {
    const code = normalized.charCodeAt(i);

    if (!preserveNewlinesAndTabs && (code === 0x09 || code === 0x0a || code === 0x0d)) {
      if (!pendingWhitespace) {
        out += ' ';
        pendingWhitespace = true;
      }
      continue;
    }

    pendingWhitespace = false;

    if (preserveNewlinesAndTabs && (code === 0x09 || code === 0x0a)) {
      out += normalized[i]!;
      continue;
    }

    if ((code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f)) {
      continue;
    }

    out += normalized[i]!;
  }

  return out;
};

export const escapeMarkdownInline = (input: string): string => {
  const cleaned = stripDangerousControlChars(input, { preserveNewlinesAndTabs: false }).trim();
  if (!cleaned) return '—';

  return cleaned
    .replace(/\\/g, '\\\\')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(MARKDOWN_INLINE_SPECIAL_RE, '\\$1')
    .replace(/^([-+])(?=\s)/, '\\$1');
};

export const buildSafeCodeFence = (content: string): string => {
  let maxBacktickRun = 0;
  const matches = content.match(/`+/g);
  if (matches) {
    for (const run of matches) {
      if (run.length > maxBacktickRun) {
        maxBacktickRun = run.length;
      }
    }
  }
  return '`'.repeat(Math.max(3, maxBacktickRun + 1));
};

export const formatFencedCodeBlock = (content: string, language = 'text'): string => {
  const safeLanguage = language.replace(/[^a-zA-Z0-9_-]/g, '') || 'text';
  const cleaned = stripDangerousControlChars(content, { preserveNewlinesAndTabs: true });
  const fence = buildSafeCodeFence(cleaned);
  return `${fence}${safeLanguage}\n${cleaned}\n${fence}`;
};

export const sanitizeReportFilename = (rawBaseName: string, extension: 'md' | 'json'): string => {
  const withoutControls = stripDangerousControlChars(rawBaseName, {
    preserveNewlinesAndTabs: false,
  });
  const cleanedBase = withoutControls
    .replace(/[^a-zA-Z0-9_-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[_-]+|[_-]+$/g, '')
    .slice(0, MAX_FILENAME_BASE_LENGTH)
    .replace(/^[_-]+|[_-]+$/g, '');

  const safeBase = cleanedBase || 'sentinelops-incident';
  return `${safeBase}.${extension}`;
};

export const buildForensicReportFilename = (alert: Alert, extension: 'md' | 'json'): string => {
  const rawBase = `sentinelops-incident-${alert.incidentId.slice(0, 8)}-${alert.mitre.techniqueId}`;
  return sanitizeReportFilename(rawBase, extension);
};

export const buildIncidentForensicReportJson = (
  alert: Alert,
  detail: IncidentDetail | null,
  correlation: IpCorrelation | null,
  generatedAt: string = new Date().toISOString(),
): string => {
  const payload = {
    schemaVersion: '1.0',
    generatedAt: stripDangerousControlChars(generatedAt),
    alert: {
      id: alert.id,
      incidentId: alert.incidentId,
      ruleId: alert.ruleId,
      ruleTitle: stripDangerousControlChars(alert.ruleTitle),
      severity: alert.severity,
      status: detail?.status ?? alert.status,
      sourceIp: alert.sourceIp,
      targetIp: alert.targetIp ?? null,
      username: alert.username ? stripDangerousControlChars(alert.username) : null,
      eventCount: alert.eventCount,
      firstSeenAt: alert.firstSeenAt,
      lastSeenAt: alert.lastSeenAt,
      createdAt: alert.createdAt,
      firstTriagedAt: detail?.firstTriagedAt ?? alert.firstTriagedAt ?? null,
      containedAt: detail?.containedAt ?? alert.containedAt ?? null,
      resolvedAt: detail?.resolvedAt ?? alert.resolvedAt ?? null,
      assignedTo: detail?.assignedTo ?? alert.assignedTo ?? null,
      summary: stripDangerousControlChars(alert.summary),
      playbookId: alert.playbookId,
      sampleEventIds: alert.sampleEventIds,
    },
    mitre: {
      tactic: stripDangerousControlChars(alert.mitre.tactic),
      techniqueId: stripDangerousControlChars(alert.mitre.techniqueId),
      techniqueName: stripDangerousControlChars(alert.mitre.techniqueName),
    },
    incident: detail
      ? {
          id: detail.id,
          title: stripDangerousControlChars(detail.title),
          severity: detail.severity,
          status: detail.status,
          primarySourceIp: detail.primarySourceIp,
          affectedTargets: detail.affectedTargets.map((item) => stripDangerousControlChars(item)),
          assignedTo: detail.assignedTo ?? null,
          createdAt: detail.createdAt,
          updatedAt: detail.updatedAt,
          firstTriagedAt: detail.firstTriagedAt ?? null,
          containedAt: detail.containedAt ?? null,
          resolvedAt: detail.resolvedAt ?? null,
          alertIds: detail.alertIds,
          playbookId: detail.playbookId,
        }
      : null,
    ipCorrelation: correlation
      ? {
          ip: correlation.ip,
          riskScore: correlation.riskScore,
          totalEvents: correlation.totalEvents,
          totalAlerts: correlation.totalAlerts,
          openAlerts: correlation.openAlerts,
          firstSeenAt: correlation.firstSeenAt ?? null,
          lastSeenAt: correlation.lastSeenAt ?? null,
          targetedAssets: correlation.targetedAssets.map((asset) =>
            stripDangerousControlChars(asset),
          ),
          usernamesObserved: correlation.usernamesObserved.map((user) =>
            stripDangerousControlChars(user),
          ),
          mitreTechniques: correlation.mitreTechniques.map((tech) => ({
            tactic: stripDangerousControlChars(tech.tactic),
            techniqueId: stripDangerousControlChars(tech.techniqueId),
            techniqueName: stripDangerousControlChars(tech.techniqueName),
          })),
          recommendedPlaybookIds: correlation.recommendedPlaybookIds.map((id) =>
            stripDangerousControlChars(id),
          ),
          recentEventsCount: correlation.recentEvents.length,
        }
      : null,
    forensicPayload: {
      encoding: 'plain-text-unexecuted',
      rawPayloadSample: stripDangerousControlChars(alert.rawPayloadSample, {
        preserveNewlinesAndTabs: true,
      }),
    },
    playbook: detail?.playbook
      ? {
          id: detail.playbook.id,
          title: stripDangerousControlChars(detail.playbook.title),
          mitreTechniqueId: detail.playbook.mitreTechniqueId,
          severity: detail.playbook.severity,
          summary: stripDangerousControlChars(detail.playbook.summary),
          steps: detail.playbook.steps.map((step) => ({
            order: step.order,
            phase: step.phase,
            action: stripDangerousControlChars(step.action),
            commandHint: step.commandHint
              ? stripDangerousControlChars(step.commandHint, { preserveNewlinesAndTabs: true })
              : null,
            requiresApproval: step.requiresApproval,
          })),
        }
      : null,
    forensicNotes: (detail?.notes ?? []).map((note) => ({
      id: note.id,
      incidentId: note.incidentId,
      author: stripDangerousControlChars(note.author),
      authorRole: note.authorRole,
      createdAt: note.createdAt,
      content: stripDangerousControlChars(note.content, { preserveNewlinesAndTabs: true }),
    })),
    timeline: (detail?.timeline ?? []).map((entry) => ({
      id: entry.id,
      incidentId: entry.incidentId,
      alertId: entry.alertId ?? null,
      timestamp: entry.timestamp,
      kind: entry.kind,
      actor: stripDangerousControlChars(entry.actor),
      actorRole: entry.actorRole ?? null,
      summary: stripDangerousControlChars(entry.summary),
      payload: entry.payload
        ? stripDangerousControlChars(entry.payload, { preserveNewlinesAndTabs: true })
        : null,
    })),
  };

  return JSON.stringify(payload, null, 2);
};

export const buildIncidentForensicReportMarkdown = (
  alert: Alert,
  detail: IncidentDetail | null,
  correlation: IpCorrelation | null,
  generatedAt: string = new Date().toISOString(),
): string => {
  const effectiveStatus = detail?.status ?? alert.status;
  const effectiveAssignee = detail?.assignedTo ?? alert.assignedTo;

  const lines: string[] = [
    '# SentinelOps — Reporte Forense de Incidente',
    '',
    `- **Generado (UTC):** ${escapeMarkdownInline(generatedAt)}`,
    `- **Alerta ID:** ${escapeMarkdownInline(alert.id)}`,
    `- **Incidente ID:** ${escapeMarkdownInline(alert.incidentId)}`,
    '',
    '## Metadatos del Incidente y Alerta',
    '',
    `- **Regla:** ${escapeMarkdownInline(alert.ruleTitle)} (${escapeMarkdownInline(alert.ruleId)})`,
    `- **Severidad:** ${escapeMarkdownInline(alert.severity.toUpperCase())}`,
    `- **Estado SOC:** ${escapeMarkdownInline(effectiveStatus.toUpperCase())}`,
    `- **IP Origen:** ${escapeMarkdownInline(alert.sourceIp)}`,
    `- **IP Destino:** ${alert.targetIp ? escapeMarkdownInline(alert.targetIp) : 'No registrada'}`,
    `- **Usuario:** ${alert.username ? escapeMarkdownInline(alert.username) : 'No registrado'}`,
    `- **Analista Asignado:** ${effectiveAssignee ? escapeMarkdownInline(effectiveAssignee) : 'Sin asignar'}`,
    `- **Eventos Correlacionados:** ${alert.eventCount}`,
    `- **Primera Detección:** ${escapeMarkdownInline(alert.firstSeenAt)}`,
    `- **Última Detección:** ${escapeMarkdownInline(alert.lastSeenAt)}`,
    `- **Resumen:** ${escapeMarkdownInline(alert.summary)}`,
    '',
    '## Mapeo MITRE ATT&CK',
    '',
    `- **Táctica:** ${escapeMarkdownInline(alert.mitre.tactic)}`,
    `- **Técnica:** ${escapeMarkdownInline(alert.mitre.techniqueId)} — ${escapeMarkdownInline(alert.mitre.techniqueName)}`,
    `- **Playbook Asociado:** ${escapeMarkdownInline(alert.playbookId)}`,
    '',
    '## Correlación de IP',
    '',
  ];

  if (correlation) {
    lines.push(
      `- **IP Analizada:** ${escapeMarkdownInline(correlation.ip)}`,
      `- **Score de Riesgo:** ${correlation.riskScore}/100`,
      `- **Total Eventos:** ${correlation.totalEvents}`,
      `- **Total Alertas:** ${correlation.totalAlerts} (${correlation.openAlerts} abiertas)`,
      `- **Activos Objetivo:** ${
        correlation.targetedAssets.length > 0
          ? correlation.targetedAssets.map(escapeMarkdownInline).join(', ')
          : 'Ninguno registrado'
      }`,
      `- **Usuarios Observados:** ${
        correlation.usernamesObserved.length > 0
          ? correlation.usernamesObserved.map(escapeMarkdownInline).join(', ')
          : 'Ninguno'
      }`,
    );
  } else {
    lines.push('_Correlación de IP no disponible al momento de exportar._');
  }

  lines.push(
    '',
    '## Payload Forense (Texto Plano Sin Ejecución)',
    '',
    formatFencedCodeBlock(alert.rawPayloadSample, 'text'),
    '',
    '## Playbook de Respuesta a Incidentes',
    '',
  );

  if (detail?.playbook) {
    lines.push(
      `- **ID:** ${escapeMarkdownInline(detail.playbook.id)}`,
      `- **Título:** ${escapeMarkdownInline(detail.playbook.title)}`,
      `- **Resumen:** ${escapeMarkdownInline(detail.playbook.summary)}`,
      '',
    );
    for (const step of detail.playbook.steps) {
      const approvalTag = step.requiresApproval ? ' [Requiere aprobación]' : '';
      lines.push(
        `${step.order}. **${escapeMarkdownInline(step.phase.toUpperCase())}**${approvalTag}: ${escapeMarkdownInline(step.action)}`,
      );
      if (step.commandHint) {
        lines.push('', formatFencedCodeBlock(step.commandHint, 'sh'), '');
      }
    }
  } else {
    lines.push('_Playbook detallado no cargado al momento de exportar._');
  }

  lines.push('', '## Notas Forenses', '');

  if (detail && detail.notes.length > 0) {
    for (const note of detail.notes) {
      lines.push(
        `### ${escapeMarkdownInline(note.author)} (${escapeMarkdownInline(note.authorRole.toUpperCase())}) — ${escapeMarkdownInline(note.createdAt)}`,
        '',
        formatFencedCodeBlock(note.content, 'text'),
        '',
      );
    }
  } else {
    lines.push('_Sin notas forenses registradas._', '');
  }

  lines.push('## Línea de Tiempo del Incidente', '');

  if (detail && detail.timeline.length > 0) {
    for (const entry of detail.timeline) {
      lines.push(
        `- **${escapeMarkdownInline(entry.timestamp)}** [${escapeMarkdownInline(entry.kind.toUpperCase())}] **${escapeMarkdownInline(entry.actor)}**: ${escapeMarkdownInline(entry.summary)}`,
      );
      if (entry.payload) {
        lines.push('', formatFencedCodeBlock(entry.payload, 'text'), '');
      }
    }
  } else {
    lines.push('_Sin entradas de línea de tiempo disponibles._');
  }

  lines.push('');
  return lines.join('\n');
};

const normalizeDownloadFilename = (filename: string): string => {
  const lower = filename.toLowerCase();
  const extension: 'md' | 'json' = lower.endsWith('.json') ? 'json' : 'md';
  const rawBase = filename.replace(/\.(md|json)$/i, '');
  return sanitizeReportFilename(rawBase, extension);
};

export const triggerFileDownload = (filename: string, content: string, mimeType: string): void => {
  const safeFilename = normalizeDownloadFilename(filename);
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  let anchor: HTMLAnchorElement | null = null;

  try {
    anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = safeFilename;
    anchor.rel = 'noopener';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
  } finally {
    anchor?.remove();
    URL.revokeObjectURL(objectUrl);
  }
};
