import fs from 'node:fs/promises';
import { expect, test } from '@playwright/test';

const API_URL = process.env['PLAYWRIGHT_API_URL'] ?? 'http://127.0.0.1:4100';
const XSS_PAYLOAD_LITERAL = `<script>alert('sentinelops-xss-test')</script>`;

test.describe('SentinelOps SOC Dashboard — Live Triage E2E Workflow', () => {
  let adminToken = '';

  test.beforeAll(async ({ request }) => {
    const res = await request.post(`${API_URL}/api/v1/auth/demo-session`, {
      data: { role: 'admin' },
    });
    expect(res.ok()).toBe(true);
    const body = (await res.json()) as { accessToken: string };
    expect(body.accessToken).toBeTruthy();
    adminToken = body.accessToken;
  });

  test.beforeEach(async ({ request }) => {
    const res = await request.post(`${API_URL}/api/v1/demo/reset`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    expect(res.status()).toBe(200);
    const body = (await res.json()) as { reset: boolean; alertsCount: number };
    expect(body).toEqual({ reset: true, alertsCount: 4 });
  });

  test('1. loads dashboard, switches role to lead, and connects to live SSE stream', async ({
    page,
  }) => {
    await page.goto('/');

    await expect(page.getByRole('heading', { name: 'SentinelOps' })).toBeVisible();

    const roleSelect = page.getByLabel('Selector de rol SOC demo');
    await expect(roleSelect).toBeVisible();

    // Switch to analyst first to verify RBAC hides Audit button, then switch back to lead
    await roleSelect.selectOption('analyst');
    await expect(roleSelect).toHaveValue('analyst');
    await expect(page.getByRole('button', { name: 'Auditoría' })).toHaveCount(0);

    await roleSelect.selectOption('lead');
    await expect(roleSelect).toHaveValue('lead');
    await expect(page.getByRole('button', { name: 'Auditoría' })).toBeVisible();

    // Verify live SSE stream indicator reaches connected state
    await expect(page.getByText('SSE: Conectado')).toBeVisible();

    // Confirm seeded alert queue renders
    const alertList = page.getByRole('list', { name: 'Lista de alertas SOC' });
    await expect(alertList).toBeVisible();
    await expect(alertList.getByRole('button').first()).toBeVisible();
  });

  test('2. triggers Probe SQLi / XSS simulator and receives T1190 alert live without page reload', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText('SSE: Conectado')).toBeVisible();

    const roleSelect = page.getByLabel('Selector de rol SOC demo');
    await roleSelect.selectOption('lead');

    // Track browser navigation count to prove no reload occurs
    let mainFrameNavigations = 0;
    page.on('framenavigated', (frame) => {
      if (frame === page.mainFrame()) {
        mainFrameNavigations += 1;
      }
    });

    const scenarioSelect = page.getByLabel('Escenario de ataque a simular');
    await scenarioSelect.selectOption('sqli_xss_probe');

    const simulateBtn = page.getByRole('button', { name: /Simular ataque/i });
    await simulateBtn.click();

    // Extract the unique synthetic IP reported in the live status banner
    const banner = page.getByText(/SIMULACIÓN INYECTADA:\s*sqli_xss_probe/i);
    await expect(banner).toBeVisible();
    const bannerText = (await banner.textContent()) ?? '';
    const ipMatch = bannerText.match(/\((192\.0\.2\.\d+)\)/);
    expect(ipMatch, `Expected synthetic IP in banner: ${bannerText}`).not.toBeNull();
    const simulatedIp = ipMatch![1]!;

    // Confirm the newly created T1190 alert for that exact IP appears live in the queue
    const alertList = page.getByRole('list', { name: 'Lista de alertas SOC' });
    const newAlertButton = alertList
      .getByRole('button')
      .filter({ hasText: simulatedIp })
      .filter({ hasText: 'T1190' });

    await expect(newAlertButton).toBeVisible();
    expect(mainFrameNavigations).toBe(0);
  });

  test('3. opens IncidentDrawer with literal escaped XSS payload, focus trap, and Escape focus restoration', async ({
    page,
  }) => {
    const dialogsTriggered: string[] = [];
    page.on('dialog', async (dialog) => {
      dialogsTriggered.push(dialog.message());
      await dialog.dismiss();
    });

    await page.goto('/');
    await expect(page.getByText('SSE: Conectado')).toBeVisible();

    // Trigger fresh SQLi / XSS probe with known literal <script> payload
    await page.getByLabel('Escenario de ataque a simular').selectOption('sqli_xss_probe');
    await page.getByRole('button', { name: /Simular ataque/i }).click();

    const banner = page.getByText(/SIMULACIÓN INYECTADA:\s*sqli_xss_probe/i);
    await expect(banner).toBeVisible();
    const simulatedIp = ((await banner.textContent()) ?? '').match(/\((192\.0\.2\.\d+)\)/)?.[1];
    expect(simulatedIp).toBeTruthy();

    const triggerButton = page
      .getByRole('list', { name: 'Lista de alertas SOC' })
      .getByRole('button')
      .filter({ hasText: simulatedIp! })
      .filter({ hasText: 'T1190' });

    await expect(triggerButton).toBeVisible();
    await triggerButton.click();

    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    // Verify XSS payload is rendered verbatim as plain text and zero <script> tags exist in the drawer
    const payloadPre = dialog.getByTestId('forensic-payload-sample');
    await expect(payloadPre).toContainText(XSS_PAYLOAD_LITERAL);
    await expect(dialog.locator('script')).toHaveCount(0);
    expect(dialogsTriggered).toEqual([]);

    // Verify initial focus lands inside the dialog on the close button
    const closeButton = dialog.getByRole('button', { name: 'Cerrar panel de incidente' });
    await expect(closeButton).toBeFocused();

    // Shift+Tab from first focusable element must wrap to last focusable element inside the dialog
    await page.keyboard.press('Shift+Tab');
    const focusedAfterShiftTab = await page.evaluate(() => {
      const dlg = document.querySelector('[role="dialog"]');
      return Boolean(dlg && document.activeElement && dlg.contains(document.activeElement));
    });
    expect(focusedAfterShiftTab).toBe(true);

    // Tab from the wrapped last focusable element must wrap back to the first focusable element (close button)
    await page.keyboard.press('Tab');
    await expect(closeButton).toBeFocused();

    // Escape closes the drawer and restores focus to the triggering alert button
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(triggerButton).toBeFocused();
  });

  test('4. adds forensic note, transitions through two-step terminal confirmation, and verifies Audit Log', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText('SSE: Conectado')).toBeVisible();

    const roleSelect = page.getByLabel('Selector de rol SOC demo');
    await roleSelect.selectOption('lead');
    await expect(roleSelect).toHaveValue('lead');

    // Generate a dedicated alert to triage end-to-end
    await page.getByLabel('Escenario de ataque a simular').selectOption('sqli_xss_probe');
    await page.getByRole('button', { name: /Simular ataque/i }).click();

    const banner = page.getByText(/SIMULACIÓN INYECTADA:\s*sqli_xss_probe/i);
    await expect(banner).toBeVisible();
    const simulatedIp = ((await banner.textContent()) ?? '').match(/\((192\.0\.2\.\d+)\)/)?.[1];
    expect(simulatedIp).toBeTruthy();

    const alertRowButton = page
      .getByRole('list', { name: 'Lista de alertas SOC' })
      .getByRole('button')
      .filter({ hasText: simulatedIp! })
      .filter({ hasText: 'T1190' });
    await alertRowButton.click();

    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    // Wait for incident detail to finish loading so forensic note form is enabled
    const noteText = `E2E forensic verification for ${simulatedIp}: WAF blocked XSS probe.`;
    const noteInput = dialog.getByLabel('Nueva nota forense');
    const saveNoteBtn = dialog.getByRole('button', { name: 'Guardar nota forense' });
    await noteInput.fill(noteText);
    await expect(saveNoteBtn).toBeEnabled();
    await saveNoteBtn.click();

    await expect(dialog.getByText(noteText).first()).toBeVisible();

    // Transition: NEW -> TRIAGING
    const reasonInput = dialog.getByLabel('Motivo de transición de estado');
    await reasonInput.fill('Triaje inicial E2E');
    await dialog.getByRole('button', { name: /TRIAGING/i }).click();

    const falsePositiveBtn = dialog.getByRole('button', { name: /FALSE POSITIVE/i });
    await expect(falsePositiveBtn).toBeEnabled();
    await expect(reasonInput).toBeEnabled();
    await expect(reasonInput).toHaveValue('');

    // Transition: TRIAGING -> FALSE POSITIVE (requires two-step inline confirmation)
    await reasonInput.fill('Prueba autorizada E2E');
    await expect(reasonInput).toHaveValue('Prueba autorizada E2E');
    await falsePositiveBtn.click();

    const confirmRegion = dialog.getByRole('region', { name: 'Confirmación de cierre terminal' });
    await expect(confirmRegion).toBeVisible();
    await confirmRegion.getByRole('button', { name: /Confirmar FALSE POSITIVE/i }).click();

    await expect(
      dialog.getByText(/Estado terminal \(FALSE POSITIVE\)/i),
    ).toBeVisible();

    // Close drawer and inspect Audit Log Panel in lead role
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);

    await page.getByRole('button', { name: 'Auditoría' }).click();
    const auditSection = page.getByRole('region', { name: 'Bitácora inmutable de auditoría' });
    await expect(auditSection).toBeVisible();

    await expect(auditSection.getByText('incident.add_note').first()).toBeVisible();
    await expect(auditSection.getByText('alert.status_transition').first()).toBeVisible();
    await expect(auditSection.getByText(/Triaje inicial E2E/i).first()).toBeVisible();
    await expect(auditSection.getByText(/Prueba autorizada E2E/i).first()).toBeVisible();
  });

  test('5. toggles Top IPs and MITRE tactics filters in ThreatAnalyticsPanel', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText('SSE: Conectado')).toBeVisible();

    const alertList = page.getByRole('list', { name: 'Lista de alertas SOC' });
    await expect(alertList).toBeVisible();

    // Click an IP in Top IPs origen -> filters queue and sets aria-pressed="true"
    const topIpsList = page.getByRole('list', { name: 'Top IPs origen' });
    await expect(topIpsList.getByRole('button')).toHaveCount(4);
    const ipButton = topIpsList.getByRole('button', { name: /192\.0\.2\.77/i });
    await expect(ipButton).toHaveAttribute('aria-pressed', 'false');
    await ipButton.click();

    await expect(ipButton).toHaveAttribute('aria-pressed', 'true');
    const searchInput = page.getByLabel('Buscar por IP, técnica MITRE o texto');
    await expect(searchInput).toHaveValue('192.0.2.77');
    await expect(alertList.getByRole('button').filter({ hasText: '192.0.2.77' }).first()).toBeVisible();
    await expect(alertList.getByRole('button').filter({ hasText: '198.51.100.62' })).toHaveCount(0);

    // Second click clears the IP filter
    await ipButton.click();
    await expect(ipButton).toHaveAttribute('aria-pressed', 'false');
    await expect(searchInput).toHaveValue('');
    await expect(alertList.getByRole('button').filter({ hasText: '198.51.100.62' }).first()).toBeVisible();

    // Click a tactic in Tácticas MITRE ATT&CK -> filters queue and sets aria-pressed="true"
    const tacticsList = page.getByRole('list', { name: 'Tácticas MITRE ATT&CK' });
    const tacticButton = tacticsList.getByRole('button', { name: /Initial Access/i });
    await expect(tacticButton).toHaveAttribute('aria-pressed', 'false');
    await tacticButton.click();

    await expect(tacticButton).toHaveAttribute('aria-pressed', 'true');
    const tacticSelect = page.getByLabel('Filtrar por táctica MITRE');
    await expect(tacticSelect).toHaveValue('Initial Access');
    await expect(alertList.getByRole('button').filter({ hasText: 'T1190' }).first()).toBeVisible();
    await expect(alertList.getByRole('button').filter({ hasText: 'T1046' })).toHaveCount(0);

    // Second click clears the tactic filter
    await tacticButton.click();
    await expect(tacticButton).toHaveAttribute('aria-pressed', 'false');
    await expect(tacticSelect).toHaveValue('');
    await expect(alertList.getByRole('button').filter({ hasText: 'T1046' }).first()).toBeVisible();
  });

  test('6. exports sanitized Markdown and JSON forensic reports from IncidentDrawer', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText('SSE: Conectado')).toBeVisible();

    await page.getByLabel('Selector de rol SOC demo').selectOption('lead');
    await page.getByLabel('Escenario de ataque a simular').selectOption('sqli_xss_probe');
    await page.getByRole('button', { name: /Simular ataque/i }).click();

    const banner = page.getByText(/SIMULACIÓN INYECTADA:\s*sqli_xss_probe/i);
    await expect(banner).toBeVisible();
    const simulatedIp = ((await banner.textContent()) ?? '').match(/\((192\.0\.2\.\d+)\)/)?.[1];
    expect(simulatedIp).toBeTruthy();

    const alertButton = page
      .getByRole('list', { name: 'Lista de alertas SOC' })
      .getByRole('button')
      .filter({ hasText: simulatedIp! })
      .filter({ hasText: 'T1190' });
    await alertButton.click();

    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText('Playbook sugerido')).toBeVisible();

    const hostileNote = [
      'Evidencia E2E:',
      '```',
      '# Heading inyectado',
      '[evil](javascript:alert(1))',
      '<script>alert(2)</script>',
    ].join('\n');
    const saveNoteBtn = dialog.getByRole('button', { name: 'Guardar nota forense' });
    await dialog.getByLabel('Nueva nota forense').fill(hostileNote);
    await expect(saveNoteBtn).toBeEnabled();
    await saveNoteBtn.click();
    await expect(dialog.getByText(/Evidencia E2E:/i).first()).toBeVisible();

    const mdDownloadPromise = page.waitForEvent('download');
    await dialog.getByRole('button', { name: 'Exportar Markdown' }).click();
    const mdDownload = await mdDownloadPromise;
    expect(mdDownload.suggestedFilename()).toMatch(/^[a-zA-Z0-9_-]+\.md$/);
    const mdPath = await mdDownload.path();
    expect(mdPath).toBeTruthy();
    const mdContent = await fs.readFile(mdPath!, 'utf8');

    expect(mdContent).toContain('# SentinelOps — Reporte Forense de Incidente');
    expect(mdContent).toContain(simulatedIp!);
    expect(mdContent).toContain('T1190');
    expect(mdContent).toContain(XSS_PAYLOAD_LITERAL);
    expect(mdContent).toContain('````text\nEvidencia E2E:\n```');

    const jsonDownloadPromise = page.waitForEvent('download');
    await dialog.getByRole('button', { name: 'Exportar JSON' }).click();
    const jsonDownload = await jsonDownloadPromise;
    expect(jsonDownload.suggestedFilename()).toMatch(/^[a-zA-Z0-9_-]+\.json$/);
    const jsonPath = await jsonDownload.path();
    expect(jsonPath).toBeTruthy();
    const jsonContent = await fs.readFile(jsonPath!, 'utf8');
    const parsedJson = JSON.parse(jsonContent) as {
      alert: { sourceIp: string };
      mitre: { techniqueId: string };
      forensicPayload: { rawPayloadSample: string };
      forensicNotes: Array<{ content: string }>;
      playbook: { id: string } | null;
      timeline: unknown[];
    };

    expect(parsedJson.alert.sourceIp).toBe(simulatedIp!);
    expect(parsedJson.mitre.techniqueId).toBe('T1190');
    expect(parsedJson.forensicPayload.rawPayloadSample).toContain(XSS_PAYLOAD_LITERAL);
    expect(parsedJson.forensicNotes.some((n) => n.content.includes('Evidencia E2E:'))).toBe(true);
    expect(parsedJson.playbook).not.toBeNull();
    expect(parsedJson.timeline.length).toBeGreaterThan(0);
  });
});
