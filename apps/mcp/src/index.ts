import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { HttpReadOnlySocClient } from './client/readOnlySocClient.js';
import { createSentinelOpsMcpServer } from './server.js';

export { createSentinelOpsMcpHandlers, createSentinelOpsMcpServer } from './server.js';
export { createPromptInjectionGuard, UNTRUSTED_DATA_NOTICE } from './security/promptInjectionGuard.js';
export { HttpReadOnlySocClient } from './client/readOnlySocClient.js';
export type { ReadOnlySocDataSource } from './client/readOnlySocClient.js';

const isDirectExecution = (): boolean => {
  const entry = process.argv[1];
  return Boolean(entry && (entry.endsWith('index.js') || entry.endsWith('index.ts')));
};

const startStdioServer = async (): Promise<void> => {
  const apiUrl = process.env['SENTINELOPS_API_URL']?.trim() || 'http://127.0.0.1:4000';
  const token = process.env['SENTINELOPS_MCP_TOKEN']?.trim();
  const allowDemoSession = (process.env['SENTINELOPS_DEMO_MODE'] ?? 'true').toLowerCase() === 'true';

  const client = new HttpReadOnlySocClient({
    baseUrl: apiUrl,
    accessToken: token,
    allowDemoSession,
  });

  const { server } = createSentinelOpsMcpServer(client);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write(
    `${JSON.stringify({
      component: 'sentinelops-mcp',
      event: 'started',
      transport: 'stdio',
      apiUrl,
      readOnly: true,
    })}\n`,
  );
};

if (isDirectExecution()) {
  startStdioServer().catch((error: unknown) => {
    process.stderr.write(`Fatal MCP server error: ${String(error)}\n`);
    process.exit(1);
  });
}
