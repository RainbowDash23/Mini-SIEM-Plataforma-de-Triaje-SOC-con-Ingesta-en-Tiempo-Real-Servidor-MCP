export interface McpAuditRecord {
  timestamp: string;
  tool: string;
  outcome: 'success' | 'error';
  argsSummary: Record<string, unknown>;
  promptInjectionSignalsDetected: number;
  errorMessage?: string;
}

export type McpAuditSink = (record: McpAuditRecord) => void;

export const defaultStderrAuditSink: McpAuditSink = (record) => {
  // MCP stdio transport owns stdout; audit logs MUST go to stderr only.
  process.stderr.write(`${JSON.stringify({ component: 'sentinelops-mcp-audit', ...record })}\n`);
};
