#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  buildComprehensiveAuditReport,
  buildDoctorReport,
  formatComprehensiveAuditMarkdown,
  formatDoctorMarkdown,
  formatMcpConfigOutput,
} from "./doctor.js";
import { createServer } from "./index.js";

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
  console.log("clash-verge-agent-mcp — stdio MCP server (Node >=22).\nUsage:\n  clash-verge-agent-mcp                                      Start stdio MCP server\n  clash-verge-agent-mcp --doctor [--json]                    Run privacy-redacted local health check\n  clash-verge-agent-mcp --audit-json [--min-score 70]        Run 10-module headless 0-100 health gate (pure JSON)\n  clash-verge-agent-mcp --audit [--json] [--min-score 70]    Run 10-module headless health gate (Markdown or JSON)\n  clash-verge-agent-mcp --print-mcp-config [--client standard|claude|cursor|opencode|codex]  Print zero-secret MCP config");
} else if (args.includes("--print-mcp-config")) {
  const idx = args.indexOf("--client");
  const clientKind = idx >= 0 && args[idx + 1] ? args[idx + 1] : "standard";
  console.log(formatMcpConfigOutput(clientKind));
} else if (args.includes("--audit-json") || args.includes("--audit")) {
  const minIdx = args.indexOf("--min-score");
  const minScore = minIdx >= 0 && args[minIdx + 1] && Number.isFinite(Number(args[minIdx + 1]))
    ? Number(args[minIdx + 1])
    : 70;
  const report = await buildComprehensiveAuditReport(undefined, minScore);
  if (args.includes("--audit-json") || args.includes("--json")) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatComprehensiveAuditMarkdown(report));
  }
  process.exitCode = report.passedGate ? 0 : 1;
} else if (args.includes("--doctor")) {
  const report = await buildDoctorReport();
  if (args.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else console.log(formatDoctorMarkdown(report));
  process.exitCode = report.controlPlaneReady ? 0 : 1;
} else {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}
