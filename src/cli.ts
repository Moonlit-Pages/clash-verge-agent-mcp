#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { buildDoctorReport, buildMcpConfigSnippet, formatDoctorMarkdown } from "./doctor.js";
import { createServer } from "./index.js";

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
  console.log("clash-verge-agent-mcp — stdio MCP server (Node >=22).\nUsage:\n  clash-verge-agent-mcp                              Start stdio MCP server\n  clash-verge-agent-mcp --doctor [--json]            Run privacy-redacted local health check\n  clash-verge-agent-mcp --print-mcp-config [--client standard|opencode]  Print ready-to-paste zero-secret MCP config JSON");
} else if (args.includes("--print-mcp-config")) {
  const idx = args.indexOf("--client");
  const clientKind = idx >= 0 && args[idx + 1] ? args[idx + 1] : "standard";
  console.log(JSON.stringify(buildMcpConfigSnippet(clientKind), null, 2));
} else if (args.includes("--doctor")) {
  const report = await buildDoctorReport();
  if (args.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else console.log(formatDoctorMarkdown(report));
  process.exitCode = report.controlPlaneReady ? 0 : 1;
} else {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}
