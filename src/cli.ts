#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { buildDoctorReport, formatDoctorMarkdown } from "./doctor.js";
import { createServer } from "./index.js";

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
  console.log("clash-verge-agent-mcp — stdio MCP server (Node >=22).\nUsage:\n  clash-verge-agent-mcp              Start stdio MCP server\n  clash-verge-agent-mcp --doctor     Run privacy-redacted local health check (add --json for JSON output)\n\nEnvironment: CLASH_VERGE_DIR, CLASH_VERGE_MIHOMO_BIN, optional CLASH_VERGE_SECRET, CLASH_VERGE_CONTROLLER, CLASH_VERGE_NAMED_PIPE, CLASH_VERGE_UNIX_SOCKET, CLASH_VERGE_ADAPTER_MODE, CLASH_VERGE_ADAPTER_BIN.");
} else if (args.includes("--doctor")) {
  const report = await buildDoctorReport();
  if (args.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else console.log(formatDoctorMarkdown(report));
  process.exitCode = report.controlPlaneReady ? 0 : 1;
} else {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}
