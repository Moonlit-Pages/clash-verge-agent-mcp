#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./index.js";

if (process.argv[2] === "--help" || process.argv[2] === "-h") {
  console.log("clash-verge-agent-mcp — stdio MCP server (Node >=22). Configure CLASH_VERGE_DIR, CLASH_VERGE_MIHOMO_BIN, CLASH_VERGE_SECRET, optional CLASH_VERGE_UNIX_SOCKET, CLASH_VERGE_ADAPTER_MODE and CLASH_VERGE_ADAPTER_BIN. stdout is MCP JSON-RPC only; configure secrets through the client's environment.");
} else {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}
