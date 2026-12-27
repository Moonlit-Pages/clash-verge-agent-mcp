#!/usr/bin/env node
// Opt-in Clash adapter contract fixture, not a Clash Verge native integration.
// A real native adapter belongs in the Tauri sidecar and must call its verified
// CLI commands, not reuse this process or drive the UI with blind clicks.
// This fixture writes an evidence marker only in an explicitly selected test root.
import { writeFile, realpath } from "node:fs/promises";
import path from "node:path";

const [id, digest] = process.argv.slice(2);
const root = process.env.CLASH_VERGE_TEST_HOME;
if (!root || !process.env.CLASH_VERGE_ADAPTER_FIXTURE_TEST || !/^[0-9a-f]{64}$/.test(digest || "")) process.exit(2);
if (!path.isAbsolute(process.env.CLASH_VERGE_ADAPTER_FIXTURE_TEST) || !process.env.CLASH_VERGE_ADAPTER_FIXTURE_TEST.startsWith(await realpath(root))) process.exit(2);
if (id === "rollback" && process.env.CLASH_VERGE_FIXTURE_FAIL_ON === "rollback") process.exit(1);
if (process.env.CLASH_VERGE_FIXTURE_FAIL_ON === "apply") process.exit(1);
await writeFile(path.join(root, "fixture-app-reload.json"), JSON.stringify({ id, digest, at: Date.now() }));
console.log(JSON.stringify({ applied: digest, id }));
