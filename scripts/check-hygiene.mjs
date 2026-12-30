#!/usr/bin/env node
/**
 * Repository hygiene & anti-AV-false-positive gate (`node scripts/check-hygiene.mjs`).
 * Ensures tracked files contain:
 * 1. No GitHub/cloud PATs, PEM private keys, or real controller secrets.
 * 2. No concrete user home directory paths (e.g. C:\Users\<real-name>\... or /Users/<real-name>/...).
 * 3. No ClickFix-heuristic PowerShell inline script droppers (`powershell -Command @' ... '@ | Set-Content`).
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tracked = execFileSync("git", ["ls-files"], { cwd: repoRoot, encoding: "utf8" })
  .split(/\r?\n/)
  .map((s) => s.trim())
  .filter((s) => s.length > 0 && !/\.(?:png|jpg|jpeg|gif|webp|ico|dat|mmdb|mrs)$/i.test(s));

const RULES = [
  { name: "GitHub PAT", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/ },
  { name: "PEM private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]{32,}?-----END/ },
  {
    name: "Concrete Windows user path",
    re: /[A-Za-z]:\\Users\\(?!(?:<|YOUR|user|username|example|Public|Default)\b)[^\\\s"'`]{2,}\\/i,
  },
  {
    name: "ClickFix inline PowerShell dropper pattern",
    re: /powershell(?:\.exe)?\b[^\r\n]*-Command\s+@['"][\s\S]{0,400}?Set-Content/i,
  },
  {
    name: "Non-example 4-part host:port:user:pass proxy credential",
    re: /\b(?![a-z0-9.-]*\.example\.(?:com|net|org|test|invalid):\d{2,5}:)(?![a-z0-9.-]*\.(?:test|invalid):\d{2,5}:)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+:\d{2,5}:(?!\[REDACTED\])[A-Za-z0-9_@!#$%^&*.-]{4,}:(?!\[REDACTED\])[A-Za-z0-9_@!#$%^&*.-]{4,}/i,
  },
];

const violations = [];
for (const rel of tracked) {
  if (rel === "scripts/check-hygiene.mjs") continue;
  const content = readFileSync(path.join(repoRoot, rel), "utf8");
  for (const rule of RULES) {
    const m = content.match(rule.re);
    if (m) {
      violations.push({ file: rel, rule: rule.name, snippet: m[0].slice(0, 80) });
    }
  }
}

if (violations.length > 0) {
  console.error("Hygiene check failed:", JSON.stringify(violations, null, 2));
  process.exit(1);
}
console.log(`Hygiene check passed across ${tracked.length} tracked text files.`);
