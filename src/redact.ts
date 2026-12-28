const secretKey = /^(secret|password|passwd|token|authorization|proxy-authorization|private-key|api[-_]?key|webdav-password|webdav-username|uuid|pre-shared-key|auth-str|auth|psk|username)$/i;
const credential = /\bBearer\s+[^\s"']+/gi;
const keyed = /((?:secret|password|passwd|token|uuid|auth[-_](?:str|key)|webdav[-_]password|private[-_]key|pre[-_]shared[-_]key)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}]+)/gi;
const dohPathToken = /(\bhttps?:\/\/[^\s"'#?]+\/dns-query\/)[A-Za-z0-9._~-]{8,}/gi;
const urlQuerySecret = /([?&](?:token|access_token|api_key|apikey|key|auth|secret|password|passwd|sign|signature|sig|jwt)=)[^&#\s"']+/gi;
const pemPrivateKey = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

/** Prefer credentials at the parser level. This is the boundary for arbitrary diagnostics. */
export function redactText(input: unknown, limit = 6000): string {
  const s = (typeof input === "string" ? input : String(input ?? ""))
    .replace(pemPrivateKey, "[REDACTED-PRIVATE-KEY]")
    .replace(credential, "Bearer [REDACTED]")
    .replace(keyed, "$1[REDACTED]")
    .replace(/\b(?:https?|socks5?h?):\/\/[^\s/@:]+:[^\s/@]+@/gi, "[REDACTED-URL]")
    .replace(dohPathToken, "$1[REDACTED]")
    .replace(urlQuerySecret, "$1[REDACTED]");
  return s.length > limit ? s.slice(0, limit) + " [truncated]" : s;
}

export function redact(value: unknown, key = "", password = false): unknown {
  if (key && secretKey.test(key)) return "[REDACTED]";
  if (typeof value === "string") return password ? "[REDACTED]" : redactText(value);
  if (Array.isArray(value)) return value.map((item) => redact(item));
  if (value && typeof value === "object") {
    const secret = value as Record<string, any>;
    const credentialBearing = /^(proxies|socks5|vmess|vless|trojan|hysteria2?|tuic|ss|anytls|wireguard)$/i.test(String(secret.type ?? ""));
    return Object.fromEntries(Object.entries(secret).map(([k, v]) => [k, redact(v, k, credentialBearing && /^(name|server|port|type|plugin)$/.test(k) === false)]));
  }
  return value;
}

export function isLoopback(value: string): boolean {
  return value === "localhost" || value === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value);
}

/** Only loopback or a named pipe/socket is acceptable. Never resolve remote hostnames. */
export function parseController(raw: string, allowInsecureRemote: boolean): URL {
  const value = raw.trim().replace(/^https?:\/\//, "");
  if (!allowInsecureRemote && !/^(?:127\.|localhost(?::|\/|$)|\[::1\]|\.?[\/\\].*\.sock(?:$|\/)|.*\\pipe\\)/i.test(value)) {
    throw new Error("Controller must be loopback, a Unix socket, or a Windows named pipe.");
  }
  if (/^\/.*\.sock$/i.test(value)) return new URL(`http://localhost${value}`);
  if (/^\\\\.*\\pipe\\/i.test(value)) {
    const encoded = encodeURIComponent(value);
    return new URL(`http://localhost${encoded}`);
  }
  if (value.startsWith("./") || value.startsWith("/")) throw new Error("Use an absolute socket path.");
  return new URL(`http://${value}`);
}

export function assertLoopbackUrl(url: URL): void {
  if (!isLoopback(url.hostname) && !url.hostname.endsWith(".invalid")) throw new Error("Only a loopback endpoint may be contacted.");
  if (url.username || url.password) throw new Error("Do not embed credentials in controller URLs.");
}
