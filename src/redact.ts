const secretKey = /^(secret|password|passwd|token|authorization|proxy-authorization|private-key|api[-_]?key|webdav-password|webdav-username|uuid|pre-shared-key|auth-str|auth|psk|username)$/i;
const credential = /\bBearer\s+[^\s"']+/gi;
const keyed = /((?:secret|password|passwd|username|token|uuid|auth[-_](?:str|key)|webdav[-_](?:password|username)|private[-_]key|pre[-_]shared[-_]key)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}]+)/gi;
const dohPathToken = /(\bhttps?:\/\/[^\s"'#?]+\/dns-query\/)[A-Za-z0-9._~-]{8,}/gi;
const urlQuerySecret = /([?&](?:token|access_token|api_key|apikey|key|auth|secret|password|passwd|sign|signature|sig|jwt)=)[^&#\s"']+/gi;
const compactProxyCreds = /\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+:\d{2,5}):[^\s:'",;]+:[^\s'",;]+/gi;
const pemPrivateKey = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

/**
 * Single-enterprise ICANN Brand TLDs (such as `.microsoft` used by `copilot.cloud.microsoft`
 * and `m365.cloud.microsoft`) that safely scope `drain_domains` to one vendor, whereas
 * generic/country public TLDs (`com`, `net`, `org`, `cn`, `ai`, `io`, etc.) remain forbidden.
 */
export const SINGLE_BRAND_ICANN_TLDS = new Set([
  "microsoft",
  "google",
  "bing",
  "azure",
  "office",
  "windows",
  "skype",
  "apple",
  "youtube",
  "aws",
  "amazon",
  "meta",
]);

export function isAllowedDrainSuffix(cleanHostname: string): boolean {
  const clean = cleanHostname.trim().toLowerCase().replace(/\.$/, "");
  if (!clean) return false;
  return clean.includes(".") || SINGLE_BRAND_ICANN_TLDS.has(clean);
}

/** Prefer credentials at the parser level. This is the boundary for arbitrary diagnostics. */
export function redactText(input: unknown, limit = 6000): string {
  const s = (typeof input === "string" ? input : String(input ?? ""))
    .replace(pemPrivateKey, "[REDACTED-PRIVATE-KEY]")
    .replace(credential, "Bearer [REDACTED]")
    .replace(keyed, "$1[REDACTED]")
    .replace(/\b(?:https?|socks5?h?):\/\/[^\s/@:]+:[^\s/@]+@/gi, "[REDACTED-URL]")
    .replace(compactProxyCreds, "$1:[REDACTED]:[REDACTED]")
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

/**
 * Strictly RFC1918 IPv4 (10/8, 172.16/12, 192.168/16) or IPv6 ULA (fc00::/7) literal.
 * Never accepts domain names (preventing DNS rebinding), 0.0.0.0, or public IPs.
 */
export function isPrivateLanHost(value: string): boolean {
  const clean = value.trim().replace(/^\[|\]$/g, "").toLowerCase();
  const v4 = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const oct = [Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4])];
    if (oct.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    if (oct[0] === 10) return true;
    if (oct[0] === 192 && oct[1] === 168) return true;
    if (oct[0] === 172 && oct[1] >= 16 && oct[1] <= 31) return true;
    return false;
  }
  if (clean.includes(":") && /^f[cd][0-9a-f]{0,2}:[0-9a-f:]+$/i.test(clean)) {
    return true;
  }
  return false;
}

/** Only loopback (or private RFC1918 LAN when allowLanReadOnly is explicitly opted in) or a named pipe/socket is acceptable. */
export function parseController(raw: string, allowInsecureRemote: boolean, allowLanReadOnly = false): URL {
  const value = raw.trim().replace(/^https?:\/\//, "");
  if (!allowInsecureRemote && !/^(?:127\.|localhost(?::|\/|$)|\[::1\]|\.?[\/\\].*\.sock(?:$|\/)|.*\\pipe\\)/i.test(value)) {
    if (allowLanReadOnly) {
      const candidate = new URL(`http://${value}`);
      if (isPrivateLanHost(candidate.hostname)) return candidate;
    }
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

export function assertLoopbackUrl(url: URL, allowLanReadOnly = false): void {
  const okHost = isLoopback(url.hostname) || url.hostname.endsWith(".invalid") || (allowLanReadOnly && isPrivateLanHost(url.hostname));
  if (!okHost) throw new Error("Only a loopback endpoint (or private RFC1918 LAN gateway with CLASH_VERGE_ALLOW_LAN_READONLY=1) may be contacted.");
  if (url.username || url.password) throw new Error("Do not embed credentials in controller URLs.");
}
