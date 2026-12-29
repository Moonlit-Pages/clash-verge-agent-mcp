import { isIP } from "node:net";
import { parseDocument, isMap, isSeq, isScalar, type Document } from "yaml";

export const emptyConfig = () => ({ mode: "rule", "allow-lan": false, "mixed-port": 7897 });
export const stringArray = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
export const object = (value: unknown): Record<string, any> => value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, any> : {};

export function parseConfig(text: string): { data: Record<string, any>; doc: Document.Parsed } {
  if (Buffer.byteLength(text, "utf8") > 8 * 1024 * 1024) throw new Error("YAML exceeds the 8 MiB editing limit.");
  const doc = parseDocument(text, { merge: true, uniqueKeys: true });
  if (doc.errors.length) throw new Error(doc.errors.slice(0, 4).map((e) => e.message).join("\n"));
  if (doc.contents === null) {
    const empty = parseDocument("{}");
    return { data: {}, doc: empty };
  }
  const data = doc.toJS({ maxAliasCount: 128 });
  if (!isMap(doc.contents) || data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("Configuration must be a YAML mapping.");
  }
  return { data, doc };
}

export function serializeConfig(data: Record<string, any>, proto?: string): string {
  const map = parseDocument("{}");
  map.contents = map.createNode(data) as any;
  return `${map.toString({ indent: 2, lineWidth: 0, singleQuote: true }).trimEnd()}\n`;
}
const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function splitTopLevelRule(rule: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let depth = 0;
  for (let i = 0; i < rule.length; i++) {
    const ch = rule[i];
    if (ch === "(") { depth++; cur += ch; }
    else if (ch === ")") { if (depth > 0) depth--; cur += ch; }
    else if (ch === "," && depth === 0) { parts.push(cur.trim()); cur = ""; }
    else cur += ch;
  }
  parts.push(cur.trim());
  return parts;
}

export interface Finding { code: string; level: string; message: string; path?: string; }
const nonGlobalModes = new Set(["rule", "direct"]);
const groupTypes = new Set(["select", "url-test", "fallback", "load-balance", "relay"]);
const defaultPrivate = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"];
const privateCidr = (cidr: string, family: number) => isIP(cidr.split("/")[0]) === family && /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(cidr);
const isDomain = (domain: string) => domain === "localhost" || isIP(domain) > 0 || /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i.test(domain);

/** Static policy model, deliberately narrower than mihomo's full parser. Core deep-test remains required. */
export function validateConfig(data: Record<string, any>): Finding[] {
  const findings: Finding[] = [];
  const fail = (code: string, message: string, path?: string) => findings.push({ code, level: "error", message, path });
  const warning = (code: string, message: string, path?: string) => findings.push({ code, level: "warning", message, path });
  const mode = typeof data.mode === "string" ? data.mode : (data.mode == null ? "rule" : "");
  if (!nonGlobalModes.has(mode)) fail("MODE_NOT_SAFE", "mode must be rule or direct; global needs a separately reviewed plan.", "mode");
  if (data["allow-lan"] !== undefined && typeof data["allow-lan"] !== "boolean") fail("INVALID_TYPE", "allow-lan must be boolean.", "allow-lan");
  if (data["allow-lan"] === true) warning("LAN_LISTENER", "Existing LAN listener is enabled; this candidate does not enable it.");
  for (const key of ["mixed-port", "port", "socks-port"]) {
    if (data[key] !== undefined && (!Number.isInteger(data[key]) || data[key] < 1 || data[key] > 65535)) fail("INVALID_PORT", `${key} must be an integer in 1..65535.`, key);
  }
  const controller = data["external-controller"];
  if (controller !== undefined && (typeof controller !== "string" || !/^(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(controller))) {
    fail("REMOTE_CONTROLLER", "The candidate controller must be loopback. Existing remote controls are not accepted.", "external-controller");
  }
  if (data["external-controller"] === "" || (typeof data["external-controller-tls"] === "string" && data["external-controller-tls"] !== "")) fail("REMOTE_CONTROLLER", "TLS or empty controller endpoint required review.");
  for (const k of ["external-controller-unix", "external-controller-pipe"]) {
    if (data[k] !== undefined && (typeof data[k] !== "string" || (!data[k].startsWith("/") && !data[k].startsWith("\\\\.\\pipe\\")))) fail("INVALID_PIPE", "IPC endpoint must be absolute or a named pipe.", k);
  }
  const tun = data.tun;
  if (tun !== undefined && tun !== null && (typeof tun !== "object" || Array.isArray(tun) || (tun.enable !== undefined && typeof tun.enable !== "boolean"))) fail("INVALID_TUN", "tun must be a mapping, enable boolean.", "tun");
  if (data.ipv6 !== undefined && typeof data.ipv6 !== "boolean") fail("INVALID_TYPE", "ipv6 must be boolean.", "ipv6");
  if (data.ipv6 === true) warning("IPV6_ON", "IPv6 is enabled; check AAAA and interface selection; enabling a switch does not force physical IPv6.", "ipv6");
  if (object(tun)["auto-route"] === true && object(tun).enable === true) warning("CAPTURE_ROUTE", "TUN will capture public IPv4/v6 routes; keep LAN and loopback in the chosen route policy.", "tun");
  if (object(tun)["auto-route"] === true && object(tun)["strict-route"] !== true) {
    warning("SOFT_TUN_ROUTE", "auto-route without strict-route may leave OS routes outside TUN; verify egress, not just the switch.", "tun");
  }
  if (data["bind-address"] === true || (typeof data["bind-address"] === "string" && !isIP(data["bind-address"])) || data["bind-address"] === "0.0.0.0") fail("INVALID_TYPE", "bind-address use only a loopback literal.", "bind-address");
  if (data["redir-port"] !== undefined || data["tproxy-port"] !== undefined) warning("TRANSPARENT_PROXY", "Existing transparent-proxy listeners require firewall policy review.");
  if (data["routing-mark"] !== undefined) warning("ROUTING_MARK", "Outbound routing-mark can bypass the default route or interfere with local services.");
  if (data["interface-name"] !== undefined) warning("INTERFACE_PIN", "Existing outbound interface pin may break when changing networks; not altered automatically.");

  const proxies = data.proxies ?? [];
  if (!Array.isArray(proxies)) fail("INVALID_PROXIES", "proxies must be a list.", "proxies");
  const eligible = new Map<string, Set<string>>();
  const weights = new Map<string, number[]>();
  const add = (name: string, types: string[], weight: unknown = 1) => {
    if (!eligible.has(name)) eligible.set(name, new Set(types));
    else for (const t of types) eligible.get(name)!.add(t);
    if (typeof weight === "number" && Number.isFinite(weight) && weight > 0) {
      if (!weights.has(name)) weights.set(name, []);
      weights.get(name)!.push(weight);
    }
  };
  add("DIRECT", ["DIRECT"]); add("REJECT", ["REJECT"]); add("PASS", ["PASS"]);
  if (Array.isArray(proxies)) for (const [i, proxy] of proxies.entries()) {
    if (!proxy || typeof proxy !== "object" || Array.isArray(proxy) || typeof proxy.name !== "string" || !proxy.name.trim() || typeof proxy.type !== "string") {
      fail("INVALID_PROXY", "Each proxy needs a nonempty name and a type.", `proxies[${i}]`); continue;
    }
    if (!["ss", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "socks5", "http", "anytls", "ssh", "wireguard"].includes(proxy.type.toLowerCase())) {
      warning("PROXY_TYPE_UNVERIFIED", `Proxy type ${proxy.type} requires a core deep-test before deployment.`, `proxies[${i}]`);
      add(proxy.name, [proxy.type.toUpperCase()]);
      continue;
    }
    if (typeof proxy.server !== "string" || !proxy.server.trim() || !Number.isInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) fail("INVALID_PROXY_ENDPOINT", "Proxy needs server and a port in 1..65535.", `proxies[${i}]`);
    if (proxy.server && (isIP(proxy.server) > 0 || proxy.server === "localhost")) warning("LITERAL_IP_OUTBOUND", "Literal IP can expose the exit or mix with DNS egress; assess against the account's expected environment.", `proxies[${i}].server`);
    add(proxy.name, [proxy.type.toUpperCase()]);
  }

  let policy: string[] = [];
  for (const [name] of eligible) policy.push(name);
  const declaredProviders = new Set<string>();
  if (data["proxy-providers"] !== undefined) {
    if (typeof data["proxy-providers"] === "object" && data["proxy-providers"] && !Array.isArray(data["proxy-providers"])) {
      for (const [n, p] of Object.entries(data["proxy-providers"])) {
        if (!n || !p) fail("INVALID_PROVIDER", "Invalid provider entry.", "proxy-providers");
        else { declaredProviders.add(n); add(n, ["GROUP"], (p as any).weight); policy.push(n); }
        if ((p as any)?.path || (p as any)?.url) warning("PROVIDER_NEEDS_CORE", "Provider-backed candidates need pre-fetched provider files and core validation; static model does not prove membership.", `proxy-providers.${n}`);
      }
    } else fail("INVALID_PROVIDER", "proxy-providers must be a mapping.", "proxy-providers");
  }
  const groupMap = new Map<string, any>();
  const groups = data["proxy-groups"] ?? [];
  if (!Array.isArray(groups)) fail("INVALID_GROUPS", "proxy-groups must be a list.", "proxy-groups");
  if (Array.isArray(groups)) for (const [i, group] of groups.entries()) {
    const hasProxies = Array.isArray(group?.proxies);
    const hasUse = Array.isArray(group?.use);
    const includeAll = group?.["include-all"] === true || group?.["include-all-proxies"] === true || group?.["include-all-providers"] === true;
    if (!group || typeof group !== "object" || Array.isArray(group) || typeof group.name !== "string" || !group.name.trim() || typeof group.type !== "string" || (!hasProxies && !hasUse && !includeAll)) {
      fail("INVALID_GROUP", "Each proxy-group needs name, type, and proxies or use/include-all.", `proxy-groups[${i}]`); continue;
    }
    if (groupMap.has(group.name) || (Array.isArray(proxies) && proxies.some((p: any) => p.name === group.name)) || ["DIRECT", "REJECT", "PASS"].includes(group.name)) {
      fail("DUPLICATE_NAME", "Names must be unique between proxies and proxy-groups.", `proxy-groups[${i}]`); continue;
    }
    if (!groupTypes.has(group.type.toLowerCase())) { fail("INVALID_GROUP_TYPE", "Only select, url-test, fallback, load-balance and relay groups are accepted.", `proxy-groups[${i}].type`); continue; }
    if (hasProxies && !group.proxies.every((x: unknown) => typeof x === "string")) { fail("INVALID_GROUP_MEMBERS", "Group proxies must be strings.", `proxy-groups[${i}].proxies`); continue; }
    if (hasUse && !group.use.every((x: unknown) => typeof x === "string")) { fail("INVALID_GROUP_MEMBERS", "Group use providers must be strings.", `proxy-groups[${i}].use`); continue; }
    const totalSources = (hasProxies ? group.proxies.length : 0) + (hasUse ? group.use.length : 0) + (includeAll ? 1 : 0);
    if (totalSources === 0) { fail("INVALID_GROUP_MEMBERS", "Group members must be nonempty via proxies, use, or include-all.", `proxy-groups[${i}]`); continue; }
    groupMap.set(group.name, group);
    add(group.name, ["GROUP"], group.weight);
    if (typeof group["dialer-proxy"] === "string") add(group.name, ["GROUP"], group.weight);
    policy.push(group.name);
  }
  for (const [name, group] of groupMap) {
    for (const [i, member] of (Array.isArray(group.proxies) ? group.proxies : []).entries()) {
      if (!eligible.has(member)) fail("UNKNOWN_MEMBER", "Group member is not a declared proxy or group.", `proxy-groups[${name}].proxies[${i}]`);
    }
    for (const [i, provName] of (Array.isArray(group.use) ? group.use : []).entries()) {
      if (!declaredProviders.has(provName)) fail("UNKNOWN_PROVIDER", "Group 'use' references an undeclared proxy-provider.", `proxy-groups[${name}].use[${i}]`);
    }
    if (group["dialer-proxy"] !== undefined && (typeof group["dialer-proxy"] !== "string" || !eligible.has(group["dialer-proxy"]) || ["DIRECT", "REJECT", "PASS"].includes(group["dialer-proxy"]) || group["dialer-proxy"] === name)) {
      fail("INVALID_DIALER", "dialer-proxy must reference another declared proxy or group (not DIRECT/REJECT/self).", `proxy-groups[${name}].dialer-proxy`);
    }
    if (group.type.toLowerCase() === "relay" && (Array.isArray(group.proxies) ? group.proxies.length : 0) < 2 && !Array.isArray(group.use)) warning("SHORT_RELAY", "A relay requires at least a first hop and a last hop.");
  }

  // Validate proxy-level dialer-proxy & detect multi-hop dialer-proxy cycles (including group containment loops)
  const dialerEdges = new Map<string, string>();
  for (const [name, group] of groupMap) {
    if (typeof group["dialer-proxy"] === "string" && eligible.has(group["dialer-proxy"])) {
      dialerEdges.set(name, group["dialer-proxy"]);
    }
  }
  if (Array.isArray(proxies)) {
    for (const [i, proxy] of proxies.entries()) {
      if (!proxy || typeof proxy !== "object" || typeof proxy.name !== "string") continue;
      if (proxy["dialer-proxy"] !== undefined) {
        const dp = proxy["dialer-proxy"];
        if (typeof dp !== "string" || !eligible.has(dp) || ["DIRECT", "REJECT", "PASS"].includes(dp) || dp === proxy.name) {
          fail("INVALID_DIALER", "Proxy dialer-proxy must reference another declared proxy or group (not DIRECT/REJECT/self).", `proxies[${i}].dialer-proxy`);
        } else {
          dialerEdges.set(proxy.name, dp);
          const frontGroup = groupMap.get(dp);
          if (frontGroup && Array.isArray(frontGroup.proxies) && frontGroup.proxies.includes(proxy.name)) {
            fail("DIALER_PROXY_CYCLE", `Proxy '${proxy.name}' dials through group '${dp}', which itself contains '${proxy.name}'.`, `proxies[${i}].dialer-proxy`);
          }
        }
      }
    }
  }
  for (const startNode of dialerEdges.keys()) {
    const visited = new Set<string>([startNode]);
    let cur = dialerEdges.get(startNode);
    while (cur) {
      if (visited.has(cur)) {
        fail("DIALER_PROXY_CYCLE", `Circular dialer-proxy chain detected involving '${startNode}' -> '${cur}'.`, `dialer-proxy[${startNode}]`);
        break;
      }
      visited.add(cur);
      const grp = groupMap.get(cur);
      if (grp && Array.isArray(grp.proxies) && grp.proxies.includes(startNode)) {
        fail("DIALER_PROXY_CYCLE", `Chained node/group '${startNode}' is reachable inside its own upstream dialer group '${cur}'.`, `dialer-proxy[${startNode}]`);
        break;
      }
      cur = dialerEdges.get(cur);
    }
  }
  if (proxies.length + groupMap.size > 5000) fail("CONFIG_TOO_LARGE", "More than 5000 outbound/group entries is outside this editor's supported size.");

  const localDomains = new Set<string>();
  for (const rule of data.rules ?? []) {
    if (typeof rule !== "string") { fail("INVALID_RULE", "Rules must be Clash policy strings."); continue; }
    const parts = splitTopLevelRule(rule.trim());
    if (parts.length < 2 || parts.some((p) => !p)) { fail("INVALID_RULE", "A rule needs a type, payload, and destination."); continue; }
    const type = parts[0].toUpperCase();
    const isMatch = type === "MATCH";
    const destination = isMatch ? parts[1] : (parts.length >= 3 ? parts[2] : parts[parts.length - 1]);
    const payload = !isMatch && parts.length >= 3 ? parts[1] : "";
    const options = isMatch ? parts.slice(2) : (parts.length >= 4 ? parts.slice(3) : []);
    if (destination === "REJECT" || destination === "REJECT-DROP") warning("BLOCK_RULE", "Block rules are preserved as-is and need scope review.");
    const expected = { "DOMAIN": 3, "DOMAIN-SUFFIX": 3, "DOMAIN-KEYWORD": 3, "DOMAIN-REGEX": 3, "DOMAIN-WILDCARD": 3, "IP-CIDR": 3, "IP-CIDR6": 3, "IP-SUFFIX": 3, "IP-ASN": 3, "GEOIP": 3, "GEOSITE": 3, "PROCESS-NAME": 3, "PROCESS-PATH": 3, "PROCESS-NAME-REGEX": 3, "PROCESS-PATH-REGEX": 3, "DST-PORT": 3, "SRC-PORT": 3, "SRC-IP-CIDR": 3, "IN-PORT": 3, "NETWORK": 3, "DSCP": 3, "RULE-SET": 3, "MATCH": 2, "AND": 3, "OR": 3, "NOT": 3 } as Record<string, number>;
    if (!(type in expected) || parts.length < expected[type]) { fail("RULE_FORMAT", "Unrecognized or incomplete rule syntax; use the target core version's syntax.", `rules[${data.rules.indexOf(rule)}]`); continue; }
    if (["AND", "OR", "NOT"].includes(type)) {
      if (!["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(destination) && !policy.includes(destination)) {
        fail("UNKNOWN_RULE_TARGET", "Undeclared destination.", `rules[${data.rules.indexOf(rule)}]`);
      } else {
        warning("NESTED_RULE", "Nested rule syntax is left to the core deep-test; check its specificity and side effects.", `rules[${data.rules.indexOf(rule)}]`);
      }
      continue;
    }
    if (["IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"].includes(type) && isIP(payload.split("/")[0]) === 0) fail("INVALID_CIDR", "CIDR rule has a non-IP prefix.");
    if (["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX"].includes(type) && (!payload || /[\s\/]/.test(payload))) fail("INVALID_DOMAIN", "Domain rule payload is empty or illegal.");
    if (type === "DOMAIN" && !isDomain(payload)) fail("INVALID_DOMAIN", "DOMAIN payload is not a hostname.", `rules[${data.rules.indexOf(rule)}]`);
    if (type === "DOMAIN-SUFFIX" && payload.startsWith("+.")) warning("RULE_SYNTAX", "DOMAIN-SUFFIX expects a suffix, not a +. prefix.");
    if (["DST-PORT", "SRC-PORT", "IN-PORT"].includes(type) && !/^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$/.test(payload)) fail("INVALID_PORT", "Rule port is not valid.");
    if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(destination)) { /* built-in target */ }
    else if (!policy.includes(destination)) fail("UNKNOWN_RULE_TARGET", "Undeclared destination.", `rules[${data.rules.indexOf(rule)}]`);
    if (options.some((opt: string) => !["no-resolve", "src", "extended-matching"].includes(opt))) warning("RULE_OPTION_UNVERIFIED", "Rule option will be checked by the chosen core.");
    if (payload) localDomains.add(payload.toLowerCase().replace(/^\+\./, "").replace(/^\./, "").replace(/^\*\./, ""));
  }
  const ruleTypes = (data.rules ?? []).map((r: any) => typeof r === "string" ? r.split(",")[0].trim().toUpperCase() : "");
  const beforeMatch = ruleTypes.indexOf("MATCH");
  if (beforeMatch >= 0 && beforeMatch !== ruleTypes.length - 1) fail("UNREACHABLE_RULES", "Rules after the first MATCH are unreachable.", `rules[${beforeMatch + 1}]`);
  if (!ruleTypes.includes("MATCH")) warning("NO_MATCH", "Without MATCH the core's implicit fallback needs verification.");
  for (const [i, r] of (data.rules ?? []).entries()) {
    if (typeof r !== "string") continue;
    const ps = r.split(/\s*,\s*/);
    if (ps[0] === "GEOIP" && ps[1]?.toUpperCase() === "LAN") warning("GEO_POLICY", "LAN geo databases can be stale or incomplete; explicit subnet rules are preferred.", `rules[${i}]`);
  }
  const firstMatch = (target: string) => { const i = (data.rules ?? []).findIndex((r: any) => typeof r === "string" && r.split(",")[0] === "MATCH" && r.split(",")[1] === target); return i; };
  const localGuard = defaultPrivate.every((cidr) => (data.rules ?? []).some((r: any) => typeof r === "string" && new RegExp(`^IP-CIDR6?\\s*,\\s*${escapeRegex(cidr)}\\s*,\\s*DIRECT\\b`, "i").test(r)));
  if (!localGuard && !(data.rules ?? []).some((r: any) => typeof r === "string" && /^GEOIP\s*,\s*LAN\s*,\s*DIRECT\b/i.test(r))) warning("LOCAL_GUARD", "Private IPv4/IPv6 direct rules not detected. Verify LAN and loopback remain direct.");
  if (!ruleTypes.includes("PROCESS-NAME") && !ruleTypes.includes("PROCESS-PATH") && object(tun).enable) warning("LOCAL_PROCESS_POLICY", "No process-specific rules observed. Review TUN scope for local services.");
  if ((data.rules ?? []).some((r: any) => typeof r === "string" && /^MATCH\s*,\s*(?!DIRECT\b)/i.test(r))) warning("NON_DIRECT_FALLBACK", "Final MATCH is not DIRECT. This is allowed only after confirming daily traffic will not be captured.");
  for (const k of ["hosts", "dns"]) if (typeof data[k] === "string") warning("UNEXPECTED_SCALAR", `${k} is expected to be a mapping.`, k);
  return findings;
}
