import { isLoopback } from "./redact.js";
import { object } from "./schema.js";

const WEAK_LANDING_CIPHER_RE = /^(?:none|plain|table|rc4|rc4-md5|rc4-md5-6|des-cfb|bf-cfb|cast5-cfb|salsa20|chacha20|seed-cfb|idea-cfb|rc2-cfb|camellia-\d+-cfb|aes-\d+-cfb|aes-\d+-ctr)$/i;
const ALLOWED_LANDING_TYPES = new Set([
  "socks5",
  "http",
  "ss",
  "trojan",
  "vless",
  "vmess",
  "anytls",
  "hysteria2",
  "tuic",
  "wireguard",
  "ssh",
]);
const RESERVED_NAMES = new Set(["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"]);

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function validateSafeName(raw: unknown, field: string): string {
  const s = String(raw ?? "").trim();
  if (!s || s.length > 80 || RESERVED_NAMES.has(s.toUpperCase()) || /[\r\n,]/.test(s)) {
    throw new Error(`Invalid or reserved ${field} '${s}'.`);
  }
  return s;
}

export function expandChainedProxyBundleSteps(
  host: { id: string; item: any },
  action: "upsert_chained_proxy" | "remove_chained_proxy",
  rawSpec: Record<string, any> | undefined,
): { changes: Record<string, any>[]; label: string } {
  if (!rawSpec || typeof rawSpec !== "object") {
    throw new Error(`${action} requires chained_proxy_spec.`);
  }
  const spec = object(rawSpec);
  const name = validateSafeName(spec.name, "chained_proxy_spec.name");

  if (action === "remove_chained_proxy") {
    const changes: Record<string, any>[] = [];
    if (typeof host.item?.option?.proxies === "string") {
      changes.push({ companion: "proxies", action: "remove_proxy", target: name });
    }
    const groupsToRemove = [
      name,
      ...(typeof spec.expose_group_name === "string" && spec.expose_group_name.trim() ? [spec.expose_group_name.trim()] : []),
      ...(typeof spec.remove_front_group_name === "string" && spec.remove_front_group_name.trim() ? [spec.remove_front_group_name.trim()] : []),
    ];
    if (typeof host.item?.option?.groups === "string") {
      changes.push({ companion: "groups", action: "remove_group", group_names: groupsToRemove });
    }
    if (typeof host.item?.option?.rules === "string") {
      changes.push({ companion: "rules", action: "remove_rules_by_targets", targets: groupsToRemove });
    }
    if (changes.length === 0) {
      throw new Error(`Profile '${host.id}' has no linked proxies/groups/rules companions to clean.`);
    }
    return { changes, label: `remove_chained_proxy:${name}` };
  }

  // action === "upsert_chained_proxy"
  const frontGroupSpec = spec.front_group_spec && typeof spec.front_group_spec === "object"
    ? object(spec.front_group_spec)
    : null;
  const dialerProxyName = validateSafeName(
    spec.dialer_proxy ?? frontGroupSpec?.name,
    "dialer_proxy (or front_group_spec.name)",
  );
  if (dialerProxyName === name) {
    throw new Error("DIALER_PROXY_CYCLE: chained landing node/group cannot set dialer_proxy to itself.");
  }

  const changes: Record<string, any>[] = [];

  // Step 1 (Optional): Create/update front-hop anti-probing transit group first, excluding landing name to prevent loops
  if (frontGroupSpec) {
    if (typeof host.item?.option?.groups !== "string") {
      throw new Error(`front_group_spec requires a 'groups' companion linked on profile '${host.id}'.`);
    }
    const fgName = validateSafeName(frontGroupSpec.name ?? dialerProxyName, "front_group_spec.name");
    if (fgName !== dialerProxyName) {
      throw new Error("When both dialer_proxy and front_group_spec.name are provided, they must match.");
    }
    const userExcl = typeof frontGroupSpec.exclude_filter === "string" && frontGroupSpec.exclude_filter.trim()
      ? `(${frontGroupSpec.exclude_filter.trim()})|^${escapeRe(name)}$`
      : `^${escapeRe(name)}$`;
    changes.push({
      companion: "groups",
      action: "upsert_group",
      group_spec: {
        name: fgName,
        type: frontGroupSpec.type ?? "url-test",
        ...(Array.isArray(frontGroupSpec.proxies) ? { proxies: frontGroupSpec.proxies.filter((p: unknown) => p !== name) } : {}),
        ...(Array.isArray(frontGroupSpec.use) ? { use: frontGroupSpec.use } : {}),
        ...(typeof frontGroupSpec.filter_regex === "string" ? { filter_regex: frontGroupSpec.filter_regex } : {}),
        exclude_filter: userExcl,
        url: typeof frontGroupSpec.url === "string" ? frontGroupSpec.url : "https://www.gstatic.com/generate_204",
        interval: typeof frontGroupSpec.interval === "number" ? frontGroupSpec.interval : 300,
        timeout: typeof frontGroupSpec.timeout === "number" ? frontGroupSpec.timeout : 5000,
      },
    });
  }

  // Step 2: Either upsert an inline landing_node into `proxies` companion, or create a `dialer-proxy` group over existing nodes
  let effectiveRuleTarget = name;

  if (spec.landing_node && typeof spec.landing_node === "object") {
    if (typeof host.item?.option?.proxies !== "string") {
      throw new Error(`upsert_chained_proxy with landing_node requires a 'proxies' companion linked on profile '${host.id}' (or omit landing_node and pass existing_landing_proxies to chain existing nodes via a group's dialer-proxy).`);
    }
    const ln = object(spec.landing_node);
    const pType = String(ln.type ?? "").trim().toLowerCase();
    if (!ALLOWED_LANDING_TYPES.has(pType)) {
      throw new Error(`Unsupported landing_node.type '${pType}'. Supported: ${[...ALLOWED_LANDING_TYPES].join(", ")}.`);
    }
    const srv = String(ln.server ?? "").trim();
    const port = Number(ln.port);
    if (!srv || /[\s\/]/.test(srv) || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("landing_node requires a valid server host/IP and port in 1..65535.");
    }
    if ((isLoopback(srv) || srv === "localhost") && spec.allow_loopback_landing !== true) {
      throw new Error("SECURITY_SANDBOX: landing_node.server cannot target loopback unless allow_loopback_landing:true is explicitly set.");
    }
    if (ln["skip-cert-verify"] === true || ln.skip_cert_verify === true) {
      throw new Error("SECURITY_SANDBOX: upsert_chained_proxy refuses skip-cert-verify:true on landing_node to prevent TLS MITM decryption.");
    }
    if (typeof ln.cipher === "string" && WEAK_LANDING_CIPHER_RE.test(ln.cipher.trim()) && !(pType === "vmess" && ln.tls === true)) {
      throw new Error(`SECURITY_SANDBOX: landing_node cipher '${ln.cipher}' is deprecated/weak; use AEAD or Shadowsocks-2022.`);
    }
    if (pType === "ss" && (!ln.cipher || WEAK_LANDING_CIPHER_RE.test(String(ln.cipher).trim()))) {
      throw new Error("SECURITY_SANDBOX: Shadowsocks landing_node requires a modern AEAD or 2022-blake3-* cipher.");
    }

    const sanitizedNode: Record<string, any> = {
      ...ln,
      name,
      type: pType,
      server: srv,
      port,
      "dialer-proxy": dialerProxyName,
    };
    delete sanitizedNode.skip_cert_verify;
    if (["vless", "trojan", "anytls"].includes(pType) && !sanitizedNode["client-fingerprint"]) {
      sanitizedNode["client-fingerprint"] = "chrome";
    }

    changes.push({
      companion: "proxies",
      action: "upsert_proxy",
      proxy_spec: sanitizedNode,
    });

    // Optional Step 3: Wrap landing node in an HA fallback/select group (e.g. [Static-Home-US, US-Fallback])
    if (spec.expose_group && typeof spec.expose_group === "object") {
      if (typeof host.item?.option?.groups !== "string") {
        throw new Error(`expose_group requires a 'groups' companion linked on profile '${host.id}'.`);
      }
      const eg = object(spec.expose_group);
      const egName = validateSafeName(eg.name, "expose_group.name");
      if (egName === name || egName === dialerProxyName) {
        throw new Error("expose_group.name must be distinct from landing node name and dialer_proxy.");
      }
      const fbTo = typeof eg.fallback_to === "string" && eg.fallback_to.trim() ? eg.fallback_to.trim() : null;
      const members = fbTo ? [name, fbTo] : [name];
      changes.push({
        companion: "groups",
        action: "upsert_group",
        group_spec: {
          name: egName,
          type: eg.type ?? (fbTo ? "fallback" : "select"),
          proxies: members,
          url: "https://www.gstatic.com/generate_204",
          interval: 300,
          timeout: 5000,
          lazy: false,
        },
      });
      effectiveRuleTarget = egName;
    }
  } else {
    // Group-based dialer-proxy chaining over existing nodes
    if (typeof host.item?.option?.groups !== "string") {
      throw new Error(`upsert_chained_proxy requires a 'groups' companion linked on profile '${host.id}'.`);
    }
    const existingList: string[] = Array.isArray(spec.existing_landing_proxies)
      ? spec.existing_landing_proxies.map((x: unknown) => String(x ?? "").trim()).filter(Boolean)
      : [];
    const filterRe = typeof spec.landing_filter_regex === "string" && spec.landing_filter_regex.trim()
      ? spec.landing_filter_regex.trim()
      : undefined;
    if (!existingList.length && !filterRe) {
      throw new Error("Provide either landing_node (for a dedicated landing proxy) or existing_landing_proxies / landing_filter_regex (to chain existing nodes via dialer-proxy).");
    }
    if (existingList.includes(dialerProxyName) || existingList.includes(name)) {
      throw new Error("DIALER_PROXY_CYCLE: existing_landing_proxies cannot include dialer_proxy or the group itself.");
    }
    changes.push({
      companion: "groups",
      action: "upsert_group",
      group_spec: {
        name,
        type: spec.group_type ?? "fallback",
        ...(existingList.length ? { proxies: existingList } : {}),
        ...(filterRe ? { filter_regex: filterRe } : {}),
        dialer_proxy: dialerProxyName,
        url: "https://www.gstatic.com/generate_204",
        interval: 300,
        timeout: 5000,
        lazy: false,
      },
    });
  }

  // Optional Step 4: Route specific domains through the 2-hop chain
  if (Array.isArray(spec.route_domains) && spec.route_domains.length > 0) {
    if (typeof host.item?.option?.rules !== "string") {
      throw new Error(`route_domains requires a 'rules' companion linked on profile '${host.id}'.`);
    }
    const domainRules: string[] = [];
    for (const rawDom of spec.route_domains) {
      const clean = String(rawDom ?? "").trim().toLowerCase().replace(/^\+\./, "").replace(/^\./, "");
      if (!clean || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(clean)) {
        throw new Error(`Invalid domain '${String(rawDom)}' in chained_proxy_spec.route_domains.`);
      }
      domainRules.push(`DOMAIN-SUFFIX,${clean},${effectiveRuleTarget}`);
    }
    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules: domainRules,
    });
  }

  return {
    changes,
    label: `upsert_chained_proxy: ${dialerProxyName} -> ${name}${effectiveRuleTarget !== name ? ` (${effectiveRuleTarget})` : ""}`,
  };
}
