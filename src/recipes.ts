import { existsSync } from "node:fs";
import path from "node:path";
import { loadGeoIp, loadGeoSite, type GeoIpIndex, type GeoSiteIndex } from "./geodata.js";
import { DEV_AI_CODING_APIS, DEV_DOMESTIC_MIRROR_DOMAINS, DEV_OVERSEAS_REGISTRIES, DEV_REQUIRED_FAKE_IP_FILTERS } from "./dev_toolchain.js";
import {
  COPILOT_M365_UNIFIED_SUFFIXES,
  discoverMetaAiCandidateNodes,
  META_AI_CORE_SUFFIXES,
  META_STATIC_CDN_SUFFIXES,
  parseResidentialIspProxyInput,
  WINDOWS_UPDATE_DIRECT_SUFFIXES,
} from "./meta_copilot.js";
import { isLoopback } from "./redact.js";
import type { Vault } from "./safety.js";
import { object, splitTopLevelRule } from "./schema.js";
import { isIP } from "node:net";

export interface ServiceCatalogEntry {
  geosite: string;
  googleDirectExceptions?: boolean;
  windowsUpdateDirectExceptions?: boolean;
  extraRules: (group: string) => string[];
  fallbackDomains: string[];
}

const SERVICE_ALIASES: Record<string, string> = {
  chatgpt: "openai",
  openai: "openai",
  google: "google",
  youtube: "youtube",
  meta: "meta",
  meta_ai: "meta_ai",
  "meta-ai": "meta_ai",
  "meta.ai": "meta_ai",
  llama: "meta_ai",
  copilot: "microsoft_copilot",
  microsoft_copilot: "microsoft_copilot",
  "microsoft-copilot": "microsoft_copilot",
  m365_copilot: "microsoft_copilot",
  bing_copilot: "microsoft_copilot",
  bing: "microsoft_copilot",
  facebook: "facebook",
  instagram: "instagram",
  whatsapp: "whatsapp",
  linkedin: "linkedin",
  anthropic: "anthropic",
  claude: "anthropic",
  github: "github",
  telegram: "telegram",
  tiktok: "tiktok",
  "tiktok-us": "tiktok",
  bytedance_overseas: "tiktok",
  ip_check: "ip_check",
  "ip-check": "ip_check",
  whatismyip: "ip_check",
};

const SERVICE_CATALOG: Record<string, ServiceCatalogEntry> = {
  openai: {
    geosite: "openai",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,chatgpt.com,${g}`,
      `DOMAIN-SUFFIX,openai.com,${g}`,
      `DOMAIN-SUFFIX,oaistatic.com,${g}`,
      `DOMAIN-SUFFIX,oaiusercontent.com,${g}`,
      `DOMAIN-SUFFIX,chat.com,${g}`,
      `DOMAIN-SUFFIX,sora.com,${g}`,
      `DOMAIN-SUFFIX,ai.com,${g}`,
      `DOMAIN-SUFFIX,chatgpt.livekit.cloud,${g}`,
      `DOMAIN-SUFFIX,host.livekit.cloud,${g}`,
      `DOMAIN-SUFFIX,turn.livekit.cloud,${g}`,
      `DOMAIN-SUFFIX,auth0.com,${g}`,
      `DOMAIN-SUFFIX,client-api.arkoselabs.com,${g}`,
      `DOMAIN-SUFFIX,events.statsigapi.net,${g}`,
      `DOMAIN-SUFFIX,featuregates.org,${g}`,
      `DOMAIN-SUFFIX,intercom.io,${g}`,
      `DOMAIN-SUFFIX,intercomcdn.com,${g}`,
      `DOMAIN-SUFFIX,stripe.com,${g}`,
    ],
    fallbackDomains: [
      "+.openai.com", "+.chatgpt.com", "+.oaistatic.com", "+.oaiusercontent.com",
      "+.chat.com", "+.sora.com", "+.ai.com", "+.chatgpt.livekit.cloud", "+.host.livekit.cloud", "+.turn.livekit.cloud",
    ],
  },
  google: {
    geosite: "google",
    googleDirectExceptions: true,
    extraRules: (g) => [
      `DOMAIN-SUFFIX,google.com,${g}`,
      `DOMAIN-SUFFIX,googleapis.com,${g}`,
      `DOMAIN-SUFFIX,gstatic.com,${g}`,
      `DOMAIN-SUFFIX,googleusercontent.com,${g}`,
      `DOMAIN-SUFFIX,gmail.com,${g}`,
      `DOMAIN-SUFFIX,ampproject.org,${g}`,
    ],
    fallbackDomains: [
      "+.google.com", "+.googleapis.com", "+.gstatic.com", "+.googleusercontent.com",
      "+.googlevideo.com", "+.youtube.com", "+.ytimg.com", "+.ggpht.com", "+.gmail.com", "+.youtu.be", "+.recaptcha.net",
    ],
  },
  youtube: {
    geosite: "youtube",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,youtube.com,${g}`,
      `DOMAIN-SUFFIX,googlevideo.com,${g}`,
      `DOMAIN-SUFFIX,ytimg.com,${g}`,
      `DOMAIN-SUFFIX,youtu.be,${g}`,
      `DOMAIN-SUFFIX,ggpht.com,${g}`,
    ],
    fallbackDomains: ["+.youtube.com", "+.googlevideo.com", "+.ytimg.com", "+.youtu.be", "+.ggpht.com"],
  },
  meta: {
    geosite: "meta",
    extraRules: (g) => [
      `DOMAIN,graph.facebook.com,${g}`,
      `DOMAIN-SUFFIX,facebook.com,${g}`,
      `DOMAIN-SUFFIX,fb.com,${g}`,
      `DOMAIN-SUFFIX,fb.me,${g}`,
      `DOMAIN-SUFFIX,fbcdn.net,${g}`,
      `DOMAIN-SUFFIX,fbsbx.com,${g}`,
      `DOMAIN-SUFFIX,fbaddins.com,${g}`,
      `DOMAIN-SUFFIX,messenger.com,${g}`,
      `DOMAIN-SUFFIX,m.me,${g}`,
      `DOMAIN-SUFFIX,instagram.com,${g}`,
      `DOMAIN-SUFFIX,cdninstagram.com,${g}`,
      `DOMAIN-SUFFIX,whatsapp.com,${g}`,
      `DOMAIN-SUFFIX,whatsapp.net,${g}`,
      `DOMAIN-SUFFIX,whatsapp.biz,${g}`,
      `DOMAIN-SUFFIX,threads.net,${g}`,
      `DOMAIN-SUFFIX,oculus.com,${g}`,
      `DOMAIN-SUFFIX,oculuscdn.com,${g}`,
    ],
    fallbackDomains: [
      "+.facebook.com", "+.fbcdn.net", "+.fbsbx.com", "+.fb.com", "+.fb.me",
      "+.messenger.com", "+.instagram.com", "+.cdninstagram.com", "+.whatsapp.com", "+.whatsapp.net", "+.meta.com", "+.threads.net", "+.oculus.com",
    ],
  },
  meta_ai: {
    geosite: "meta-ai",
    extraRules: (g) => [
      "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,meta.ai)),REJECT",
      `DOMAIN-SUFFIX,meta.ai,${g}`,
      `DOMAIN-SUFFIX,metaaiusercontent.com,${g}`,
      `DOMAIN-SUFFIX,metaaivm.com,${g}`,
      `DOMAIN-SUFFIX,llama.com,${g}`,
      `DOMAIN-SUFFIX,meta.com,${g}`,
      `DOMAIN-SUFFIX,facebook.com,${g}`,
      `DOMAIN-SUFFIX,fbcdn.net,${g}`,
      `DOMAIN-SUFFIX,instagram.com,${g}`,
      `DOMAIN-SUFFIX,cdninstagram.com,${g}`,
      `IP-CIDR,57.144.0.0/14,${g},no-resolve`,
      `IP-CIDR,157.240.0.0/16,${g},no-resolve`,
      `IP-CIDR,31.13.64.0/18,${g},no-resolve`,
    ],
    fallbackDomains: [
      "+.meta.ai", "+.metaaiusercontent.com", "+.metaaivm.com", "+.llama.com",
      "+.meta.com", "+.facebook.com", "+.fbcdn.net", "+.instagram.com",
    ],
  },
  microsoft_copilot: {
    geosite: "bing",
    windowsUpdateDirectExceptions: true,
    extraRules: (g) => [
      ...COPILOT_M365_UNIFIED_SUFFIXES.map((suf) => `DOMAIN-SUFFIX,${suf},${g}`),
      `DOMAIN-SUFFIX,bing.com,${g}`,
    ],
    fallbackDomains: [
      "+.microsoft", "+.microsoft.com", "+.bing.com", "+.office.com", "+.office.net",
      "+.office365.com", "+.microsoft365.com", "+.microsoftonline.com", "+.live.com",
      "+.msauth.net", "+.msftauth.net", "+.sharepoint.com",
    ],
  },
  facebook: {
    geosite: "facebook",
    extraRules: (g) => [
      `DOMAIN,graph.facebook.com,${g}`,
      `DOMAIN-SUFFIX,facebook.com,${g}`,
      `DOMAIN-SUFFIX,fb.com,${g}`,
      `DOMAIN-SUFFIX,fb.me,${g}`,
      `DOMAIN-SUFFIX,fbcdn.net,${g}`,
      `DOMAIN-SUFFIX,fbsbx.com,${g}`,
      `DOMAIN-SUFFIX,fbaddins.com,${g}`,
      `DOMAIN-SUFFIX,messenger.com,${g}`,
      `DOMAIN-SUFFIX,m.me,${g}`,
    ],
    fallbackDomains: ["+.facebook.com", "+.fbcdn.net", "+.fbsbx.com", "+.fb.com", "+.fb.me", "+.messenger.com"],
  },
  instagram: {
    geosite: "instagram",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,instagram.com,${g}`,
      `DOMAIN-SUFFIX,cdninstagram.com,${g}`,
    ],
    fallbackDomains: ["+.instagram.com", "+.cdninstagram.com"],
  },
  whatsapp: {
    geosite: "whatsapp",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,whatsapp.com,${g}`,
      `DOMAIN-SUFFIX,whatsapp.net,${g}`,
      `DOMAIN-SUFFIX,whatsapp.biz,${g}`,
    ],
    fallbackDomains: ["+.whatsapp.com", "+.whatsapp.net"],
  },
  linkedin: {
    geosite: "linkedin",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,linkedin.com,${g}`,
      `DOMAIN-SUFFIX,licdn.com,${g}`,
      `DOMAIN-SUFFIX,lnkd.in,${g}`,
      `DOMAIN-SUFFIX,linkedin.cn,${g}`,
      `DOMAIN-SUFFIX,licdn.cn,${g}`,
      `DOMAIN-SUFFIX,bizographics.com,${g}`,
    ],
    fallbackDomains: ["+.linkedin.com", "+.licdn.com", "+.lnkd.in"],
  },
  anthropic: {
    geosite: "anthropic",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,anthropic.com,${g}`,
      `DOMAIN-SUFFIX,claude.ai,${g}`,
      `DOMAIN-SUFFIX,claudeusercontent.com,${g}`,
    ],
    fallbackDomains: ["+.anthropic.com", "+.claude.ai", "+.claudeusercontent.com"],
  },
  github: {
    geosite: "github",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,github.com,${g}`,
      `DOMAIN-SUFFIX,githubusercontent.com,${g}`,
      `DOMAIN-SUFFIX,githubassets.com,${g}`,
      `DOMAIN-SUFFIX,ghcr.io,${g}`,
    ],
    fallbackDomains: ["+.github.com", "+.githubusercontent.com", "+.githubassets.com"],
  },
  telegram: {
    geosite: "telegram",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,t.me,${g}`,
      `DOMAIN-SUFFIX,telegram.org,${g}`,
      `DOMAIN-SUFFIX,telegram.me,${g}`,
      `DOMAIN-SUFFIX,tdesktop.com,${g}`,
    ],
    fallbackDomains: ["+.t.me", "+.telegram.org", "+.telegram.me"],
  },
  ip_check: {
    geosite: "",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,whatismyip.com,${g}`,
      `DOMAIN-SUFFIX,whatismyipaddress.com,${g}`,
      `DOMAIN-SUFFIX,ipip.net,${g}`,
      `DOMAIN-SUFFIX,ip.la,${g}`,
      `DOMAIN-SUFFIX,ip-cdn.com,${g}`,
      `DOMAIN-SUFFIX,ip.sb,${g}`,
      `DOMAIN-SUFFIX,ipinfo.io,${g}`,
      `DOMAIN-SUFFIX,ipify.org,${g}`,
      `DOMAIN-SUFFIX,ipapi.co,${g}`,
      `DOMAIN-SUFFIX,ifconfig.me,${g}`,
      `DOMAIN-SUFFIX,icanhazip.com,${g}`,
      `DOMAIN-SUFFIX,ipleak.net,${g}`,
      `DOMAIN-SUFFIX,browserleaks.com,${g}`,
      `DOMAIN-SUFFIX,whoer.net,${g}`,
      `DOMAIN-SUFFIX,ip-api.com,${g}`,
      `DOMAIN-SUFFIX,ipv6-test.com,${g}`,
      `DOMAIN-SUFFIX,test-ipv6.com,${g}`,
      `DOMAIN,checkip.amazonaws.com,${g}`,
    ],
    fallbackDomains: [
      "+.whatismyip.com", "+.whatismyipaddress.com", "+.ip.sb", "+.ipinfo.io",
      "+.ipify.org", "+.ipapi.co", "+.ipleak.net", "+.browserleaks.com", "+.whoer.net",
    ],
  },
  tiktok: {
    geosite: "tiktok",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,tiktok.com,${g}`,
      `DOMAIN-SUFFIX,tiktokv.com,${g}`,
      `DOMAIN-SUFFIX,tiktokcdn.com,${g}`,
      `DOMAIN-SUFFIX,tiktokcdn-us.com,${g}`,
      `DOMAIN-SUFFIX,ttwstatic.com,${g}`,
      `DOMAIN-SUFFIX,musical.ly,${g}`,
      `DOMAIN-SUFFIX,musically.com,${g}`,
      `DOMAIN-SUFFIX,muscdn.com,${g}`,
      `DOMAIN-SUFFIX,byteoversea.com,${g}`,
      `DOMAIN-SUFFIX,ibytedtos.com,${g}`,
      `DOMAIN-SUFFIX,ibyteimg.com,${g}`,
      `DOMAIN-SUFFIX,isnssdk.com,${g}`,
      `DOMAIN-SUFFIX,sgsnssdk.com,${g}`,
      `DOMAIN-SUFFIX,ipstatp.com,${g}`,
      `DOMAIN-SUFFIX,sgpstatp.com,${g}`,
      `DOMAIN-SUFFIX,ttwebview.com,${g}`,
      `DOMAIN-SUFFIX,byteigtm.com,${g}`,
      `DOMAIN-SUFFIX,ttoversea.net,${g}`,
      `DOMAIN-SUFFIX,ttdns2.com,${g}`,
      `DOMAIN-SUFFIX,bytegecko-i18n.com,${g}`,
      `DOMAIN-SUFFIX,bytefcdn-oversea.com,${g}`,
      `DOMAIN-SUFFIX,bytefcdn-ttpeu.com,${g}`,
      `DOMAIN-SUFFIX,byteintl.com,${g}`,
      `DOMAIN-SUFFIX,byteintlapi.com,${g}`,
      `DOMAIN-SUFFIX,byteintlstatic.com,${g}`,
      `DOMAIN-SUFFIX,ibytedapm.com,${g}`,
      `DOMAIN-SUFFIX,capcut.com,${g}`,
      `DOMAIN-SUFFIX,capcutapi.com,${g}`,
    ],
    fallbackDomains: [
      "+.tiktok.com", "+.tiktokv.com", "+.tiktokcdn.com", "+.tiktokcdn-us.com", "+.ttwstatic.com",
      "+.musical.ly", "+.musically.com", "+.byteoversea.com", "+.ibytedtos.com", "+.ibyteimg.com",
      "+.isnssdk.com", "+.sgsnssdk.com", "+.ipstatp.com", "+.sgpstatp.com", "+.ttwebview.com",
      "+.byteigtm.com", "+.ttoversea.net", "+.ttdns2.com", "+.bytegecko-i18n.com",
      "+.bytefcdn-oversea.com", "+.bytefcdn-ttpeu.com", "+.byteintl.com", "+.byteintlapi.com",
      "+.byteintlstatic.com", "+.ibytedapm.com", "+.capcut.com", "+.capcutapi.com",
    ],
  },
};

export const TIKTOK_EXTRA_OVERSEAS_SUFFIXES = [
  "byteoversea.com",
  "ibytedtos.com",
  "ibyteimg.com",
  "isnssdk.com",
  "sgsnssdk.com",
  "ipstatp.com",
  "sgpstatp.com",
  "ttwebview.com",
  "byteigtm.com",
  "ttoversea.net",
  "ttdns2.com",
  "bytegecko-i18n.com",
  "bytefcdn-oversea.com",
  "bytefcdn-ttpeu.com",
  "byteintl.com",
  "byteintlapi.com",
  "byteintlstatic.com",
  "ibytedapm.com",
  "musically.com",
  "capcut.com",
  "capcutapi.com",
];

export const TIKTOK_BLOCKED_REGION_RE = /🇭🇰|香港|\bHK\b|Hong\s*Kong|🇲🇴|澳门|\bMO\b|Macau|🇮🇳|印度|\bIN\b|India/i;

export const CAPTCHA_CHALLENGE_PROBES = [
  "challenges.cloudflare.com",
  "hagen.challenges.cloudflare.com",
  "static.cloudflareinsights.com",
  "client-api.arkoselabs.com",
  "arkoselabs.com",
  "funcaptcha.com",
  "hcaptcha.com",
  "newassets.hcaptcha.com",
  "recaptcha.net",
  "www.recaptcha.net",
];

export const RESIDENTIAL_NODE_RE = /家宽|宽带|home|residential|isp|原生|hinet|hkt|pccw|hkbn|comcast|verizon|att|starhub|singtel/i;

export type ReputationTier = "residential_isp" | "standard_isp" | "datacenter_hosting" | "unknown";

const KNOWN_RESIDENTIAL_ASNS = new Set<number>([
  4760,  // HKT Limited (PCCW Hong Kong broadband)
  9269,  // Hong Kong Broadband Network (HKBN)
  9304,  // HGC Global Communications (HK broadband)
  3462,  // Data Communication Business Group (Chunghwa Telecom HiNet)
  9924,  // Taiwan Fixed Network / Taiwan Mobile
  4780,  // Digital United / Seednet (TW)
  7922,  // Comcast Cable Communications
  7018,  // AT&T Services
  701,   // Verizon Business / Fios
  20115, // Charter / Spectrum
  22773, // Cox Communications
  2516,  // KDDI Corporation
  17676, // SoftBank BB / Broadband
  4713,  // NTT Communications / OCN
  4766,  // Korea Telecom (KT)
  9318,  // SK Broadband
  3786,  // LG Dacom / LG Uplus
  3758,  // SingNet / Singtel
  4657,  // StarHub
  2856,  // British Telecommunications (BT)
  5089,  // Virgin Media
  3320,  // Deutsche Telekom
  3215,  // Orange S.A.
  12322, // Free SAS (Proxad)
]);

const KNOWN_DATACENTER_ASNS = new Set<number>([
  46997,  // Black Mesa Corporation
  20473,  // The Constant Company / Vultr / Choopa
  14061,  // DigitalOcean
  24940,  // Hetzner Online
  9009,   // M247 Europe
  60068,  // Datacamp Limited (CDN77)
  16276,  // OVH SAS
  16509,  // Amazon.com (AWS)
  14618,  // Amazon AES
  15169,  // Google LLC / GCP
  396982, // Google Cloud
  8075,   // Microsoft Azure
  31898,  // Oracle Cloud
  63949,  // Akamai / Linode
  13335,  // Cloudflare
  51167,  // Contabo
  36352,  // ColoCrossing
  8100,   // QuadraNet
  40676,  // Psychz Networks
  46844,  // Sharktech
  35916,  // Multacom
  21859,  // Zenlayer
  54574,  // DMIT Cloud Services
  25820,  // IT7 Networks (BandwagonHost)
  53667,  // FranTech Solutions (BuyVM)
  136787, // Packethub / Surfshark DC
  212238, // Datacamp / CDNext
  206092, // GTHost (Global Telehost Corp.)
  40065,  // CNSERVERS / Misaka
  3214,   // xTom GmbH
  53808,  // Kurun Cloud
]);

const RESIDENTIAL_ASN_ORG_RE = /\b(HKT|PCCW|HKBN|Hong Kong Broadband|HGC|SmarTone|HiNet|Chunghwa Telecom|Data Communication Business Group|Taiwan Mobile|Far EasTone|Comcast|AT&T|Verizon|Charter|Spectrum|Cox Communications|KDDI|SoftBank|OCN|So-net|Korea Telecom|KT Corp|SK Broadband|LG Uplus|SingNet|Singtel|StarHub|British Telecom|Virgin Media|Deutsche Telekom|Vodafone|Orange|Free SAS|Bell Canada|Rogers|Telstra|Optus)\b/i;

const DATACENTER_ASN_ORG_RE = /\b(GTHost|Global Telehost|Misaka|xTom|Kurun|CeraNetworks|Black Mesa|Choopa|Vultr|Constant Company|DigitalOcean|Hetzner|M247|Datacamp|CDN77|OVH|Amazon|AWS|Google Cloud|Microsoft|Oracle|Linode|Akamai Connected Cloud|Cloudflare|Contabo|ColoCrossing|QuadraNet|Psychz|Sharktech|Multacom|Zenlayer|DMIT|IT7 Networks|FranTech|RackNerd|Spartan Host|GreenCloud|LeaseWeb|HostRoyale|Alibaba|Aliyun|Tencent Cloud|UCloud|Kamatera|Scaleway|UpCloud|Hivelocity|Hostinger)\b/i;

export function classifyNodeReputation(
  nodeName: string,
  asn: number | null | undefined,
  asnOrg: string | null | undefined,
): { reputationTier: ReputationTier; reason: string } {
  const org = typeof asnOrg === "string" ? asnOrg.trim() : "";
  if (typeof asn === "number" && KNOWN_DATACENTER_ASNS.has(asn)) {
    return { reputationTier: "datacenter_hosting", reason: `ASN.mmdb AS${asn} (${org || "known hosting"}) is a datacenter/hosting provider` };
  }
  if (org && DATACENTER_ASN_ORG_RE.test(org)) {
    return { reputationTier: "datacenter_hosting", reason: `ASN.mmdb org '${org}'${asn ? ` (AS${asn})` : ""} matched datacenter/cloud hosting` };
  }
  if (typeof asn === "number" && KNOWN_RESIDENTIAL_ASNS.has(asn)) {
    return { reputationTier: "residential_isp", reason: `ASN.mmdb AS${asn} (${org || "verified ISP"}) is a residential/broadband ISP` };
  }
  if (org && RESIDENTIAL_ASN_ORG_RE.test(org)) {
    return { reputationTier: "residential_isp", reason: `ASN.mmdb org '${org}'${asn ? ` (AS${asn})` : ""} matched broadband/consumer ISP` };
  }
  if (RESIDENTIAL_NODE_RE.test(nodeName)) {
    return { reputationTier: "residential_isp", reason: `Node label indicates residential/ISP line${asn ? ` (AS${asn} ${org})` : ""}` };
  }
  if (org && /\b(Telecom|Communications|Broadband|Cable|Mobile|Cellular|ISP|Telefonica)\b/i.test(org)) {
    return { reputationTier: "standard_isp", reason: `ASN.mmdb org '${org}'${asn ? ` (AS${asn})` : ""} appears to be a telecom carrier` };
  }
  if (/\b(datacenter|hosting|vps|cloud|机房|专线|BGP)\b/i.test(nodeName)) {
    return { reputationTier: "datacenter_hosting", reason: "Node label indicates datacenter/BGP hosting" };
  }
  return { reputationTier: "unknown", reason: asn ? `ASN.mmdb AS${asn} (${org || "unclassified"})` : "No exit ASN metadata available" };
}

export const DEFAULT_IP_CHECK_PROBES = [
  "whatismyip.com",
  "www.whatismyip.com",
  "whatismyipaddress.com",
  "ipip.net",
  "myip.ipip.net",
  "ip.la",
  "ip-cdn.com",
  "ip.sb",
  "ipinfo.io",
  "api.ipify.org",
  "ipapi.co",
  "ifconfig.me",
  "icanhazip.com",
  "ipleak.net",
  "browserleaks.com",
  "whoer.net",
  "ipv6-test.com",
  "test-ipv6.com",
  "checkip.amazonaws.com",
];

const DEFAULT_FAKE_IP_FILTER = [
  "*.lan",
  "*.local",
  "*.arpa",
  "time.*.com",
  "ntp.*.com",
  "+.market.xiaomi.com",
  "localhost.ptlogin2.qq.com",
  "*.msftncsi.com",
  "www.msftconnecttest.com",
];

const ALL_PRIVATE_GUARD_RULES = [
  "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
  "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
  "IP-CIDR6,::1/128,DIRECT,no-resolve",
  "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
  "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
];

export async function expandPolicyRecipe(
  out: Vault,
  recipeName: string,
  spec: Record<string, any> | undefined,
): Promise<{ changes: Record<string, any>[]; label: string }> {
  if (!spec || typeof spec !== "object") throw new Error(`Recipe '${recipeName}' requires recipe_spec.`);

  if (recipeName === "service_egress") {
    const rawServices: string[] = Array.isArray(spec.services) ? spec.services.map((s: unknown) => String(s ?? "").trim().toLowerCase()).filter(Boolean) : [];
    if (!rawServices.length || rawServices.length > 12) throw new Error("service_egress requires 1..12 service names in recipe_spec.services.");
    const groupName = String(spec.group_name ?? "").trim();
    if (!groupName || !/^[A-Za-z0-9_\u4e00-\u9fa5 -]{1,80}$/.test(groupName)) throw new Error("service_egress requires a valid recipe_spec.group_name.");
    const groupType = spec.group_type ?? "fallback";
    if (!["fallback", "url-test", "select", "load-balance"].includes(groupType)) throw new Error("Invalid group_type in service_egress.");

    const geo: GeoSiteIndex | undefined = await loadGeoSite(out.paths.root);
    const rules: string[] = [];
    const fallbackDomains: string[] = [];
    const seenRules = new Set<string>();
    const seenDomains = new Set<string>();
    const pushRule = (r: string) => { if (!seenRules.has(r)) { seenRules.add(r); rules.push(r); } };
    const pushDomain = (d: string) => { if (!seenDomains.has(d)) { seenDomains.add(d); fallbackDomains.push(d); } };

    const preserveGoogleDirect = spec.preserve_google_direct !== false;
    const resolvedEntries: Array<{ key: string; entry?: ServiceCatalogEntry }> = [];
    for (const raw of rawServices) {
      const canonical = SERVICE_ALIASES[raw] ?? raw;
      const catalogEntry = SERVICE_CATALOG[canonical];
      if (!catalogEntry) {
        if (!/^[a-z0-9!@_-]{2,64}$/.test(canonical)) throw new Error(`Unknown service or invalid geosite name '${raw}'.`);
        if (geo && !geo.categories.has(canonical.split("@")[0])) {
          throw new Error(`Unknown service '${raw}' and GEOSITE category '${canonical}' does not exist in local geosite.dat.`);
        }
        resolvedEntries.push({ key: canonical });
      } else {
        resolvedEntries.push({ key: canonical, entry: catalogEntry });
      }
    }

    if (preserveGoogleDirect && resolvedEntries.some((e) => e.entry?.googleDirectExceptions)) {
      pushRule("DOMAIN,dl.google.com,DIRECT");
      pushRule("DOMAIN,mtalk.google.com,DIRECT");
      pushRule("DOMAIN-SUFFIX,googletraveladservices.com,DIRECT");
    }
    if (resolvedEntries.some((e) => e.entry?.windowsUpdateDirectExceptions)) {
      for (const wu of WINDOWS_UPDATE_DIRECT_SUFFIXES) {
        pushRule(`DOMAIN-SUFFIX,${wu},DIRECT`);
      }
    }

    for (const item of resolvedEntries) {
      if (item.entry) {
        if (item.entry.geosite && (!geo || geo.categories.has(item.entry.geosite))) {
          pushRule(`GEOSITE,${item.entry.geosite},${groupName}`);
        }
        for (const r of item.entry.extraRules(groupName)) pushRule(r);
        for (const d of item.entry.fallbackDomains) pushDomain(d);
      } else {
        pushRule(`GEOSITE,${item.key},${groupName}`);
      }
    }

    if (Array.isArray(spec.extra_domains)) {
      for (const dom of spec.extra_domains) {
        const clean = String(dom ?? "").trim().toLowerCase().replace(/^\+\./, "").replace(/^\./, "");
        if (!clean || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(clean)) {
          throw new Error(`Invalid domain '${String(dom)}' in extra_domains.`);
        }
        pushRule(`DOMAIN-SUFFIX,${clean},${groupName}`);
        pushDomain(`+.${clean}`);
      }
    }

    const groupStep: Record<string, any> = {
      companion: "groups",
      action: "upsert_group",
      group_spec: {
        name: groupName,
        type: groupType,
        ...(Array.isArray(spec.proxies) && spec.proxies.length ? { proxies: spec.proxies } : {}),
        ...(Array.isArray(spec.use) && spec.use.length ? { use: spec.use } : {}),
        ...(typeof spec.filter_regex === "string" && spec.filter_regex ? { filter_regex: spec.filter_regex } : {}),
        url: typeof spec.url === "string" && spec.url ? spec.url : "https://www.gstatic.com/generate_204",
        interval: typeof spec.interval === "number" ? spec.interval : 300,
        timeout: typeof spec.timeout === "number" ? spec.timeout : 5000,
        ...(typeof spec.lazy === "boolean" ? { lazy: spec.lazy } : { lazy: false }),
      },
    };

    const rulesStep: Record<string, any> = {
      companion: "rules",
      action: "prepend_rules",
      rules,
    };

    const changes: Record<string, any>[] = [groupStep, rulesStep];

    if (spec.configure_dns !== false) {
      const upstreamUrls: string[] = Array.isArray(spec.doh_fallbacks) && spec.doh_fallbacks.length
        ? spec.doh_fallbacks
        : [`https://1.1.1.1/dns-query#${groupName}`, `https://8.8.8.8/dns-query#${groupName}`];
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          enable: true,
          ipv6: spec.ipv6 ?? true,
          "enhanced-mode": "fake-ip",
          "fake-ip-range": "198.18.0.1/16",
          "fake-ip-range6": "2001:2::0/64",
          "fake-ip-filter-mode": "blacklist",
          "fake-ip-filter": DEFAULT_FAKE_IP_FILTER,
          "use-hosts": true,
          "respect-rules": false,
          "default-nameserver": ["223.5.5.5", "119.29.29.29"],
          nameserver: ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query", "223.5.5.5"],
          fallback: upstreamUrls,
          "fallback-filter": {
            geoip: true,
            "geoip-code": "CN",
            ipcidr: ["240.0.0.0/4", "0.0.0.0/32"],
            ...(fallbackDomains.length ? { domain: fallbackDomains } : {}),
          },
        },
      });
    }

    return {
      changes,
      label: `recipe:service_egress (${rawServices.join(",")} -> ${groupName})`,
    };
  }

  if (recipeName === "tun_safe_guard") {
    const processes: string[] = Array.isArray(spec.processes) ? spec.processes.map((p: unknown) => String(p ?? "").trim()).filter(Boolean) : [];
    if (processes.length > 20) throw new Error("tun_safe_guard accepts at most 20 process names.");
    for (const proc of processes) {
      if (!/^[A-Za-z0-9_. -]{1,80}$/.test(proc)) throw new Error(`Invalid process basename '${proc}' in tun_safe_guard.`);
    }
    const extraCidrs: string[] = Array.isArray(spec.extra_direct_cidrs) ? spec.extra_direct_cidrs.map((c: unknown) => String(c ?? "").trim()).filter(Boolean) : [];
    for (const cidr of extraCidrs) {
      if (!/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(cidr)) throw new Error(`Invalid CIDR '${cidr}' in extra_direct_cidrs.`);
    }
    const rules: string[] = [
      ...processes.map((p) => `PROCESS-NAME,${p},DIRECT`),
      ...ALL_PRIVATE_GUARD_RULES,
      ...extraCidrs.map((c) => `${c.includes(":") ? "IP-CIDR6" : "IP-CIDR"},${c},DIRECT,no-resolve`),
    ];
    const changes: Record<string, any>[] = [
      {
        companion: "rules",
        action: "prepend_rules",
        rules,
      },
    ];
    if (spec.configure_fake_ip_filter === true) {
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          "fake-ip-filter-mode": "blacklist",
          "fake-ip-filter": DEFAULT_FAKE_IP_FILTER,
        },
      });
    }
    return {
      changes,
      label: `recipe:tun_safe_guard (${processes.length} processes + RFC1918/v6 LAN guards)`,
    };
  }

  if (recipeName === "cloudflare_human_friendly") {
    const browsingGroup = String(spec.browsing_group ?? "Proxy").trim();
    if (!browsingGroup || !/^[A-Za-z0-9_\u4e00-\u9fa5 -]{1,80}$/.test(browsingGroup)) {
      throw new Error("cloudflare_human_friendly requires a valid browsing_group.");
    }
    const removeConflictRules: string[] = Array.isArray(spec.remove_conflict_rules)
      ? spec.remove_conflict_rules.map((r: unknown) => String(r ?? "").trim()).filter(Boolean)
      : [];
    const challengeRules = [
      `DOMAIN-SUFFIX,challenges.cloudflare.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,cloudflareinsights.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,arkoselabs.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,funcaptcha.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,hcaptcha.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,recaptcha.net,${browsingGroup}`,
    ];
    const changes: Record<string, any>[] = [];

    if (typeof spec.residential_group_name === "string" && spec.residential_group_name.trim()) {
      const rName = spec.residential_group_name.trim();
      changes.push({
        companion: "groups",
        action: "upsert_group",
        group_spec: {
          name: rName,
          type: spec.group_type ?? "fallback",
          filter_regex: typeof spec.filter_regex === "string" && spec.filter_regex
            ? spec.filter_regex
            : "家宽|home|residential|原生|HKT|HiNet",
          url: "https://www.gstatic.com/generate_204",
          interval: 300,
          timeout: 5000,
          lazy: false,
        },
      });
    }

    if (removeConflictRules.length > 0) {
      changes.push({
        companion: "rules",
        action: "remove_rules",
        rules: removeConflictRules,
      });
    }
    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules: challengeRules,
    });

    if (spec.prefer_ipv4_dns !== false) {
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          ipv6: false,
        },
      });
    }

    return {
      changes,
      label: `recipe:cloudflare_human_friendly (unify challenge domains -> ${browsingGroup}, dns.ipv6=false)`,
    };
  }

  if (recipeName === "browser_privacy_shield") {
    const quicPolicy = String(spec.quic_policy ?? "reject_domains");
    if (!["reject_domains", "reject_all", "off"].includes(quicPolicy)) {
      throw new Error("browser_privacy_shield quic_policy must be 'reject_domains', 'reject_all', or 'off'.");
    }
    const blockWebrtcStun = spec.block_webrtc_stun !== false;
    const rules: string[] = [];
    const seen = new Set<string>();
    const push = (r: string) => { if (!seen.has(r)) { seen.add(r); rules.push(r); } };

    if (quicPolicy === "reject_all") {
      push("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
    } else if (quicPolicy === "reject_domains") {
      const geo: GeoSiteIndex | undefined = await loadGeoSite(out.paths.root);
      const rawGeosites: string[] = Array.isArray(spec.quic_geosites)
        ? spec.quic_geosites.map((s: unknown) => String(s ?? "").trim().toLowerCase()).filter(Boolean)
        : [];
      for (const gs of rawGeosites) {
        const canonical = SERVICE_ALIASES[gs] ?? gs;
        if (!/^[a-z0-9!@_-]{2,64}$/.test(canonical)) throw new Error(`Invalid geosite '${gs}' in quic_geosites.`);
        if (geo && !geo.categories.has(canonical.split("@")[0])) {
          throw new Error(`GEOSITE category '${canonical}' in quic_geosites does not exist in local geosite.dat.`);
        }
        push(`AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,${canonical})),REJECT`);
      }
      const rawDomains: string[] = Array.isArray(spec.quic_domains)
        ? spec.quic_domains.map((d: unknown) => String(d ?? "").trim().toLowerCase().replace(/^\+\./, "").replace(/^\./, "")).filter(Boolean)
        : (rawGeosites.length === 0 ? ["chatgpt.com", "openai.com", "claude.ai", "challenges.cloudflare.com"] : []);
      for (const dom of rawDomains) {
        if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(dom)) {
          throw new Error(`Invalid domain '${dom}' in quic_domains.`);
        }
        push(`AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${dom})),REJECT`);
      }
    }

    if (blockWebrtcStun) {
      const ports: number[] = Array.isArray(spec.stun_ports) && spec.stun_ports.length > 0
        ? spec.stun_ports.map((p: unknown) => Number(p))
        : [3478, 5349, 19302];
      for (const pt of ports) {
        if (!Number.isInteger(pt) || pt < 1 || pt > 65535) throw new Error(`Invalid STUN port '${String(pt)}'.`);
        push(`AND,((NETWORK,UDP),(DST-PORT,${pt})),REJECT`);
      }
    }

    if (rules.length === 0) {
      throw new Error("browser_privacy_shield produced zero rules; enable quic_policy or block_webrtc_stun.");
    }

    const changes: Record<string, any>[] = [
      {
        companion: "rules",
        action: "prepend_rules",
        rules,
      },
    ];
    if (spec.prefer_ipv4_dns === true) {
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: { ipv6: false },
      });
    }
    return {
      changes,
      label: `recipe:browser_privacy_shield (quic=${quicPolicy}, webrtc_stun=${blockWebrtcStun}, ${rules.length} compound rules)`,
    };
  }

  if (recipeName === "multi_provider_federation") {
    const idx = await out.profileIndex();
    const hostUid = (typeof spec.profile === "string" && spec.profile.trim()) ? spec.profile.trim() : idx.current;
    if (!hostUid) throw new Error("No current profile for multi_provider_federation.");
    const hostItem = idx.items.find((i: any) => i.uid === hostUid);
    if (!hostItem) throw new Error(`Host profile '${hostUid}' not found.`);

    const fedName = String(spec.federation_group_name ?? "Federated-HA").trim();
    const priName = String(spec.primary_group_name ?? `${fedName}-Primary`).trim();
    const bakName = String(spec.backup_group_name ?? `${fedName}-Backup`).trim();
    if (!fedName || new Set([fedName, priName, bakName]).size !== 3) {
      throw new Error("federation_group_name, primary_group_name, and backup_group_name must be non-empty and distinct.");
    }

    const changes: Record<string, any>[] = [];
    const backupNodeNames: string[] = [];
    const backupBootstrapDomains = new Set<string>();

    if (typeof spec.backup_profile === "string" && spec.backup_profile.trim()) {
      const bakUid = spec.backup_profile.trim();
      if (bakUid === hostUid) throw new Error("backup_profile must differ from the active primary profile.");
      const bakItem = idx.items.find((i: any) => i.uid === bakUid && ["local", "remote"].includes(i.type));
      if (!bakItem) throw new Error(`backup_profile '${bakUid}' is not a registered local or remote profile.`);
      if (typeof hostItem.option?.proxies !== "string") {
        throw new Error(`multi_provider_federation with backup_profile requires a 'proxies' companion linked on profile '${hostUid}'.`);
      }

      const [hostProj, bakProj] = await Promise.all([out.readProject(hostUid), out.readProject(bakUid)]);
      const existingPrimaryNames = new Set<string>(
        (Array.isArray(hostProj.data.proxies) ? hostProj.data.proxies : [])
          .map((p: any) => p?.name)
          .filter((n: unknown): n is string => typeof n === "string"),
      );
      let bakFilterRe: RegExp | null = null;
      if (typeof spec.backup_filter_regex === "string" && spec.backup_filter_regex.trim()) {
        try { bakFilterRe = new RegExp(spec.backup_filter_regex); } catch { throw new Error("Invalid backup_filter_regex."); }
      }
      const maxBackup = Math.max(1, Math.min(40, Math.trunc(spec.max_backup_nodes ?? 20)));
      const rawBakProxies: any[] = Array.isArray(bakProj.data.proxies) ? bakProj.data.proxies : [];
      for (const bp of rawBakProxies) {
        if (!bp || typeof bp !== "object" || typeof bp.name !== "string" || !bp.name.trim()) continue;
        if (bp["skip-cert-verify"] === true && spec.allow_insecure_backup !== true) continue;
        if (bakFilterRe && !bakFilterRe.test(bp.name)) continue;
        const importedName = existingPrimaryNames.has(bp.name) ? `[Backup] ${bp.name}` : bp.name;
        const cloned = { ...bp, name: importedName };
        changes.push({
          companion: "proxies",
          action: "upsert_proxy",
          proxy_spec: cloned,
        });
        backupNodeNames.push(importedName);
        if (typeof bp.server === "string" && bp.server.trim() && isIP(bp.server.trim()) === 0 && !isLoopback(bp.server.trim())) {
          backupBootstrapDomains.add(bp.server.trim().toLowerCase());
        }
        if (backupNodeNames.length >= maxBackup) break;
      }
      if (backupNodeNames.length === 0) {
        throw new Error("backup_profile yielded zero eligible nodes (check backup_filter_regex or skip-cert-verify filtering).");
      }
    }

    // Primary tier group
    const priSpec: Record<string, any> = {
      name: priName,
      type: spec.primary_group_type ?? "url-test",
      ...(Array.isArray(spec.primary_proxies) && spec.primary_proxies.length ? { proxies: spec.primary_proxies } : {}),
      ...(Array.isArray(spec.primary_providers) && spec.primary_providers.length ? { use: spec.primary_providers } : {}),
      ...(typeof spec.primary_filter_regex === "string" && spec.primary_filter_regex.trim() ? { filter_regex: spec.primary_filter_regex.trim() } : {}),
      url: "https://www.gstatic.com/generate_204",
      interval: 180,
      timeout: 4500,
      lazy: false,
    };
    if (!priSpec.proxies && !priSpec.use && !priSpec.filter_regex) {
      priSpec.filter_regex = "^(?!\\[Backup\\] ).+";
      priSpec.exclude_filter = backupNodeNames.length
        ? backupNodeNames.map((n) => `^${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`).join("|")
        : undefined;
    }
    changes.push({ companion: "groups", action: "upsert_group", group_spec: priSpec });

    // Backup tier group
    const bakSpec: Record<string, any> = {
      name: bakName,
      type: spec.backup_group_type ?? "fallback",
      ...(backupNodeNames.length
        ? { proxies: backupNodeNames }
        : {
            ...(Array.isArray(spec.backup_proxies) && spec.backup_proxies.length ? { proxies: spec.backup_proxies } : {}),
            ...(Array.isArray(spec.backup_providers) && spec.backup_providers.length ? { use: spec.backup_providers } : {}),
            ...(typeof spec.backup_filter_regex === "string" && spec.backup_filter_regex.trim() ? { filter_regex: spec.backup_filter_regex.trim() } : {}),
          }),
      url: "https://www.gstatic.com/generate_204",
      interval: 180,
      timeout: 5000,
      lazy: false,
    };
    if (!bakSpec.proxies && !bakSpec.use && !bakSpec.filter_regex) {
      throw new Error("multi_provider_federation requires backup_profile, backup_proxies, backup_providers, or backup_filter_regex.");
    }
    changes.push({ companion: "groups", action: "upsert_group", group_spec: bakSpec });

    // Top-level Federated-HA fallback group: automatically fails over from Primary -> Backup and auto-recovers!
    changes.push({
      companion: "groups",
      action: "upsert_group",
      group_spec: {
        name: fedName,
        type: "fallback",
        proxies: [priName, bakName],
        url: "https://www.gstatic.com/generate_204",
        interval: typeof spec.interval === "number" ? spec.interval : 180,
        timeout: 4500,
        lazy: false,
      },
    });

    if (Array.isArray(spec.route_domains) && spec.route_domains.length > 0) {
      const domRules = spec.route_domains.map((d: unknown) => {
        const clean = String(d ?? "").trim().toLowerCase().replace(/^\+\./, "").replace(/^\./, "");
        if (!clean || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(clean)) {
          throw new Error(`Invalid domain '${String(d)}' in route_domains.`);
        }
        return `DOMAIN-SUFFIX,${clean},${fedName}`;
      });
      changes.push({ companion: "rules", action: "prepend_rules", rules: domRules });
    }

    if (backupBootstrapDomains.size > 0 && typeof hostItem.option?.merge === "string") {
      const policyAdd: Record<string, string[]> = {};
      for (const d of backupBootstrapDomains) {
        policyAdd[d] = ["9.9.9.9", "223.5.5.5"];
      }
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          "nameserver-policy": policyAdd,
        },
      });
    }

    return {
      changes,
      label: `recipe:multi_provider_federation (${priName} -> ${bakName} via ${fedName})`,
    };
  }

  if (recipeName === "travel_region_mode") {
    const cc = String(spec.host_country ?? "ru").trim().toLowerCase();
    if (!/^[a-z]{2}$/.test(cc)) {
      throw new Error("travel_region_mode host_country must be a 2-letter ISO country code (e.g. 'ru', 'cn', 'tr', 'ae').");
    }
    const intlGroup = String(spec.international_group ?? "US-Fallback").trim();
    const [geo, geoip]: [GeoSiteIndex | undefined, GeoIpIndex | undefined] = await Promise.all([
      loadGeoSite(out.paths.root),
      loadGeoIp(out.paths.root),
    ]);

    const changes: Record<string, any>[] = [];
    const rules: string[] = [];
    const seenRules = new Set<string>();
    const pushRule = (r: string) => { if (!seenRules.has(r)) { seenRules.add(r); rules.push(r); } };

    // Optional European low-latency relay + EU->US 2-hop chain (ideal for Russia/Middle-East when US direct is blocked)
    if (typeof spec.eu_relay_filter_regex === "string" && spec.eu_relay_filter_regex.trim()) {
      const euGroupName = String(spec.eu_relay_group_name ?? "EU-LowLatency").trim();
      changes.push({
        companion: "groups",
        action: "upsert_group",
        group_spec: {
          name: euGroupName,
          type: "url-test",
          filter_regex: spec.eu_relay_filter_regex.trim(),
          url: "https://www.gstatic.com/generate_204",
          interval: 240,
          timeout: 4500,
          lazy: false,
        },
      });
      if (typeof spec.us_via_eu_filter_regex === "string" && spec.us_via_eu_filter_regex.trim()) {
        const chainedUsGroup = String(spec.us_via_eu_group_name ?? "US-via-EU").trim();
        changes.push({
          companion: "groups",
          action: "upsert_group",
          group_spec: {
            name: chainedUsGroup,
            type: "fallback",
            filter_regex: spec.us_via_eu_filter_regex.trim(),
            dialer_proxy: euGroupName,
            url: "https://www.gstatic.com/generate_204",
            interval: 240,
            timeout: 5000,
            lazy: false,
          },
        });
      }
    }

    // Defeat DPI/TSPU QUIC UDP:443 blackholes when requested (default true for ru/cn/ir)
    const blockQuic = spec.block_quic_udp443 !== undefined
      ? Boolean(spec.block_quic_udp443)
      : ["ru", "cn", "ir"].includes(cc);
    if (blockQuic) {
      pushRule("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
    }

    // Local host-country direct rules (prevents local banking/taxi/captive-portal geo-block 403s)
    if (cc === "ru") {
      if (geo?.categories.has("category-ru")) pushRule("GEOSITE,category-ru,DIRECT");
      if (geo?.categories.has("yandex")) pushRule("GEOSITE,yandex,DIRECT");
      for (const suf of ["ru", "xn--p1ai", "su", "yandex.ru", "yandex.net", "vk.com", "gosuslugi.ru", "sberbank.ru", "ozon.ru", "wildberries.ru"]) {
        pushRule(`DOMAIN-SUFFIX,${suf},DIRECT`);
      }
    } else if (cc === "cn") {
      if (geo?.categories.has("cn")) pushRule("GEOSITE,cn,DIRECT");
      pushRule("DOMAIN-SUFFIX,cn,DIRECT");
    } else {
      if (geo?.categories.has(`category-${cc}`)) pushRule(`GEOSITE,category-${cc},DIRECT`);
      else if (geo?.categories.has(cc)) pushRule(`GEOSITE,${cc},DIRECT`);
      pushRule(`DOMAIN-SUFFIX,${cc},DIRECT`);
    }
    if (geoip?.categories.has(cc)) {
      pushRule(`GEOIP,${cc},DIRECT,no-resolve`);
    }

    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules,
    });

    // Host-country tuned anti-poisoning DNS (preserving provider entry nameserver-policy)
    if (spec.configure_dns !== false) {
      const localNs = cc === "ru"
        ? ["https://common.dot.dns.yandex.net/dns-query", "https://dns.quad9.net/dns-query", "77.88.8.8"]
        : cc === "cn"
          ? ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query", "223.5.5.5"]
          : ["https://dns.quad9.net/dns-query", "9.9.9.9"];
      const bootstrapNs = cc === "ru"
        ? ["77.88.8.8", "9.9.9.9", "223.5.5.5"]
        : cc === "cn"
          ? ["223.5.5.5", "119.29.29.29"]
          : ["9.9.9.9", "223.5.5.5"];
      const localPolicy: Record<string, any> = {
        [`+.${cc}`]: localNs,
        ...(cc === "ru" ? { "+.xn--p1ai": localNs, "+.yandex.ru": localNs } : {}),
      };
      if (cc === "ru" && geo?.categories.has("category-ru")) {
        localPolicy["geosite:category-ru"] = localNs;
      } else if (cc === "cn" && geo?.categories.has("cn")) {
        localPolicy["geosite:cn"] = localNs;
      }

      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          enable: true,
          ipv6: false,
          "enhanced-mode": "fake-ip",
          "fake-ip-range": "198.18.0.1/16",
          "fake-ip-filter-mode": "blacklist",
          "fake-ip-filter": DEFAULT_FAKE_IP_FILTER,
          "use-hosts": true,
          "respect-rules": false,
          "default-nameserver": bootstrapNs,
          nameserver: localNs,
          fallback: [
            `https://1.1.1.1/dns-query#${intlGroup}`,
            `https://8.8.8.8/dns-query#${intlGroup}`,
          ],
          "fallback-filter": {
            geoip: Boolean(geoip?.categories.has(cc)),
            "geoip-code": cc.toUpperCase(),
            ipcidr: ["240.0.0.0/4", "0.0.0.0/32"],
          },
          "nameserver-policy": localPolicy,
        },
      });
    }

    return {
      changes,
      label: `recipe:travel_region_mode (host_country=${cc.toUpperCase()}, intl_group=${intlGroup}, quic_block=${blockQuic})`,
    };
  }

  if (recipeName === "tiktok_multiplatform") {
    const targetGroup = String(spec.target_group ?? spec.group_name ?? "US-Fallback").trim();
    if (!targetGroup || ["DIRECT", "REJECT", "GLOBAL"].includes(targetGroup.toUpperCase())) {
      throw new Error("tiktok_multiplatform requires a valid non-DIRECT/non-GLOBAL target_group (e.g. 'US-Fallback' or 'TikTok-Clean').");
    }
    const geo: GeoSiteIndex | undefined = await loadGeoSite(out.paths.root);
    const changes: Record<string, any>[] = [];

    // Optionally create/update dedicated non-HK/non-IN TikTok group (excluding HK/MO/IN where TikTok is regionally banned)
    if (spec.create_group === true || (typeof spec.filter_regex === "string" && spec.filter_regex.trim())) {
      changes.push({
        companion: "groups",
        action: "upsert_group",
        group_spec: {
          name: targetGroup,
          type: spec.group_type ?? "fallback",
          filter_regex: typeof spec.filter_regex === "string" && spec.filter_regex.trim()
            ? spec.filter_regex.trim()
            : "🇺🇸|美国|\\bUS\\b|🇹🇼|台湾|\\bTW\\b|🇯🇵|日本|\\bJP\\b|🇸🇬|新加坡|狮城|\\bSG\\b",
          exclude_filter: "🇭🇰|香港|\\bHK\\b|🇲🇴|澳门|\\bMO\\b|🇮🇳|印度|\\bIN\\b|官网|到期|剩余",
          url: "https://www.gstatic.com/generate_204",
          interval: 300,
          timeout: 5000,
          lazy: false,
        },
      });
    }

    const rules: string[] = [];
    // 1. Optional QUIC UDP:443 suppression on TikTok/TTNet domains so Android Cronet & Web don't stall after 2-3 videos
    const blockTiktokQuic = spec.block_tiktok_quic !== false;
    const hasTiktokGeosite = Boolean(geo?.categories.has("tiktok"));
    if (blockTiktokQuic) {
      if (hasTiktokGeosite) {
        rules.push("AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,tiktok)),REJECT");
      } else {
        rules.push("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,tiktok.com)),REJECT");
        rules.push("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,tiktokv.com)),REJECT");
        rules.push("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,tiktokcdn.com)),REJECT");
      }
      rules.push("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,byteoversea.com)),REJECT");
    }

    // 2. Prepend GEOSITE,tiktok + all 21 non-GeoSite ByteDance Overseas / TTNet HTTP-DNS / Gecko WebView suffixes ABOVE IP-CIDR,127.0.0.0/8!
    if (hasTiktokGeosite) {
      rules.push(`GEOSITE,tiktok,${targetGroup}`);
    } else {
      for (const coreSuf of ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com", "musical.ly", "muscdn.com"]) {
        rules.push(`DOMAIN-SUFFIX,${coreSuf},${targetGroup}`);
      }
    }
    for (const suf of TIKTOK_EXTRA_OVERSEAS_SUFFIXES) {
      rules.push(`DOMAIN-SUFFIX,${suf},${targetGroup}`);
    }

    // Remove any older lower-priority copies first so prepend_rules hoists the entire TikTok suite above IP-CIDR,127.0.0.0/8,DIRECT!
    changes.push({
      companion: "rules",
      action: "remove_rules",
      rules,
    });
    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules,
    });

    // 3. Tunneled anti-poisoning DNS nameserver-policy for TikTok + TTNet HTTP-DNS + ByteDance Overseas CDN
    if (spec.configure_dns !== false) {
      const dohPair = [`https://1.1.1.1/dns-query#${targetGroup}`, `https://8.8.8.8/dns-query#${targetGroup}`];
      const nsPolicy: Record<string, string[]> = {};
      if (hasTiktokGeosite) {
        nsPolicy["geosite:tiktok"] = dohPair;
      } else {
        nsPolicy["+.tiktok.com"] = dohPair;
        nsPolicy["+.tiktokv.com"] = dohPair;
        nsPolicy["+.tiktokcdn.com"] = dohPair;
        nsPolicy["+.tiktokcdn-us.com"] = dohPair;
        nsPolicy["+.ttwstatic.com"] = dohPair;
        nsPolicy["+.musical.ly"] = dohPair;
      }
      for (const suf of TIKTOK_EXTRA_OVERSEAS_SUFFIXES) {
        nsPolicy[`+.${suf}`] = dohPair;
      }
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          ipv6: false,
          "nameserver-policy": nsPolicy,
        },
      });
    }

    return {
      changes,
      label: `recipe:tiktok_multiplatform (PC + Android TTNet/HTTP-DNS/Gecko -> ${targetGroup}, quic_block=${blockTiktokQuic})`,
    };
  }

  if (recipeName === "dev_toolchain_friendly") {
    const targetGroup = String(spec.target_group ?? spec.group_name ?? "US-Fallback").trim();
    if (!targetGroup || ["DIRECT", "REJECT", "GLOBAL"].includes(targetGroup.toUpperCase())) {
      throw new Error("dev_toolchain_friendly requires a valid non-DIRECT/non-GLOBAL target_group (e.g. 'US-Fallback' or 'Proxy').");
    }
    const directCnMirrors = spec.direct_cn_mirrors !== false;
    const disableIpv6Blackhole = spec.disable_ipv6_blackhole !== false;
    const configureFakeIp = spec.configure_fake_ip_filter !== false;
    const protectSsh22 = spec.protect_ssh_port_22 !== false;
    const changes: Record<string, any>[] = [];

    const rules: string[] = [];
    const seen = new Set<string>();
    const addRule = (r: string) => { if (!seen.has(r)) { seen.add(r); rules.push(r); } };

    // 1. Explicit private loopback / WSL2 / Docker bridge CIDRs FIRST (DIRECT,no-resolve)
    for (const cidrRule of ALL_PRIVATE_GUARD_RULES) {
      addRule(cidrRule);
    }
    for (const proc of (Array.isArray(spec.processes) ? spec.processes : [])) {
      const p = String(proc ?? "").trim();
      if (p) addRule(`PROCESS-NAME,${p},DIRECT`);
    }

    // 2. Domestic CN package mirrors DIRECT (prevent burning paid proxy quota on npmmirror / TUNA / Aliyun)
    if (directCnMirrors) {
      for (const mirror of DEV_DOMESTIC_MIRROR_DOMAINS) {
        addRule(`DOMAIN-SUFFIX,${mirror},DIRECT`);
      }
    }

    // 3. Explicit Git SSH TCP:22 alignment on GitHub so git push/pull never splits from HTTPS
    if (protectSsh22) {
      addRule(`AND,((NETWORK,TCP),(DST-PORT,22),(DOMAIN-SUFFIX,github.com)),${targetGroup}`);
    }

    // 4. Overseas developer registries & AI coding APIs unified on clean target_group
    const devProxySuffixes = [
      "github.com",
      "githubusercontent.com",
      "githubassets.com",
      "githubcopilot.com",
      "registry.npmjs.org",
      "pypi.org",
      "files.pythonhosted.org",
      "registry-1.docker.io",
      "auth.docker.io",
      "production.cloudflare.docker.com",
      "crates.io",
      "proxy.golang.org",
      ...DEV_AI_CODING_APIS,
      ...(Array.isArray(spec.extra_domains) ? spec.extra_domains.map((d: unknown) => String(d ?? "").trim().toLowerCase()).filter(Boolean) : []),
    ];
    for (const suf of devProxySuffixes) {
      addRule(`DOMAIN-SUFFIX,${suf},${targetGroup}`);
    }

    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules,
    });

    // 5. Merge developer fake-ip-filter (preserving existing filters & provider DNS) + optionally disable IPv6 blackhole
    if (configureFakeIp || disableIpv6Blackhole) {
      const dnsPatch: Record<string, any> = {};
      if (disableIpv6Blackhole) dnsPatch.ipv6 = false;
      if (configureFakeIp) {
        const idx = await out.profileIndex().catch(() => ({ items: [] as any[], current: undefined }));
        const hostUid = (typeof spec.profile === "string" && spec.profile) || idx.current;
        const hostItem = hostUid ? idx.items.find((i: any) => i.uid === hostUid) : undefined;
        const existingFilters: string[] = [];
        if (hostUid) {
          const baseProj = await out.readProject(hostUid).catch(() => null);
          if (Array.isArray(baseProj?.data?.dns?.["fake-ip-filter"])) {
            existingFilters.push(...baseProj!.data.dns["fake-ip-filter"].filter((x: unknown): x is string => typeof x === "string"));
          }
          const mergeId = hostItem?.option?.merge;
          if (typeof mergeId === "string") {
            const mergeComp = await out.relatedProfile(mergeId).catch(() => null);
            if (Array.isArray(mergeComp?.data?.dns?.["fake-ip-filter"])) {
              existingFilters.push(...mergeComp!.data.dns["fake-ip-filter"].filter((x: unknown): x is string => typeof x === "string"));
            }
          }
        }
        const mergedFilterList = [...new Set([...existingFilters, ...DEV_REQUIRED_FAKE_IP_FILTERS])];
        dnsPatch["fake-ip-filter"] = mergedFilterList;
      }
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: dnsPatch,
      });
    }

    return {
      changes,
      label: `recipe:dev_toolchain_friendly (target=${targetGroup}, cn_mirrors_direct=${directCnMirrors}, disable_ipv6=${disableIpv6Blackhole}, fake_ip_filter=${configureFakeIp})`,
    };
  }

  if (recipeName === "meta_copilot_unlock") {
    const usGroup = String(spec.us_group ?? spec.target_group ?? "US-Fallback").trim();
    if (!usGroup || ["DIRECT", "REJECT", "GLOBAL"].includes(usGroup.toUpperCase())) {
      throw new Error("meta_copilot_unlock requires a valid non-DIRECT/non-GLOBAL us_group (e.g. 'US-Fallback').");
    }
    const isolateMetaGroup = spec.isolate_meta_ai_group !== false;
    const metaGroup = isolateMetaGroup
      ? String(spec.meta_ai_group ?? "Meta-AI").trim()
      : usGroup;
    if (!metaGroup || ["DIRECT", "REJECT", "GLOBAL"].includes(metaGroup.toUpperCase())) {
      throw new Error("meta_copilot_unlock requires a valid non-DIRECT/non-GLOBAL meta_ai_group.");
    }
    const enableMeta = spec.enable_meta_ai !== false;
    const enableCopilot = spec.enable_copilot !== false;
    if (!enableMeta && !enableCopilot) {
      throw new Error("meta_copilot_unlock requires at least one of enable_meta_ai or enable_copilot to be true.");
    }

    const idx = await out.profileIndex().catch(() => ({ items: [] as any[], current: undefined }));
    const hostUid = (typeof spec.profile === "string" && spec.profile) || idx.current;
    const hostItem = hostUid ? idx.items.find((i: any) => i.uid === hostUid) : undefined;
    const baseProj = hostUid ? await out.readProject(hostUid).catch(() => null) : null;
    const baseData = object(baseProj?.data);

    const [geo, geoip] = await Promise.all([
      loadGeoSite(out.paths.root),
      loadGeoIp(out.paths.root),
    ]);
    const hasAsnMmdb = existsSync(path.join(out.paths.root, "ASN.mmdb"));

    const changes: Record<string, any>[] = [];
    const mountedIspNodeNames: string[] = [];
    let residentialGatewayDomain: string | null = null;

    // Gather existing node & group inventory from host + groups companion
    const existingGroupNames = new Set<string>(
      (Array.isArray(baseData["proxy-groups"]) ? baseData["proxy-groups"] : [])
        .map((g: any) => g?.name)
        .filter((n: unknown): n is string => typeof n === "string"),
    );
    if (typeof hostItem?.option?.groups === "string") {
      const grpComp = await out.relatedProfile(hostItem.option.groups).catch(() => null);
      for (const sec of ["prepend", "append"]) {
        for (const g of (Array.isArray(grpComp?.data?.[sec]) ? grpComp!.data[sec] : [])) {
          if (typeof g?.name === "string") existingGroupNames.add(g.name);
        }
      }
    }
    const inlineNodeNames: string[] = (Array.isArray(baseData.proxies) ? baseData.proxies : [])
      .map((p: any) => p?.name)
      .filter((n: unknown): n is string => typeof n === "string");

    // Step 1: Ensure US-Fallback / usGroup exists if requested or missing
    const shouldCreateUsGroup = spec.create_us_group === true || !existingGroupNames.has(usGroup);
    if (shouldCreateUsGroup && typeof hostItem?.option?.groups === "string") {
      const defaultUsRegex = "🇺🇸|美国|\\bUS(?:[-_ ]?\\d+|\\b)|America";
      const hasMatchingUsInline = inlineNodeNames.some((n) => new RegExp(defaultUsRegex, "i").test(n));
      const hasProviders = Object.keys(object(baseData["proxy-providers"])).length > 0;
      changes.push({
        companion: "groups",
        action: "upsert_group",
        group_spec: {
          name: usGroup,
          type: spec.us_group_type ?? "fallback",
          filter_regex: typeof spec.us_filter_regex === "string" && spec.us_filter_regex.trim()
            ? spec.us_filter_regex.trim()
            : (hasMatchingUsInline || hasProviders ? defaultUsRegex : ".+"),
          exclude_filter: "🇭🇰|香港|\\bHK\\b|🇲🇴|澳门|\\bMO\\b|官网|到期|剩余",
          url: "https://www.gstatic.com/generate_204",
          interval: 300,
          timeout: 5000,
          lazy: false,
        },
      });
      existingGroupNames.add(usGroup);
    }

    // Step 2 (Optional): Mount user-supplied static US Residential ISP proxy with Direct + Chain dual channels!
    if (spec.residential_isp_proxy !== undefined && spec.residential_isp_proxy !== null) {
      if (typeof hostItem?.option?.proxies !== "string") {
        throw new Error(`Mounting residential_isp_proxy requires a 'proxies' companion linked on profile '${hostUid ?? "current"}'.`);
      }
      const parsedIsp = parseResidentialIspProxyInput(spec.residential_isp_proxy);
      residentialGatewayDomain = parsedIsp.registrableDomain ?? (isIP(parsedIsp.server) === 0 ? parsedIsp.server.toLowerCase() : null);

      let effectiveTransitDialer = parsedIsp.transitDialer;
      const includeDirect = parsedIsp.mode === "direct_and_chain" || parsedIsp.mode === "direct_only";
      const includeChain = parsedIsp.mode === "direct_and_chain" || parsedIsp.mode === "chain_only";

      if (includeChain && !effectiveTransitDialer) {
        const transitGroupName = `${parsedIsp.namePrefix}-Transit`;
        const escapedPrefix = parsedIsp.namePrefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        if (typeof hostItem?.option?.groups === "string") {
          changes.push({
            companion: "groups",
            action: "upsert_group",
            group_spec: {
              name: transitGroupName,
              type: "url-test",
              filter_regex: ".+",
              exclude_filter: `^${escapedPrefix}-|官网|到期|剩余|流量`,
              url: "https://www.gstatic.com/generate_204",
              interval: 300,
              timeout: 5000,
              tolerance: 50,
            },
          });
          effectiveTransitDialer = transitGroupName;
        } else {
          effectiveTransitDialer = usGroup;
        }
      }

      const protocols: Array<"socks5" | "http"> = parsedIsp.protocol === "both"
        ? ["socks5", "http"]
        : [parsedIsp.protocol];

      for (const modeTag of (includeDirect && includeChain ? ["Chain", "Direct"] : includeChain ? ["Chain"] : ["Direct"])) {
        for (const proto of protocols) {
          const nodeName = `${parsedIsp.namePrefix}-${modeTag}-${proto.toUpperCase()}`;
          const nodeSpec: Record<string, any> = {
            name: nodeName,
            type: proto,
            server: parsedIsp.server,
            port: parsedIsp.port,
            ...(parsedIsp.username !== undefined ? { username: parsedIsp.username } : {}),
            ...(parsedIsp.password !== undefined ? { password: parsedIsp.password } : {}),
            ...(proto === "socks5" ? { udp: true } : {}),
            ...(modeTag === "Chain" && effectiveTransitDialer ? { "dialer-proxy": effectiveTransitDialer } : {}),
          };
          changes.push({
            companion: "proxies",
            action: "upsert_proxy",
            proxy_spec: nodeSpec,
          });
          mountedIspNodeNames.push(nodeName);
        }
      }
    }

    // Step 3: Create/update isolated Meta-AI group prioritizing Residential ISP -> Open-Region Home -> Cold Open-Regions -> US-04/02 -> usGroup
    if (enableMeta && isolateMetaGroup && metaGroup !== usGroup && typeof hostItem?.option?.groups === "string") {
      const discovered = discoverMetaAiCandidateNodes(inlineNodeNames);
      const orderedMembers = [
        ...mountedIspNodeNames,
        ...(Array.isArray(spec.meta_proxies) ? spec.meta_proxies.map(String) : []),
        ...discovered.openRegionResidentialNodes.slice(0, 6),
        ...discovered.coldOpenRegionNodes.slice(0, 6),
        ...discovered.secondaryUsNodes.slice(0, 4),
        usGroup,
      ].filter((v, idxArr, arr) => Boolean(v) && arr.indexOf(v) === idxArr);

      changes.push({
        companion: "groups",
        action: "upsert_group",
        group_spec: {
          name: metaGroup,
          type: spec.meta_group_type ?? "select",
          proxies: orderedMembers,
        },
      });
    }

    // Step 4: Ordered rules suite (Windows Update DIRECT -> Meta QUIC REJECT -> Meta AI 4-layer + WhatsApp offload -> Copilot M365 full chain)
    const rules: string[] = [];
    const seen = new Set<string>();
    const pushRule = (r: string) => { if (!seen.has(r)) { seen.add(r); rules.push(r); } };

    if (enableCopilot) {
      // Hoist Windows Update & NCSI DIRECT above microsoft.com so OS updates never burn US proxy quota!
      for (const wu of WINDOWS_UPDATE_DIRECT_SUFFIXES) {
        pushRule(`DOMAIN-SUFFIX,${wu},DIRECT`);
      }
    }

    if (enableMeta) {
      const blockMetaQuic = spec.block_meta_quic !== false;
      const hasMetaGeosite = Boolean(geo?.categories.has("meta"));
      const hasMetaAiGeosite = Boolean(geo?.categories.has("meta-ai"));
      const hasWhatsappGeosite = Boolean(geo?.categories.has("whatsapp"));
      const hasFacebookGeoip = Boolean(geoip?.categories.has("facebook"));

      if (blockMetaQuic) {
        if (hasMetaGeosite) {
          pushRule("AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,meta)),REJECT");
        } else {
          pushRule("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,meta.ai)),REJECT");
          pushRule("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,facebook.com)),REJECT");
          pushRule("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,fbcdn.net)),REJECT");
        }
      }

      for (const suf of META_AI_CORE_SUFFIXES) {
        pushRule(`DOMAIN-SUFFIX,${suf},${metaGroup}`);
      }
      if (hasMetaAiGeosite) {
        pushRule(`GEOSITE,meta-ai,${metaGroup}`);
      }

      // Offload WhatsApp AND stateless static bundle CDNs (fbcdn.net / fbsbx.com / cdninstagram.com) to fast US IEPL group BEFORE GEOSITE,meta and BEFORE Meta IP/ASN rules!
      if (spec.offload_whatsapp !== false && metaGroup !== usGroup) {
        if (hasWhatsappGeosite) {
          pushRule(`GEOSITE,whatsapp,${usGroup}`);
        } else {
          pushRule(`DOMAIN-SUFFIX,whatsapp.com,${usGroup}`);
          pushRule(`DOMAIN-SUFFIX,whatsapp.net,${usGroup}`);
          pushRule(`DOMAIN-SUFFIX,whatsapp.biz,${usGroup}`);
        }
      }
      if (spec.offload_meta_static_cdn !== false && metaGroup !== usGroup) {
        for (const cdnSuf of META_STATIC_CDN_SUFFIXES) {
          pushRule(`DOMAIN-SUFFIX,${cdnSuf},${usGroup}`);
        }
      }

      if (hasMetaGeosite) {
        pushRule(`GEOSITE,meta,${metaGroup}`);
      } else {
        for (const fbSuf of ["meta.com", "facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "instagram.com", "cdninstagram.com", "threads.net"]) {
          pushRule(`DOMAIN-SUFFIX,${fbSuf},${metaGroup}`);
        }
      }

      // Pure-IP / Chrome Secure DNS zero-escape catch-all (AS32934 + GEOIP,facebook + core Meta IPv4 CIDRs)
      if (hasFacebookGeoip) {
        pushRule(`GEOIP,facebook,${metaGroup},no-resolve`);
      } else {
        pushRule(`IP-CIDR,57.144.0.0/14,${metaGroup},no-resolve`);
        pushRule(`IP-CIDR,157.240.0.0/16,${metaGroup},no-resolve`);
        pushRule(`IP-CIDR,31.13.64.0/18,${metaGroup},no-resolve`);
      }
      if (hasAsnMmdb) {
        pushRule(`IP-ASN,32934,${metaGroup},no-resolve`);
      }
    }

    if (enableCopilot) {
      const hasBingGeosite = Boolean(geo?.categories.has("bing"));
      pushRule(`DOMAIN-SUFFIX,microsoft,${usGroup}`);
      if (hasBingGeosite) {
        pushRule(`GEOSITE,bing,${usGroup}`);
      } else {
        pushRule(`DOMAIN-SUFFIX,bing.com,${usGroup}`);
      }
      for (const suf of COPILOT_M365_UNIFIED_SUFFIXES) {
        if (suf === "microsoft") continue;
        pushRule(`DOMAIN-SUFFIX,${suf},${usGroup}`);
      }
    }

    changes.push({
      companion: "rules",
      action: "remove_rules",
      rules,
    });
    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules,
    });

    // Step 5: Synchronized anti-poisoning tunneled DoH + Windows Update domestic DoH + residential ISP fake-ip-filter
    if (spec.configure_dns !== false) {
      const usDoh = [`https://1.1.1.1/dns-query#${usGroup}`, `https://8.8.8.8/dns-query#${usGroup}`];
      const cnDoh = ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"];
      const nsPolicy: Record<string, string[]> = {};

      if (enableMeta) {
        if (geo?.categories.has("meta-ai")) nsPolicy["geosite:meta-ai"] = usDoh;
        if (geo?.categories.has("meta")) nsPolicy["geosite:meta"] = usDoh;
        for (const suf of META_AI_CORE_SUFFIXES) {
          nsPolicy[`+.${suf}`] = usDoh;
        }
      }
      if (enableCopilot) {
        nsPolicy["+.windowsupdate.com"] = cnDoh;
        nsPolicy["+.update.microsoft.com"] = cnDoh;
        nsPolicy["+.delivery.mp.microsoft.com"] = cnDoh;
        nsPolicy["+.do.dsp.mp.microsoft.com"] = cnDoh;
        if (geo?.categories.has("bing")) nsPolicy["geosite:bing"] = usDoh;
        else nsPolicy["+.bing.com"] = usDoh;
        nsPolicy["+.microsoft"] = usDoh;
        for (const suf of ["microsoft.com", "office.com", "office.net", "office365.com", "microsoft365.com", "microsoftonline.com", "live.com", "msauth.net", "msftauth.net", "sharepoint.com"]) {
          nsPolicy[`+.${suf}`] = usDoh;
        }
      }
      if (residentialGatewayDomain) {
        nsPolicy[`+.${residentialGatewayDomain}`] = usDoh;
      }

      const dnsPatch: Record<string, any> = {
        ipv6: false,
        "nameserver-policy": nsPolicy,
      };

      if (residentialGatewayDomain) {
        const existingFilters: string[] = [];
        if (Array.isArray(baseData.dns?.["fake-ip-filter"])) {
          existingFilters.push(...baseData.dns["fake-ip-filter"].filter((x: unknown): x is string => typeof x === "string"));
        }
        if (typeof hostItem?.option?.merge === "string") {
          const mergeComp = await out.relatedProfile(hostItem.option.merge).catch(() => null);
          if (Array.isArray(mergeComp?.data?.dns?.["fake-ip-filter"])) {
            existingFilters.push(...mergeComp!.data.dns["fake-ip-filter"].filter((x: unknown): x is string => typeof x === "string"));
          }
        }
        dnsPatch["fake-ip-filter"] = [...new Set([...existingFilters, `+.${residentialGatewayDomain}`])];
      }

      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: dnsPatch,
      });
    }

    return {
      changes,
      label: `recipe:meta_copilot_unlock (meta=${enableMeta ? metaGroup : "off"}, copilot=${enableCopilot ? usGroup : "off"}, custom_isp=${mountedIspNodeNames.length > 0})`,
    };
  }

  throw new Error(`Unknown recipe '${recipeName}'. Supported recipes: service_egress, tun_safe_guard, cloudflare_human_friendly, browser_privacy_shield, multi_provider_federation, travel_region_mode, tiktok_multiplatform, dev_toolchain_friendly, meta_copilot_unlock.`);
}

function canonicalizeRuleType(rawType: string): string {
  const t = rawType.toUpperCase().replace(/[\s-]+/g, "");
  if (t === "IPCIDR6") return "IPCIDR";
  if (["AND", "OR", "NOT", "LOGIC"].includes(t)) return "LOGIC";
  return t;
}

function canonicalizeLogicPayload(op: string, payload: string): string {
  let norm = payload
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .replace(/\(\s*([a-z0-9-]+)\s*,/g, (_m, subType: string) => {
      const cleanType = subType.replace(/-/g, "").replace(/^ipcidr6$/, "ipcidr");
      return `(${cleanType},`;
    });
  const upperOp = op.toUpperCase().replace(/[\s-]+/g, "");
  if (upperOp === "AND" || upperOp === "LOGIC") {
    norm = norm.replace(/\)\s*(?:,|\band\b|&&)\s*\(/g, ") && (");
  }
  if (upperOp === "OR" || upperOp === "LOGIC") {
    norm = norm.replace(/\)\s*(?:\bor\b|\|\|)\s*\(/g, ") || (");
    if (upperOp === "OR") norm = norm.replace(/\)\s*,\s*\(/g, ") || (");
  }
  if (upperOp === "NOT" && !norm.startsWith("(!") && !norm.startsWith("not ")) return `(!${norm})`;
  return norm;
}

function normalizeRuleSignature(raw: string): string {
  const parts = splitTopLevelRule(raw.trim());
  if (parts.length < 2) return raw.trim();
  const t = canonicalizeRuleType(parts[0]);
  if (t === "MATCH") return `MATCH||${parts[1]}`;
  if (t === "LOGIC") return `LOGIC|${canonicalizeLogicPayload(parts[0], parts[1] ?? "")}|${parts[2] ?? ""}`;
  return `${t}|${(parts[1] ?? "").toLowerCase()}|${parts[2] ?? ""}`;
}

function normalizeRuntimeRuleSignature(r: any): string {
  const rawType = String(r?.type ?? "");
  const t = canonicalizeRuleType(rawType);
  if (t === "MATCH") return `MATCH||${r?.proxy ?? ""}`;
  if (t === "LOGIC") return `LOGIC|${canonicalizeLogicPayload(rawType, String(r?.payload ?? ""))}|${r?.proxy ?? ""}`;
  return `${t}|${String(r?.payload ?? "").toLowerCase()}|${r?.proxy ?? ""}`;
}

export function computeRuntimeDiff(
  synthesizedData: Record<string, any>,
  liveConfigs: Record<string, any>,
  liveRules: any[],
  liveProxiesMap: Record<string, any>,
) {
  const diskMode = String(synthesizedData.mode ?? "rule").toLowerCase();
  const liveMode = String(liveConfigs.mode ?? "rule").toLowerCase();
  const diskTun = Boolean(synthesizedData.tun?.enable);
  const liveTun = Boolean(liveConfigs.tun?.enable);
  const diskIpv6 = Boolean(synthesizedData.ipv6);
  const liveIpv6 = Boolean(liveConfigs.ipv6);

  const settingDrifts: Array<{ field: string; disk: unknown; runtime: unknown }> = [];
  if (diskMode !== liveMode) settingDrifts.push({ field: "mode", disk: diskMode, runtime: liveMode });
  if (diskTun !== liveTun) settingDrifts.push({ field: "tun.enable", disk: diskTun, runtime: liveTun });
  if (diskIpv6 !== liveIpv6) settingDrifts.push({ field: "ipv6", disk: diskIpv6, runtime: liveIpv6 });

  const diskGroups: any[] = Array.isArray(synthesizedData["proxy-groups"]) ? synthesizedData["proxy-groups"] : [];
  const diskGroupMap = new Map<string, any>(diskGroups.filter((g) => typeof g?.name === "string").map((g) => [g.name, g]));
  const liveGroupTypes = new Set(["Selector", "URLTest", "Fallback", "LoadBalance", "Relay"]);
  const liveGroups = Object.values(liveProxiesMap).filter((p: any) => p && typeof p.name === "string" && p.name !== "GLOBAL" && liveGroupTypes.has(String(p.type)));
  const liveGroupMap = new Map<string, any>(liveGroups.map((g: any) => [g.name, g]));

  const groupsOnlyOnDisk = [...diskGroupMap.keys()].filter((n) => !liveGroupMap.has(n));
  const groupsOnlyInRuntime = [...liveGroupMap.keys()].filter((n) => !diskGroupMap.has(n));
  const groupMemberMismatches: Array<{ group: string; onlyOnDisk: string[]; onlyInRuntime: string[] }> = [];
  const degradedGroups: Array<{ group: string; type: string; now: string | null; reason: string }> = [];

  for (const [name, lg] of liveGroupMap.entries()) {
    const dg = diskGroupMap.get(name);
    if (dg && Array.isArray(dg.proxies) && !Array.isArray(dg.use) && !dg["include-all"] && Array.isArray(lg.all)) {
      const dSet = new Set<string>(dg.proxies);
      const lSet = new Set<string>(lg.all);
      const onlyDisk = dg.proxies.filter((m: string) => !lSet.has(m));
      const onlyLive = lg.all.filter((m: string) => !dSet.has(m));
      if (onlyDisk.length || onlyLive.length) {
        groupMemberMismatches.push({ group: name, onlyOnDisk: onlyDisk, onlyInRuntime: onlyLive });
      }
    }
    if (["Fallback", "URLTest", "LoadBalance"].includes(String(lg.type)) && Array.isArray(lg.all) && lg.all.length > 0) {
      const memberHistories = lg.all.map((mName: string) => liveProxiesMap[mName]?.history).filter(Array.isArray);
      if (memberHistories.length === lg.all.length && memberHistories.every((h: any[]) => h.length > 0 && (h[h.length - 1]?.delay ?? 0) === 0)) {
        degradedGroups.push({ group: name, type: lg.type, now: lg.now ?? null, reason: "All group members recorded 0ms (timeout/unreachable) on latest healthcheck." });
      }
    }
  }

  const diskRulesRaw: string[] = Array.isArray(synthesizedData.rules) ? synthesizedData.rules.filter((r: unknown): r is string => typeof r === "string") : [];
  const diskSigs = diskRulesRaw.map(normalizeRuleSignature);
  const liveSigs = liveRules.map(normalizeRuntimeRuleSignature);
  const liveSigSet = new Set(liveSigs);
  const diskSigSet = new Set(diskSigs);

  const rulesPendingReload = diskRulesRaw.filter((_, idx) => !liveSigSet.has(diskSigs[idx])).slice(0, 30);
  const rulesOnlyInRuntime = liveRules
    .filter((_, idx) => !diskSigSet.has(liveSigs[idx]))
    .slice(0, 30)
    .map((r) => `${r.type},${r.payload ?? ""},${r.proxy}`);
  const headAligned = diskSigs.slice(0, Math.min(10, diskSigs.length)).every((s, idx) => liveSigs[idx] === s);

  const inSync = settingDrifts.length === 0
    && groupsOnlyOnDisk.length === 0
    && groupsOnlyInRuntime.length === 0
    && groupMemberMismatches.length === 0
    && rulesPendingReload.length === 0
    && rulesOnlyInRuntime.length === 0
    && diskSigs.length === liveSigs.length
    && headAligned;

  return {
    inSync,
    reloadRecommended: groupsOnlyOnDisk.length > 0 || groupMemberMismatches.length > 0 || rulesPendingReload.length > 0 || !headAligned,
    counts: {
      diskGroups: diskGroupMap.size,
      runtimeGroups: liveGroupMap.size,
      diskRules: diskRulesRaw.length,
      runtimeRules: liveRules.length,
    },
    settingDrifts,
    groups: {
      onlyOnDisk: groupsOnlyOnDisk,
      onlyInRuntime: groupsOnlyInRuntime,
      memberMismatches: groupMemberMismatches,
      degradedAutomaticGroups: degradedGroups,
    },
    rules: {
      headAligned,
      pendingOnDiskSample: rulesPendingReload,
      onlyInRuntimeSample: rulesOnlyInRuntime,
    },
  };
}
