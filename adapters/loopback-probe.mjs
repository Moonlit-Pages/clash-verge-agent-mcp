#!/usr/bin/env node
// Explicit application egress probes, fired only on set_proxy with a domain.
// Direct evidence is useful for checks, but not a validation of whether a probe
// hostname represents the actual user account's application traffic.
import http from "node:http";
const [portArg, hostname] = process.argv.slice(2);
const port = Number(portArg);
if (!Number.isInteger(port) || port < 1 || port > 65535 || !/^(?:[a-z0-9-]+\.)+[a-z]{2,253}$/i.test(hostname || "")) {
  console.error("Invalid loopback port or hostname"); process.exit(2);
}
const endpoint = "https://www.cloudflare.com/cdn-cgi/trace";
const c = http.request({ hostname: "127.0.0.1", port, path: endpoint, method: "GET", headers: { Host: new URL(endpoint).hostname } }, async res => {
  let b = ""; for await (const chunk of res) { b += chunk; if (b.length > 65536) { console.error("probe response too large"); process.exit(1); } }
  const ip = b.match(/^ip=([0-9a-fA-F:.]+)$/m)?.[1];
  // We can verify a trace endpoint returned a public-looking IP. We cannot infer
  // the account's other traffic or prove the proxy exited at the requested node.
  if (res.statusCode === 200 && ip && ip.includes(".") || /^ip=[0-9a-f:]+$/m.test(b)) console.log(JSON.stringify({ ok:true, host:hostname, isp:b.match(/^colo=(\S+)$/m)?.[1] ?? null, note:"Probe is control traffic, not user session evidence." }));
  else process.exit(1);
});
c.setTimeout(7500, () => c.destroy(new Error("probe deadline")));
c.on("error", () => process.exit(1));
c.end();
