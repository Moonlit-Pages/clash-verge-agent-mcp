import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, readFile, chmod, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createServer } from "../dist/index.js";
import { callTool, toolNames } from "../dist/intent.js";
import { Vault, resolvePaths, hash } from "../dist/safety.js";
import { parseConfig, validateConfig } from "../dist/schema.js";
import { MihomoClient } from "../dist/client.js";
import { parseController, redact } from "../dist/redact.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const core = process.env.CLASH_VERGE_TEST_MIHOMO || "/tmp/clash-mcp-core/mihomo";
let coreAvailable = true;
try { await readFile(core); } catch { coreAvailable = false; }
if (coreAvailable) process.env.CLASH_VERGE_MIHOMO_BIN = core;
const config = (extra = "") => `# keep this note
mode: rule
mixed-port: 18997
allow-lan: false
ipv6: false
proxies:
  - { name: Node-A, type: socks5, server: localhost, port: 11080, username: n-u, password: P@SSword123456! }
  - { name: Node-B, type: socks5, server: localhost, port: 11081, password: another-fake-credential }
proxy-groups:
  - { name: Proxy, type: select, proxies: [Node-A, Node-B, DIRECT] }
  - { name: Auto, type: url-test, proxies: [Node-A, Node-B] }
rules:
  - 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'
  - 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve'
  - 'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve'
  - 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve'
  - 'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve'
  - 'IP-CIDR6,::1/128,DIRECT,no-resolve'
  - 'IP-CIDR6,fc00::/7,DIRECT,no-resolve'
  - 'IP-CIDR6,fe80::/10,DIRECT,no-resolve'
  - 'DOMAIN,media.example.test,Proxy'
  - 'DOMAIN,country.example.test,DIRECT'
  - 'MATCH,DIRECT'
${extra}`;

async function fixture(proxy) {
  const root = await mkdtemp(path.join(tmpdir(), "clash-agent-fixture-"));
  await mkdir(path.join(root, "profiles"));
  const main = config(), companion = `# companion note\nprepend: []\nappend: ['DOMAIN,suffix.example.test,DIRECT']\ndelete: []\n`;
  const manifest = `current: L-main\nitems:\n  - uid: L-main\n    type: local\n    name: Daily\n    file: L-main.yaml\n    option:\n      rules: M-rules\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n`;
  await writeFile(path.join(root, "profiles", "L-main.yaml"), main);
  await writeFile(path.join(root, "profiles", "M-rules.yaml"), companion);
  await writeFile(path.join(root, "profiles.yaml"), manifest);
  await writeFile(path.join(root, "verge.yaml"), `enable_tun_mode: false\nenable_system_proxy: false\nwebdav_password: fake-verge-secret\n`);
  await writeFile(path.join(root, "config.yaml"), "webdav_password: fake\nexternal-controller: 0.0.0.0:12345\n");
  await writeFile(path.join(root, "Country.mmdb"), makeIpv4MmdbFixture("GeoLite2-Country", 223, mmdbMap([["country", mmdbMap([["iso_code", mmdbStr("CN")]])]])));
  const v = new Vault(resolvePaths(root));
  process.env.CLASH_VERGE_CONTROLLER = proxy || "127.0.0.1:1";
  return { root, v, main, manifest, companion };
}
async function tool(v,name,args={}) { const r=await callTool(name,args,v); return { error:!!r.isError, ...(r.isError ? { message:r.content[0].text } : JSON.parse(r.content[0].text)) }; }
async function mock() {
  const calls=[]; const state = { mode:"rule", ipv6:false, "mixed-port":18997, tun: {enable:false, stack:"gvisor", "auto-route":true, "dns-hijack":["any:53"]}, connections:[] };
  const groups = { Proxy:{name:"Proxy",type:"Selector",now:"Node-A",all:["Node-A","Node-B","DIRECT"]}, Auto:{name:"Auto",type:"URLTest",now:"Node-B",all:["Node-A","Node-B"]}, Node_A:{name:"Node-A",type:"Socks5"}, Node_B:{name:"Node-B",type:"Socks5"}, DIRECT:{name:"DIRECT",type:"Direct"} };
  const server=http.createServer(async (req,res)=>{
    const a=[]; for await (const x of req) a.push(x); const text=Buffer.concat(a).toString(); let body; try{body=JSON.parse(text)}catch{}
    calls.push({method:req.method,url:req.url,body});
    if(req.method!=="GET" && req.headers.authorization!=="Bearer mock-local-secret") {res.writeHead(401);res.end("denied");return;}
    const url=new URL(req.url,"http://localhost");
    const send=(data,status=200)=>{res.writeHead(status,status===204?{}:{"content-type":"application/json"});res.end(status===204?"":JSON.stringify(data))};
    if(url.pathname==="/version") return send({version:"1.19.35-test",meta:true});
    if(url.pathname==="/configs" && req.method==="GET") return send(state);
    if(url.pathname==="/configs" && req.method==="PATCH") { Object.assign(state,body); return send(undefined,204); }
    if(url.pathname==="/proxies" && req.method==="GET") return send({proxies:groups});
    if(url.pathname==="/group") return send({proxies:Object.values(groups).filter(x=>x.all)});
    if(url.pathname.startsWith("/proxies/")) {
      const name=decodeURIComponent(url.pathname.slice("/proxies/".length)), g=groups[name];
      if(!g) return send({},404);
      if(req.method==="GET") return send(g);
      if(req.method==="PUT") { if(!g.all?.includes(body?.name)) return send({},400); g.now=body.name; return send(undefined,204); }
    }
    if(url.pathname==="/rules") return send({rules:[{index:0,type:"Domain",payload:"media.example.test",proxy:"Proxy"},{index:1,type:"Domain",payload:"country.example.test",proxy:"DIRECT"},{index:2,type:"ProcessName",payload:"test-daemon",proxy:"DIRECT"},{index:3,type:"Match",payload:"",proxy:"DIRECT"}]});
    if(url.pathname==="/connections" && req.method==="GET") return send({connections:state.connections,downloadTotal:0,uploadTotal:0});
    if(url.pathname.startsWith("/connections/") && req.method==="DELETE") {state.connections=state.connections.filter(x=>x.id!==decodeURIComponent(url.pathname.slice(13))); return send(undefined,204);}
    if(url.pathname==="/providers/proxies") return send({providers:{Proxy:{}}});
    if(url.pathname==="/providers/proxies/Proxy" && req.method==="PUT") return send(undefined,204);
    if(url.pathname==="/providers/proxies/Proxy/healthcheck") return send(undefined,204);
    send({},404);
  });
  await new Promise(r=>server.listen(0,"127.0.0.1",r));
  return {server,port:server.address().port,calls,state,groups,close:()=>new Promise(r=>server.close(r))};
}
test("mock fixture itself", async() => {
  const m=await mock(); try {
    const r=await new MihomoClient({endpoint:`127.0.0.1:${m.port}`,secret:"mock-local-secret"}).get("/proxies");
    assert.equal(r.proxies.Proxy.now,"Node-A");
  } finally { await m.close(); }
});
test("YAML syntax, core semantic validation and credentials",async()=>{
  const f=await fixture(); try {
    const base=config(); assert.equal((await f.v.validateCandidate(base)).valid,true);
    await assert.rejects(f.v.validateCandidate("mode: ["),/YAML_SYNTAX/);
    await assert.rejects(f.v.validateCandidate(base.replace("MATCH,DIRECT","MATCH,Unknown")),/CORE_REJECTED/);
    await assert.rejects(f.v.validateCandidate(base.replace("MATCH,DIRECT","MATCH,DIRECT\n  - MATCH,DIRECT")),/YAML_SYNTAX/);
    assert.ok(validateConfig(parseConfig(base.replace("mode: rule","mode: global")).data).find(x=>x.code==="MODE_NOT_SAFE"));
    await assert.rejects(f.v.validateCandidate(base.replace("  - 'MATCH,DIRECT'","  - DOMAIN,test.example.test,NoSuchNode\n  - 'MATCH,DIRECT'")),/CORE_REJECTED/);
  } finally {await rm(f.root,{recursive:true,force:true});}
});
test("MCP stdio live listing, status privacy and MCP error behavior",async()=>{
  const m=await mock(); const f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  const transport=new StdioClientTransport({command:process.execPath,args:[path.join(repo,"dist/cli.js")],env:{...process.env,CLASH_VERGE_DIR:f.root,CLASH_VERGE_CONTROLLER:"127.0.0.1:"+m.port,CLASH_VERGE_SECRET:"mock-local-secret"}});
  const c=new Client({name:"integration",version:"0.1.0"}); try {
    await c.connect(transport); const list=await c.listTools(); assert.deepEqual(list.tools.map(x=>x.name).sort(),[...toolNames].sort());
    assert.ok(list.tools.find(x=>x.name==="apply_change").annotations.destructiveHint);
    const txt=JSON.stringify(await c.callTool({name:"get_status",arguments:{}})); assert.match(txt,/controllerAvailable.*true/); assert.doesNotMatch(txt,/mock-local-secret|P@SSword|another-fake|username|destinationPort/);
    const read=await c.callTool({name:"read_config",arguments:{}}); assert.match(read.content[0].text,/REDACTED/); assert.doesNotMatch(read.content[0].text,/P@SSword|another-fake|n-u/); assert.match(read.content[0].text,/18997/);
    const denied=await c.callTool({name:"set_mode",arguments:{mode:"global",temporary:true,confirm:"user explicitly rejected GLOBAL"}}); assert.equal(denied.isError,true); assert.match(denied.content[0].text,/POLICY_REJECTED/);
  } finally {await c.close();await m.close();await rm(f.root,{recursive:true,force:true});delete process.env.CLASH_VERGE_SECRET;}
});
test("preview, separately confirmed apply, app adapter failure safety and guarded rollback",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret"; const v=f.v;
  try {
    const before=await readFile(path.join(f.root,"profiles","L-main.yaml"),"utf8");
    const p=await tool(v,"preview_change",{action:"domain_node",domain:"app.example.test",target:"Node-A"}); assert.equal(p.dryRun,true,JSON.stringify(p)); assert.equal(p.valid,true,JSON.stringify(p)); assert.equal(await readFile(path.join(f.root,"profiles","L-main.yaml"),"utf8"),before);
    assert.equal((await tool(v,"apply_change",{preview_id:p.preview_id})).error,true,"confirmation separately required");
    const a=await tool(v,"apply_change",{preview_id:p.preview_id,confirm_preview:p.confirm_preview}); assert.equal(a.applied,false); assert.equal(a.ok,true); assert.ok(a.rollback_ticket,"ticket returned"); assert.equal((await tool(v,"apply_change",{preview_id:p.preview_id,confirm_preview:p.confirm_preview})).error,true);
    const after=await readFile(path.join(f.root,"profiles","L-main.yaml"),"utf8"); assert.match(after,/DOMAIN,'?app\.example\.test,Node-A/); const doc=parseConfig(after).data;
    assert.ok(doc.rules.indexOf("DOMAIN,app.example.test,Node-A") < doc.rules.indexOf("DOMAIN,media.example.test,Proxy"));
    assert.match(after,/P@SSword123456/);
    const token=a.rollback_ticket; await writeFile(path.join(f.root,"profiles","L-main.yaml"),barrel(after));
    assert.equal((await tool(v,"rollback_change",{backup_id:p.preview_id,txn:token,confirm:"user change"})).error,true);
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),after);
    const rb=await tool(v,"rollback_change",{backup_id:p.preview_id,txn:token,confirm:"user restores"});
    const debugJournal=await readFile(path.join(f.root,"agent-mcp.json"),"utf8");
    assert.equal(rb.rolledBack,true,JSON.stringify(rb)+" "+debugJournal+" file="+hash(await readFile(path.join(f.root,"profiles","L-main.yaml")))+" after="+hash(after)+" activeBackup="+p.preview_id);
    assert.equal(await readFile(path.join(f.root,"profiles","L-main.yaml"),"utf8"),before);
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
function barrel(s){return s+"\n# separate external change";}
test("failed adapter restores old bytes and no stale app-reload evidence remains",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  process.env.CLASH_VERGE_TEST_HOME=f.root;process.env.CLASH_VERGE_ADAPTER_FIXTURE_TEST=f.root.slice(0,-1);process.env.CLASH_VERGE_ADAPTER_BIN=path.join(repo,"adapters","tiny-switch.mjs");process.env.CLASH_VERGE_FIXTURE_FAIL_ON="apply";
  try {
    const p=await tool(f.v,"preview_change",{patch:{set:{"log-level":"warning"}}}); process.env.CLASH_VERGE_ADAPTER_MODE="app-confirm";
    const old=(await readFile(path.join(f.root,"profiles","L-main.yaml"))).toString(); const result=await tool(f.v,"apply_change",{preview_id:p.preview_id,confirm_preview:p.confirm_preview}); assert.equal(result.error,true); assert.match(result.message,/SAFE_EXIT/);
    assert.equal((await readFile(path.join(f.root,"profiles","L-main.yaml"))).toString(),old);
  } finally { for(const k of ["CLASH_VERGE_TEST_HOME","CLASH_VERGE_ADAPTER_FIXTURE_TEST","CLASH_VERGE_FIXTURE_FAIL_ON","CLASH_VERGE_ADAPTER_BIN","CLASH_VERGE_ADAPTER_MODE"]) delete process.env[k]; await m.close(); await rm(f.root,{recursive:true,force:true}); }
});
test("mock live router switches selector/mode, narrow offload rules, no global and explicit single close",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    const v=f.v; const st=await tool(v,"get_status",{});
    assert.equal(st.controllerAvailable,true,JSON.stringify(st));
    assert.equal(st.mode,"rule");
    assert.equal((await tool(v,"set_proxy",{group:"Proxy",target:"Node-B",confirm:"user selection"})).selected,"Node-B");
    assert.equal((await tool(v,"set_proxy",{group:"Auto",target:"Node-A",confirm:"no"})).error,true);
    assert.equal((await tool(v,"set_mode",{mode:"global",temporary:true,confirm:"user"})).error,true);
    assert.equal((await tool(v,"set_mode",{mode:"direct",temporary:true,confirm:"user allows temporary direct"})).mode,"direct");
    assert.equal(m.state.mode,"direct"); await tool(v,"set_mode",{mode:"rule",temporary:true,confirm:"restore"});
    assert.equal((await tool(v,"set_network_switch",{switch:"tun",enable:true,confirm:"user"})).error,true);
    assert.equal(m.state.tun.enable,false);
    assert.equal((await tool(v,"set_network_switch",{switch:"tun",enable:false,confirm:"user"})).runtimeVerified,true);
    m.state.connections=[{id:"abcdefgh1234",metadata:{host:"skip.example.test",destinationIP:"203.0.113.5",sourceIP:"192.168.2.2"},chains:["Node-B","Proxy"],rule:"Match",rulePayload:""},{id:"abcdefgh5678",metadata:{host:"other.example.test"},chains:["Node-B","Proxy"],rule:"Match"}];
    const ci=await tool(v,"inspect_connections",{host:"skip.example.test"}); assert.equal(ci.matched,1); assert.doesNotMatch(JSON.stringify(ci),/192\.168\.2\.2|sourceIP/);
    assert.equal(m.state.connections.length,2);
    await tool(v,"inspect_connections",{close_id:"abcdefgh1234",confirm:"close exact connection"});
    assert.equal(m.state.connections.length,1); assert.equal(m.state.connections[0].id,"abcdefgh5678");
    const r=await tool(v,"inspect_rules",{domain:"skip.example.test"}); assert.equal(r.total,4);
    const tunOn=await tool(v,"set_network_switch",{switch:"tun",enable:true,confirm:"user",scope:"explicit_offload",processes:["test-daemon"]}); assert.equal(tunOn.saved,true,JSON.stringify(tunOn)); assert.equal(tunOn.runtimeVerified,false,"writing a switch alone does not mihomo-activate TUN");
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
test("native companion edits apply to correct file and preserve its delete selectors",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    const comp=(await tool(f.v,"read_config",{companion:"rules"})).config; assert.equal(comp.append.length,1);
    const rules=await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8");
    assert.match(rules,/suffix\.example\.test,DIRECT/);
    const p=await tool(f.v,"preview_change",{companion:"rules",patch:{set:{append:["DOMAIN,new.example.test,DIRECT"]}}}); assert.equal(p.valid,true,JSON.stringify(p)+" original="+rules);
    const ca=await tool(f.v,"apply_change",{preview_id:p.preview_id,confirm_preview:p.confirm_preview}); assert.equal(ca.ok,true,JSON.stringify(ca));
    assert.match(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8"),/new.example.test/);
    assert.equal(await readFile(path.join(f.root,"profiles","L-main.yaml"),"utf8"),f.main);
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
test("provider update preserves selector state, only one object, and selection snapshot isn't YAML",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    const v=f.v; const d=parseConfig(await readFile(path.join(f.root,"profiles.yaml"),"utf8")).data;
    d.items[0].type="remote"; d.items[0].option={groups:"M-rules"}; await writeFile(path.join(f.root,"profiles.yaml"),JSON.stringify(d));
    const seeded=await tool(v,"set_proxy",{group:"Proxy",target:"Node-B",confirm:"test"}); assert.equal(seeded.selected,"Node-B",JSON.stringify(seeded)+JSON.stringify(m.calls.filter(q=>q.method!=="GET"))+JSON.stringify(m.groups.Proxy));
    const up=await tool(v,"update_subscription",{type:"remote",provider:"Proxy",confirm:"authorized provider update"}); assert.equal(up.updated,true,JSON.stringify(up)); assert.equal(m.calls.filter(x=>x.url==="/providers/proxies/Proxy"&&x.method==="PUT").length,1); assert.doesNotMatch(JSON.stringify(up),/subscription-user|secret/);
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
test("secrets not emitted, unsafe controller targets refused, timeout bounded and error responses redacted",async()=>{
  assert.throws(()=>parseController("example.com:9090",false)); assert.throws(()=>new MihomoClient({endpoint:"https://example.com:9090"}));
  assert.equal(redact({password:"hello",proxy:"server: 1.2.3.4",url:"https://user:pass@example.test/sub"}).password,"[REDACTED]");
  const s=http.createServer((req,res)=>setTimeout(()=>res.end("{}"),1000)); await new Promise(r=>s.listen(0,"127.0.0.1",r));
  try { const before=Date.now(); await assert.rejects(new MihomoClient({endpoint:`127.0.0.1:${s.address().port}`,timeout:60}).get("/version")); assert.ok(Date.now()-before<950); }
  finally {s.closeAllConnections();await new Promise(r=>s.close(r));}
});
test("unsafe write rollback refuses conflicting edits, untouched unrelated profiles and no reads of public config.yaml",async()=>{
  const f=await fixture(); try {
    assert.doesNotMatch(await readFile(path.join(f.root,"profiles","L-main.yaml"),"utf8"),/0\.0\.0\.0:12345/);
    const p=await tool(f.v,"preview_change",{patch:{set:{"log-level":"silent"}}});
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),f.main+"\n# new user edit");
    assert.equal((await tool(f.v,"apply_change",{preview_id:p.preview_id,confirm_preview:p.confirm_preview})).error,true);
    assert.equal(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8"),f.companion);
    assert.equal(await readFile(path.join(f.root,"profiles.yaml"),"utf8"),f.manifest);
  } finally {await rm(f.root,{recursive:true,force:true});}
});
test("v0.1.1: comment-only merge template, companion prepend synthesis + diff + rollback, and stale lock reclaim",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    const mergeTemplate="# Profile Enhancement Merge Template for Clash Verge\n\n";
    const groupsCompanion="prepend: []\nappend: []\ndelete: []\n";
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),mergeTemplate);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),groupsCompanion);
    const manifest=`current: L-main\nitems:\n  - uid: L-main\n    type: local\n    name: Daily\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`;
    await writeFile(path.join(f.root,"profiles.yaml"),manifest);

    // 1. Comment-only merge companion parses cleanly as {}
    const rm0=await tool(f.v,"read_config",{companion:"merge"});
    assert.equal(rm0.error,false,JSON.stringify(rm0));
    assert.deepEqual(rm0.config,{});

    // 2. Stale mcp.lock from a non-existent PID is reclaimed safely, while active PID lock is respected
    await mkdir(path.join(f.root,"agent-backups"),{recursive:true});
    const lockPath=path.join(f.root,"agent-backups","mcp.lock");
    await writeFile(lockPath,JSON.stringify({pid:99999999,at:Date.now()-60000,host:"local-operation"}));
    const pg=await tool(f.v,"preview_change",{companion:"groups",patch:{set:{prepend:[{name:"US-Fallback",type:"fallback",proxies:["Node-A","Node-B"],url:"https://www.gstatic.com/generate_204",interval:300}]}}});
    assert.equal(pg.valid,true,JSON.stringify(pg));
    // Companion diff compares against M-groups.yaml, not L-main.yaml
    assert.doesNotMatch(pg.diff.unifiedPreview.join("\n"),/mixed-port|media\.example\.test/);
    const ag=await tool(f.v,"apply_change",{preview_id:pg.preview_id,confirm_preview:pg.confirm_preview});
    assert.equal(ag.ok,true,JSON.stringify(ag));

    // Active PID lock must NOT be reclaimed
    await writeFile(lockPath,JSON.stringify({pid:process.pid,at:Date.now(),host:"local-operation"}));
    const blocked=await tool(f.v,"preview_change",{companion:"rules",patch:{set:{prepend:["DOMAIN,lock.example.test,DIRECT"]}}});
    assert.equal(blocked.error,true);
    assert.match(blocked.message,/Another configuration operation is active/);
    await rm(lockPath,{force:true});

    // 3. Companion prepend synthesis catches unknown rule target AND accepts group added in groups companion
    const badRule=await tool(f.v,"preview_change",{companion:"rules",patch:{set:{prepend:["DOMAIN,bad.example.test,GhostGroup"]}}});
    assert.ok(badRule.error || badRule.valid===false,JSON.stringify(badRule));

    const goodRule=await tool(f.v,"preview_change",{companion:"rules",patch:{set:{prepend:["DOMAIN,ok.example.test,US-Fallback"]}}});
    assert.equal(goodRule.valid,true,JSON.stringify(goodRule));
    assert.equal(goodRule.summary.groups,3);
    const ar=await tool(f.v,"apply_change",{preview_id:goodRule.preview_id,confirm_preview:goodRule.confirm_preview});
    assert.equal(ar.ok,true,JSON.stringify(ar));

    // 4. Companion rollback restores M-rules.yaml (not L-main.yaml)
    const rbr=await tool(f.v,"rollback_change",{backup_id:goodRule.preview_id,txn:ar.rollback_ticket,confirm:"rollback companion rule"});
    assert.equal(rbr.rolledBack,true,JSON.stringify(rbr));
    assert.equal(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8"),f.companion);

    // 5. Merge companion preview via companion:'merge' + raw_yaml validates synthesized DNS & blocks protected keys, then rolls back to comment-only template
    const badMerge=await tool(f.v,"preview_change",{companion:"merge",raw_yaml:"secret: hijack\n"});
    assert.equal(badMerge.error,true);
    assert.match(badMerge.message,/TOP-LEVEL_PROTECTED/);

    const mergeYaml="# Profile Enhancement Merge Template for Clash Verge\n\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 223.5.5.5\n  fallback:\n    - https://1.1.1.1/dns-query#US-Fallback\n";
    const pm=await tool(f.v,"preview_change",{companion:"merge",raw_yaml:mergeYaml});
    assert.equal(pm.valid,true,JSON.stringify(pm));
    const am=await tool(f.v,"apply_change",{preview_id:pm.preview_id,confirm_preview:pm.confirm_preview});
    assert.equal(am.ok,true,JSON.stringify(am));
    assert.equal(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8"),mergeYaml);

    const rbm=await tool(f.v,"rollback_change",{backup_id:pm.preview_id,txn:am.rollback_ticket,confirm:"restore empty merge template"});
    assert.equal(rbm.rolledBack,true,JSON.stringify(rbm));
    assert.equal(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8"),mergeTemplate);
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
function pbVarint(n){const a=[];while(n>=0x80){a.push((n&0x7f)|0x80);n=Math.floor(n/128);}a.push(n);return Buffer.from(a);}
function pbBytes(fieldNo,buf){return Buffer.concat([pbVarint((fieldNo<<3)|2),pbVarint(buf.length),buf]);}
function pbUint(fieldNo,val){return Buffer.concat([pbVarint((fieldNo<<3)|0),pbVarint(val)]);}
function makeGeoSiteFixture(cats){
  const entries=[];
  for(const [code,domains] of Object.entries(cats)){
    const domBufs=domains.map(([dtype,val,attrs=[]])=>{
      const parts=[pbUint(1,dtype),pbBytes(2,Buffer.from(val,"utf8"))];
      for(const k of attrs) parts.push(pbBytes(3,pbBytes(1,Buffer.from(k,"utf8"))));
      return pbBytes(2,Buffer.concat(parts));
    });
    entries.push(pbBytes(1,Buffer.concat([pbBytes(1,Buffer.from(code,"utf8")),...domBufs])));
  }
  return Buffer.concat(entries);
}
test("v0.2.0: atomic multi-companion bundle, companion actions, provider DNS guard, render diagnostics and geosite evaluation",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    // Prepare remote profile with provider DNS nameserver-policy, companions, script & geosite.dat
    const mainWithProviderDns=config(`dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  nameserver-policy:\n    node-entry.provider.test: https://resolver.provider.test/dns-query/fake-provider-token\n`);
    const mergeTemplate="# Profile Enhancement Merge Template for Clash Verge\n\n";
    const groupsCompanion="prepend: []\nappend: []\ndelete: []\n";
    const activeScript="function main(config) { config.rules = config.rules || []; return config; }\n";
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),mainWithProviderDns);
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),mergeTemplate);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),groupsCompanion);
    await writeFile(path.join(f.root,"profiles","M-script.js"),activeScript);
    const manifest=`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: RemoteSub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n      merge: M-merge\n      script: M-script\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n  - uid: M-script\n    type: script\n    file: M-script.js\n`;
    await writeFile(path.join(f.root,"profiles.yaml"),manifest);

    // Seed synthetic geosite.dat in both root (for inspect_geodata/inspect_rules) and agent-mcp-core (if needed)
    const geoBuf=makeGeoSiteFixture({
      OPENAI:[[2,"openai.com"],[2,"chatgpt.com",["ads"]]],
      META:[[2,"facebook.com"],[2,"instagram.com"],[2,"whatsapp.com"]],
      GOOGLE:[[2,"google.com"],[2,"youtube.com"],[2,"gstatic.com",["cn"]]],
    });
    await writeFile(path.join(f.root,"geosite.dat"),geoBuf);

    // 1. inspect_geodata: category search, category entries (+ @attr selector), and domain reverse lookup
    const gList=await tool(f.v,"inspect_geodata",{query:"open"});
    assert.equal(gList.available,true);
    assert.equal(gList.matchedCount,1);
    assert.equal(gList.categories[0].category,"openai");

    const gMissing=await tool(f.v,"inspect_geodata",{category:"chatgpt"});
    assert.equal(gMissing.exists,false);

    const gAttr=await tool(f.v,"inspect_geodata",{category:"google@cn"});
    assert.equal(gAttr.exists,true);
    assert.equal(gAttr.count,1);
    assert.equal(gAttr.entries[0].value,"gstatic.com");

    const gRev=await tool(f.v,"inspect_geodata",{domain:"www.instagram.com"});
    assert.equal(gRev.matchedCount,1);
    assert.equal(gRev.categories[0].category,"meta");

    // 2. prepend_rules rejects non-existent GEOSITE category ('chatgpt') before core test
    const badGeo=await tool(f.v,"preview_change",{action:"prepend_rules",rules:["GEOSITE,chatgpt,Proxy"]});
    assert.equal(badGeo.error,true);
    assert.match(badGeo.message,/GEOSITE category 'chatgpt' does not exist/);

    // 3. configure_dns rejects respect-rules:true without proxy-server-nameserver
    const badDns=await tool(f.v,"preview_change",{action:"configure_dns",dns:{enable:true,"respect-rules":true}});
    assert.equal(badDns.error,true);
    assert.match(badDns.message,/DNS_CONSTRAINT/);

    // 4. Enable UI DNS override in verge.yaml -> synthesizeVergeRender emits DNS_OVERRIDE_SHADOWED & SCRIPT_LAYER_UNVERIFIED warnings
    await writeFile(path.join(f.root,"verge.yaml"),"enable_tun_mode: true\nenable_dns_settings: true\n");
    await writeFile(path.join(f.root,"dns_config.yaml"),"enable: true\nenhanced-mode: fake-ip\nnameserver:\n  - 119.29.29.29\n");

    // 5. Atomic multi-companion bundle: upsert_group (regex) + prepend_rules + configure_dns (preserving provider nameserver-policy)
    const bundlePrev=await tool(f.v,"preview_change",{
      label:"Atomic bundle: US-Fallback + rules + DNS",
      changes:[
        {
          action:"upsert_group",
          group_spec:{name:"US-Fallback",type:"fallback",filter_regex:"^Node-[AB]$",url:"https://www.gstatic.com/generate_204",interval:300,lazy:false},
        },
        {
          action:"prepend_rules",
          rules:["DOMAIN,chatgpt.example.test,US-Fallback","DOMAIN-SUFFIX,insta.example.test,US-Fallback"],
        },
        {
          action:"configure_dns",
          dns:{
            enable:true,
            "enhanced-mode":"fake-ip",
            nameserver:["223.5.5.5"],
            fallback:["https://1.1.1.1/dns-query#US-Fallback"],
          },
        },
      ],
    });
    assert.equal(bundlePrev.valid,true,JSON.stringify(bundlePrev));
    assert.equal(bundlePrev.bundle,true);
    assert.equal(bundlePrev.targets.length,3);
    const codes=bundlePrev.validation.findings.map(x=>x.code);
    assert.ok(codes.includes("DNS_OVERRIDE_SHADOWED"),JSON.stringify(codes));
    assert.ok(codes.includes("SCRIPT_LAYER_UNVERIFIED"),JSON.stringify(codes));

    // Apply atomic bundle
    const bundleApp=await tool(f.v,"apply_change",{preview_id:bundlePrev.preview_id,confirm_preview:bundlePrev.confirm_preview});
    assert.equal(bundleApp.ok,true,JSON.stringify(bundleApp));
    assert.equal(bundleApp.bundle,true);

    // Verify all 3 companion files updated, host remote profile untouched, and provider nameserver-policy preserved in merge
    assert.equal(await readFile(path.join(f.root,"profiles","L-main.yaml"),"utf8"),mainWithProviderDns);
    const savedGroups=parseConfig(await readFile(path.join(f.root,"profiles","M-groups.yaml"),"utf8")).data;
    assert.equal(savedGroups.prepend[0].name,"US-Fallback");
    assert.deepEqual(savedGroups.prepend[0].proxies,["Node-A","Node-B"]);
    const savedRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.deepEqual(savedRules.prepend,["DOMAIN,chatgpt.example.test,US-Fallback","DOMAIN-SUFFIX,insta.example.test,US-Fallback"]);
    const savedMerge=parseConfig(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8")).data;
    assert.equal(savedMerge.dns["nameserver-policy"]["node-entry.provider.test"],"https://resolver.provider.test/dns-query/fake-provider-token");
    assert.deepEqual(savedMerge.dns.fallback,["https://1.1.1.1/dns-query#US-Fallback"]);

    // 6. Rollback atomic bundle restores all 3 companions in one call (including comment-only M-merge.yaml)
    const bundleRb=await tool(f.v,"rollback_change",{backup_id:bundlePrev.preview_id,txn:bundleApp.rollback_ticket,confirm:"rollback entire bundle"});
    assert.equal(bundleRb.rolledBack,true,JSON.stringify(bundleRb));
    assert.equal(await readFile(path.join(f.root,"profiles","M-groups.yaml"),"utf8"),groupsCompanion);
    assert.equal(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8"),f.companion);
    assert.equal(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8"),mergeTemplate);

    // 7. inspect_rules evaluates runtime GeoSite rules against local geosite.dat and reports firstMatch
    const origRules=await new MihomoClient({endpoint:`127.0.0.1:${m.port}`,secret:"mock-local-secret"}).get("/rules");
    assert.ok(Array.isArray(origRules.rules));
    // Add a mock server with GeoSite rule to verify firstMatch
    const geoServer=http.createServer((_req,res)=>{
      res.writeHead(200,{"content-type":"application/json"});
      res.end(JSON.stringify({rules:[
        {index:0,type:"GeoSite",payload:"openai",proxy:"US-Fallback",extra:{hitCount:3,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
        {index:1,type:"GeoSite",payload:"meta",proxy:"US-Fallback",extra:{hitCount:1,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
        {index:2,type:"Match",payload:"",proxy:"DIRECT",extra:{hitCount:9,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
      ]}));
    });
    await new Promise(r=>geoServer.listen(0,"127.0.0.1",r));
    try {
      const ir=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${geoServer.address().port}`,domain:"chatgpt.com"});
      assert.equal(ir.geositeEvaluated,true,JSON.stringify(ir));
      assert.equal(ir.firstMatch.type,"GeoSite");
      assert.equal(ir.firstMatch.payload,"openai");
      assert.equal(ir.firstMatch.proxy,"US-Fallback");
    } finally { await new Promise(r=>geoServer.close(r)); }
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
test("v0.3.0: Windows named pipe / local auto-discovery, diagnostics (query_dns, test_delay, verify_route, read_logs), list_backups + preview GC, and mihomo-reload adapter",async()=>{
  const f=await fixture();
  let reloadedPayloads=[];
  let mixedProxyServer,ctrlServer,pipeServer;
  try {
    // Local mock mixed-port HTTP proxy server that records an active connection on request
    const liveConns=[];
    mixedProxyServer=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://example.test");
      liveConns.push({
        id:"conn-probe-01",
        metadata:{host:u.hostname,destinationIP:"198.51.100.10",destinationPort:80,network:"tcp",type:"HTTP"},
        rule:"GeoSite",
        rulePayload:"openai",
        chains:["Node-A","US-Fallback"],
      });
      res.writeHead(204);
      res.end();
    });
    await new Promise(r=>mixedProxyServer.listen(0,"127.0.0.1",r));
    const mixedPort=mixedProxyServer.address().port;

    const handler=async(req,res)=>{
      const chunks=[]; for await(const c of req) chunks.push(c);
      const raw=Buffer.concat(chunks).toString("utf8");
      let body; try{body=JSON.parse(raw);}catch{}
      if(req.headers.authorization!=="Bearer discovered-local-secret"){res.writeHead(401);res.end("unauthorized");return;}
      const u=new URL(req.url,"http://localhost");
      const send=(d,code=200)=>{res.writeHead(code,code===204?{}:{"content-type":"application/json"});res.end(code===204?"":JSON.stringify(d));};
      if(u.pathname==="/version") return send({version:"v1.19.35",meta:true});
      if(u.pathname==="/configs"&&req.method==="GET") return send({mode:"rule",ipv6:false,"mixed-port":mixedPort,tun:{enable:false}});
      if(u.pathname==="/configs"&&req.method==="PUT"){reloadedPayloads.push(body?.payload||"");return send(undefined,204);}
      if(u.pathname==="/rules") return send({rules:[{index:0,type:"Match",payload:"",proxy:"DIRECT"}]});
      if(u.pathname==="/connections") return send({connections:liveConns});
      if(u.pathname==="/dns/query") return send({Status:0,AD:false,Answer:[{name:u.searchParams.get("name"),type:1,TTL:120,data:"198.51.100.42"}]});
      if(u.pathname==="/proxies") return send({proxies:{Proxy:{name:"Proxy",type:"Selector",now:"Node-A",all:["Node-A","Node-B"]},"Node-A":{name:"Node-A",type:"Socks5"}}});
      if(u.pathname==="/group/Proxy/delay") return send({"Node-A":188,"Node-B":205});
      if(u.pathname==="/proxies/Node-A/delay") return send({delay:188});
      return send({},404);
    };
    ctrlServer=http.createServer(handler);
    await new Promise(r=>ctrlServer.listen(0,"127.0.0.1",r));
    const ctrlPort=ctrlServer.address().port;

    // 1. Zero-config auto-discovery from clash-verge.yaml (without CLASH_VERGE_CONTROLLER or CLASH_VERGE_SECRET env vars)
    delete process.env.CLASH_VERGE_CONTROLLER;
    delete process.env.CLASH_VERGE_SECRET;
    await writeFile(path.join(f.root,"clash-verge.yaml"),`external-controller: 127.0.0.1:${ctrlPort}\nsecret: discovered-local-secret\nmixed-port: ${mixedPort}\n`);

    const st=await tool(f.v,"get_status",{});
    assert.equal(st.controllerAvailable,true,JSON.stringify(st));
    assert.equal(st.autoDiscovered,true);
    assert.equal(st.transport,"http");
    assert.doesNotMatch(JSON.stringify(st),/discovered-local-secret/);

    // 2. Windows Named Pipe transport test (runs on win32; verifies pipe rejection guard on all OSes)
    assert.throws(()=>new MihomoClient({endpoint:"\\\\.\\pipe\\..\\bad"}),(err)=>err.code==="INVALID_PIPE");
    if(process.platform==="win32"){
      const pipeName=`\\\\.\\pipe\\clash-verge-mcp-test-${process.pid}-${Date.now()}`;
      pipeServer=http.createServer(handler);
      await new Promise(r=>pipeServer.listen(pipeName,r));
      await writeFile(path.join(f.root,"clash-verge.yaml"),`external-controller-pipe: ${pipeName}\nsecret: discovered-local-secret\nmixed-port: ${mixedPort}\n`);
      const stPipe=await tool(f.v,"get_status",{});
      assert.equal(stPipe.controllerAvailable,true,JSON.stringify(stPipe));
      assert.equal(stPipe.transport,"pipe");
      assert.equal(stPipe.autoDiscovered,true);
      await writeFile(path.join(f.root,"clash-verge.yaml"),`external-controller: 127.0.0.1:${ctrlPort}\nsecret: discovered-local-secret\nmixed-port: ${mixedPort}\n`);
    }

    // 3. Diagnostic tools: query_dns, test_delay (group & node), verify_route, read_logs (with redaction)
    const dnsRes=await tool(f.v,"query_dns",{name:"chatgpt.example.test",type:"A"});
    assert.equal(dnsRes.answerCount,1,JSON.stringify(dnsRes));
    assert.equal(dnsRes.answers[0].data,"198.51.100.42");

    const grpDelay=await tool(f.v,"test_delay",{target:"Proxy"});
    assert.equal(grpDelay.kind,"group",JSON.stringify(grpDelay));
    assert.equal(grpDelay.delays["Node-A"],188);

    const nodeDelay=await tool(f.v,"test_delay",{target:"Node-A"});
    assert.equal(nodeDelay.kind,"proxy",JSON.stringify(nodeDelay));
    assert.equal(nodeDelay.delay,188);

    const routeRes=await tool(f.v,"verify_route",{url:"http://probe.example.test/generate_204",method:"HEAD"});
    assert.equal(routeRes.statusCode,204,JSON.stringify(routeRes));
    assert.equal(routeRes.rule,"GeoSite");
    assert.deepEqual(routeRes.chains,["Node-A","US-Fallback"]);

    await mkdir(path.join(f.root,"logs"),{recursive:true});
    await writeFile(path.join(f.root,"logs","latest.log"),`time="2026-12-28T01:00:00Z" level=info msg="loaded config"\ntime="2026-12-28T01:01:00Z" level=error msg="upstream failed Authorization: Bearer super-secret-log-token password=my-pass"\n`);
    const logRes=await tool(f.v,"read_logs",{level:"error"});
    assert.equal(logRes.available,true);
    assert.equal(logRes.returnedLines,1);
    assert.doesNotMatch(JSON.stringify(logRes),/super-secret-log-token|my-pass/);
    assert.match(JSON.stringify(logRes),/REDACTED/);

    // 4. mihomo-reload adapter + list_backups drift detection + preview TTL GC
    process.env.CLASH_VERGE_ADAPTER_MODE="mihomo-reload";
    const adSt=await tool(f.v,"adapter_status",{});
    assert.equal(adSt.mode,"mihomo-reload");
    assert.equal(adSt.configured,true);

    // Seed an expired preview in journal to verify automatic GC
    await mkdir(path.join(f.root,"agent-backups"),{recursive:true});
    await writeFile(path.join(f.root,"agent-backups","b-expired-0001.yaml"),"prepend: []\n");
    await writeFile(path.join(f.root,"agent-mcp.json"),JSON.stringify({
      version:1,pending:null,active:null,applied:null,
      backups:[{id:"b-expired-0001",label:"old preview",pid:"L-main",sha:"00",at:Date.now()-(9*24*3600*1000),validated:true,previewOnly:true}],
    }));

    const pv=await tool(f.v,"preview_change",{companion:"rules",patch:{set:{prepend:["DOMAIN,hot.example.test,Proxy"]}}});
    assert.equal(pv.valid,true,JSON.stringify(pv));
    const ap=await tool(f.v,"apply_change",{preview_id:pv.preview_id,confirm_preview:pv.confirm_preview});
    assert.equal(ap.ok,true,JSON.stringify(ap));
    assert.equal(ap.applied,true);
    assert.equal(reloadedPayloads.length,1);
    // Preserved control-plane secret is sent to local mihomo PUT /configs?force=true, never returned in tool result
    assert.match(reloadedPayloads[0],/hot\.example\.test/);
    assert.match(reloadedPayloads[0],/discovered-local-secret/);
    assert.doesNotMatch(JSON.stringify(ap),/discovered-local-secret/);

    const lb1=await tool(f.v,"list_backups",{});
    assert.ok(!lb1.backups.some(b=>b.id==="b-expired-0001"),"expired previewOnly snapshot must be garbage-collected");
    const activeEntry=lb1.backups.find(b=>b.id===pv.preview_id);
    assert.equal(activeEntry.activeForRollback,true);
    assert.equal(activeEntry.drifted,false);

    // Simulate external manual edit -> list_backups detects drift
    const rulesFile=path.join(f.root,"profiles","M-rules.yaml");
    const appliedRulesText=await readFile(rulesFile,"utf8");
    await writeFile(rulesFile,appliedRulesText+"# manual edit\n");
    const lb2=await tool(f.v,"list_backups",{});
    assert.equal(lb2.backups.find(b=>b.id===pv.preview_id).drifted,true);
    assert.equal(lb2.backups.find(b=>b.id===pv.preview_id).activeForRollback,false);

    // Restore applied bytes and rollback with live mihomo-reload
    await writeFile(rulesFile,appliedRulesText);
    const rb=await tool(f.v,"rollback_change",{backup_id:pv.preview_id,txn:ap.rollback_ticket,confirm:"rollback hot reload"});
    assert.equal(rb.rolledBack,true,JSON.stringify(rb));
    assert.equal(rb.liveReload,true);
    assert.equal(reloadedPayloads.length,2);
  } finally {
    delete process.env.CLASH_VERGE_ADAPTER_MODE;
    if(pipeServer) await new Promise(r=>pipeServer.close(r));
    if(ctrlServer) await new Promise(r=>ctrlServer.close(r));
    if(mixedProxyServer) await new Promise(r=>mixedProxyServer.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
function makeGeoIpFixture(cats){
  const entries=[];
  for(const [code,cidrs] of Object.entries(cats)){
    const cidrBufs=cidrs.map(([ipBytes,prefix])=>pbBytes(2,Buffer.concat([pbBytes(1,Buffer.from(ipBytes)),pbUint(2,prefix)])));
    entries.push(pbBytes(1,Buffer.concat([pbBytes(1,Buffer.from(code,"utf8")),...cidrBufs])));
  }
  return Buffer.concat(entries);
}
test("v0.4.0: geoip.dat lookup, local YAML/text rule-providers evaluation, proxy-providers cache + use groups, and scoped domain connection drain",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    // Seed synthetic geoip.dat (CN: 223.5.5.0/24, US: 104.18.0.0/16 + 2606:4700::/32, PRIVATE: 192.168.0.0/16)
    const v6Cf=Buffer.from([0x26,0x06,0x47,0x00,0,0,0,0,0,0,0,0,0,0,0,0]);
    const geoIpBuf=makeGeoIpFixture({
      CN:[[[223,5,5,0],24]],
      US:[[[104,18,0,0],16],[v6Cf,32]],
      PRIVATE:[[[192,168,0,0],16]],
    });
    await writeFile(path.join(f.root,"geoip.dat"),geoIpBuf);

    // 1. inspect_geodata kind='geoip' (category listing, CIDR pagination, IPv4 & IPv6 reverse lookup)
    const giCats=await tool(f.v,"inspect_geodata",{kind:"geoip"});
    assert.equal(giCats.available,true,JSON.stringify(giCats));
    assert.equal(giCats.totalCategories,3);

    const giDetail=await tool(f.v,"inspect_geodata",{kind:"geoip",category:"us"});
    assert.equal(giDetail.exists,true);
    assert.equal(giDetail.count,2);
    assert.ok(giDetail.cidrs.includes("104.18.0.0/16"));

    const giV4=await tool(f.v,"inspect_geodata",{ip:"223.5.5.5"});
    assert.equal(giV4.kind,"geoip");
    assert.equal(giV4.categories[0].category,"cn");
    assert.equal(giV4.categories[0].matchedCidr,"223.5.5.0/24");

    const giV6=await tool(f.v,"inspect_geodata",{ip:"2606:4700::1111"});
    assert.equal(giV6.categories[0].category,"us");

    // 2. Cached proxy-providers + rule-providers in host profile + agent-mcp-core provider copy for mihomo -t
    await mkdir(path.join(f.root,"proxies"),{recursive:true});
    await mkdir(path.join(f.root,"ruleset"),{recursive:true});
    await mkdir(path.join(f.root,"agent-mcp-core","proxies"),{recursive:true});
    await mkdir(path.join(f.root,"agent-mcp-core","ruleset"),{recursive:true});
    const providerNodesYaml=`proxies:\n  - { name: US-Prov-01, type: socks5, server: localhost, port: 12080 }\n  - { name: US-Prov-02, type: socks5, server: localhost, port: 12081 }\n  - { name: JP-Prov-01, type: socks5, server: localhost, port: 12082 }\n`;
    const aiRuleSetYaml=`payload:\n  - '+.ai-ruleset.example.test'\n  - 'exact.ruleset.example.test'\n`;
    const ipRuleSetTxt=`# classical text ruleset\nIP-CIDR,198.51.100.0/24\nDOMAIN-SUFFIX,classical.example.test\n`;
    for(const baseDir of [f.root,path.join(f.root,"agent-mcp-core")]){
      await writeFile(path.join(baseDir,"proxies","us-pool.yaml"),providerNodesYaml);
      await writeFile(path.join(baseDir,"ruleset","ai-domains.yaml"),aiRuleSetYaml);
      await writeFile(path.join(baseDir,"ruleset","custom-classical.txt"),ipRuleSetTxt);
    }

    const groupsCompanion="prepend: []\nappend: []\ndelete: []\n";
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),groupsCompanion);
    const mainWithProviders=config(
      `proxy-providers:\n  us-pool:\n    type: file\n    path: ./proxies/us-pool.yaml\nrule-providers:\n  ai-domains:\n    type: file\n    behavior: domain\n    format: yaml\n    path: ./ruleset/ai-domains.yaml\n  custom-classical:\n    type: file\n    behavior: classical\n    format: text\n    path: ./ruleset/custom-classical.txt\n`
    );
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),mainWithProviders);
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: ProviderSub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n`);

    // Reject unknown GEOIP category in prepend_rules
    const badGeoIp=await tool(f.v,"preview_change",{action:"prepend_rules",rules:["GEOIP,zz_unknown,DIRECT"]});
    assert.equal(badGeoIp.error,true);
    assert.match(badGeoIp.message,/GEOIP category 'zz_unknown' does not exist/);

    // upsert_group filters cached proxy-provider nodes via filter_regex AND supports native provider `use: ["us-pool"]`
    const provPrev=await tool(f.v,"preview_change",{
      changes:[
        {action:"upsert_group",group_spec:{name:"US-CachedPick",type:"fallback",filter_regex:"^US-Prov-"}},
        {action:"upsert_group",group_spec:{name:"US-ProviderUse",type:"url-test",use:["us-pool"],filter:"US-Prov"}},
      ],
    });
    assert.equal(provPrev.valid,true,JSON.stringify(provPrev));
    const provApp=await tool(f.v,"apply_change",{preview_id:provPrev.preview_id,confirm_preview:provPrev.confirm_preview});
    assert.equal(provApp.ok,true,JSON.stringify(provApp));
    const savedGrp=parseConfig(await readFile(path.join(f.root,"profiles","M-groups.yaml"),"utf8")).data;
    assert.deepEqual(savedGrp.prepend[0].use,["us-pool"]);
    assert.equal(savedGrp.prepend[0].filter,"^US-Prov-");
    assert.deepEqual(savedGrp.prepend[1].use,["us-pool"]);

    // 3. inspect_rules penetrates RULE-SET (domain & classical) and GEOIP
    const rsServer=http.createServer((_req,res)=>{
      res.writeHead(200,{"content-type":"application/json"});
      res.end(JSON.stringify({rules:[
        {index:0,type:"RuleSet",payload:"ai-domains",proxy:"US-CachedPick",extra:{hitCount:2,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
        {index:1,type:"RuleSet",payload:"custom-classical",proxy:"US-ProviderUse",extra:{hitCount:1,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
        {index:2,type:"GeoIP",payload:"cn",proxy:"DIRECT",extra:{hitCount:10,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
        {index:3,type:"Match",payload:"",proxy:"Proxy",extra:{hitCount:5,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
      ]}));
    });
    await new Promise(r=>rsServer.listen(0,"127.0.0.1",r));
    try {
      const rsPort=rsServer.address().port;
      const hitDomainRs=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${rsPort}`,domain:"app.ai-ruleset.example.test"});
      assert.equal(hitDomainRs.rulesetEvaluated,true,JSON.stringify(hitDomainRs));
      assert.equal(hitDomainRs.firstMatch.type,"RuleSet");
      assert.equal(hitDomainRs.firstMatch.payload,"ai-domains");

      const hitClassicalIp=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${rsPort}`,ip:"198.51.100.88"});
      assert.equal(hitClassicalIp.firstMatch.type,"RuleSet");
      assert.equal(hitClassicalIp.firstMatch.payload,"custom-classical");

      const hitGeoIp=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${rsPort}`,ip:"223.5.5.5"});
      assert.equal(hitGeoIp.geoipEvaluated,true,JSON.stringify(hitGeoIp));
      assert.equal(hitGeoIp.firstMatch.type,"GeoIP");
      assert.equal(hitGeoIp.firstMatch.proxy,"DIRECT");
    } finally { await new Promise(r=>rsServer.close(r)); }

    // 4. Scoped connection drain by domain suffixes (drains target service pool while preserving unrelated traffic)
    m.state.connections=[
      {id:"conn-oai-1",metadata:{host:"chatgpt.example.test"},chains:["Node-A"],rule:"Domain"},
      {id:"conn-oai-2",metadata:{host:"api.chatgpt.example.test"},chains:["Node-A"],rule:"DomainSuffix"},
      {id:"conn-keep-1",metadata:{host:"bank.unrelated.test"},chains:["DIRECT"],rule:"Match"},
    ];
    // Confirmation required & wildcard/TLD-only rejected
    assert.equal((await tool(f.v,"inspect_connections",{drain_domains:["chatgpt.example.test"]})).error,true);
    assert.equal((await tool(f.v,"inspect_connections",{drain_domains:["com"],confirm:"no tld"})).error,true);

    const drained=await tool(f.v,"inspect_connections",{drain_domains:["chatgpt.example.test"],confirm:"drain stale chatgpt pool"});
    assert.equal(drained.scope,"scoped_domain_drain",JSON.stringify(drained));
    assert.equal(drained.closedCount,2);
    assert.equal(m.state.connections.length,1);
    assert.equal(m.state.connections[0].id,"conn-keep-1");
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
test("v0.5.0: declarative policy recipes (service_egress & tun_safe_guard) and diff_runtime drift & degraded group inspection",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    const mainWithProviderDns=config(`dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  nameserver-policy:\n    resolver-host.provider.test: https://dns.provider.test/dns-query/fake-token\n`);
    const mergeTemplate="# Profile Enhancement Merge Template for Clash Verge\n\n";
    const groupsCompanion="prepend: []\nappend: []\ndelete: []\n";
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),mainWithProviderDns);
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),mergeTemplate);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),groupsCompanion);
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: RecipeSub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    // Seed geosite.dat (including CN for mihomo's built-in VerifyGeoSite check) & Country.mmdb in both root and agent-mcp-core
    const geoBuf=makeGeoSiteFixture({
      CN:[[2,"baidu.com"],[2,"qq.com"]],
      OPENAI:[[2,"openai.com"],[2,"chatgpt.com"]],
      GOOGLE:[[2,"google.com"],[2,"youtube.com"]],
      META:[[2,"facebook.com"],[2,"instagram.com"]],
      LINKEDIN:[[2,"linkedin.com"],[2,"licdn.com"]],
    });
    const cnMmdb=makeIpv4MmdbFixture("GeoLite2-Country",223,mmdbMap([["country",mmdbMap([["iso_code",mmdbStr("CN")]])]]));
    await mkdir(path.join(f.root,"agent-mcp-core"),{recursive:true});
    await writeFile(path.join(f.root,"geosite.dat"),geoBuf);
    await writeFile(path.join(f.root,"agent-mcp-core","geosite.dat"),geoBuf);
    await writeFile(path.join(f.root,"Country.mmdb"),cnMmdb);
    await writeFile(path.join(f.root,"agent-mcp-core","Country.mmdb"),cnMmdb);

    // 1. Unknown service / geosite is rejected cleanly before preview write
    const badRecipe=await tool(f.v,"preview_change",{
      recipe:"service_egress",
      recipe_spec:{services:["nonexistent_svc_xyz"],group_name:"US-Fallback",filter_regex:"^Node-"},
    });
    assert.equal(badRecipe.error,true);
    assert.match(badRecipe.message,/does not exist in local geosite\.dat/);

    // 2. Declarative service_egress recipe: chatgpt(alias->openai) + google + meta + linkedin -> US-Fallback + DoH DNS
    const recPrev=await tool(f.v,"preview_change",{
      recipe:"service_egress",
      recipe_spec:{
        services:["chatgpt","google","meta","linkedin"],
        group_name:"US-Fallback",
        group_type:"fallback",
        filter_regex:"^Node-[AB]$",
        extra_domains:["custom-ai.example.test"],
      },
    });
    assert.equal(recPrev.valid,true,JSON.stringify(recPrev));
    assert.equal(recPrev.bundle,true);
    assert.equal(recPrev.recipe,"service_egress");
    assert.equal(recPrev.targets.length,3);

    const recApp=await tool(f.v,"apply_change",{preview_id:recPrev.preview_id,confirm_preview:recPrev.confirm_preview});
    assert.equal(recApp.ok,true,JSON.stringify(recApp));

    const diskRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.equal(diskRules.prepend[0],"DOMAIN,dl.google.com,DIRECT");
    assert.ok(diskRules.prepend.includes("GEOSITE,openai,US-Fallback"));
    assert.ok(diskRules.prepend.includes("GEOSITE,google,US-Fallback"));
    assert.ok(diskRules.prepend.includes("GEOSITE,meta,US-Fallback"));
    assert.ok(diskRules.prepend.includes("GEOSITE,linkedin,US-Fallback"));
    assert.ok(diskRules.prepend.includes("DOMAIN-SUFFIX,custom-ai.example.test,US-Fallback"));

    const diskMerge=parseConfig(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8")).data;
    assert.equal(diskMerge.dns["nameserver-policy"]["resolver-host.provider.test"],"https://dns.provider.test/dns-query/fake-token");
    assert.deepEqual(diskMerge.dns.fallback,["https://1.1.1.1/dns-query#US-Fallback","https://8.8.8.8/dns-query#US-Fallback"]);

    // 3. diff_runtime detects un-reloaded disk group/rules + temporary mode drift + degraded automatic group
    m.state.mode="direct";
    m.groups["Node-A"]={name:"Node-A",type:"Socks5",history:[{time:"2026-12-28T00:00:00Z",delay:0}]};
    m.groups["Node-B"]={name:"Node-B",type:"Socks5",history:[{time:"2026-12-28T00:00:00Z",delay:0}]};
    const drift=await tool(f.v,"diff_runtime",{});
    assert.equal(drift.inSync,false,JSON.stringify(drift));
    assert.equal(drift.reloadRecommended,true);
    assert.ok(drift.groups.onlyOnDisk.includes("US-Fallback"));
    assert.ok(drift.settingDrifts.some(d=>d.field==="mode"&&d.disk==="rule"&&d.runtime==="direct"));
    assert.ok(drift.groups.degradedAutomaticGroups.some(g=>g.group==="Auto"),JSON.stringify(drift.groups));

    // Rollback service_egress bundle
    const rb1=await tool(f.v,"rollback_change",{backup_id:recPrev.preview_id,txn:recApp.rollback_ticket,confirm:"rollback recipe"});
    assert.equal(rb1.rolledBack,true);

    // 4. tun_safe_guard recipe adds process offload + full IPv4/IPv6 private/link-local/CGNAT direct guards + fake-ip-filter
    const tunPrev=await tool(f.v,"preview_change",{
      recipe:"tun_safe_guard",
      recipe_spec:{processes:["ollama.exe","dockerd.exe"],configure_fake_ip_filter:true},
    });
    assert.equal(tunPrev.valid,true,JSON.stringify(tunPrev));
    assert.equal(tunPrev.recipe,"tun_safe_guard");
    const tunApp=await tool(f.v,"apply_change",{preview_id:tunPrev.preview_id,confirm_preview:tunPrev.confirm_preview});
    assert.equal(tunApp.ok,true);
    const tunRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.ok(tunRules.prepend.includes("PROCESS-NAME,ollama.exe,DIRECT"));
    assert.ok(tunRules.prepend.includes("IP-CIDR,169.254.0.0/16,DIRECT,no-resolve"));
    assert.ok(tunRules.prepend.includes("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"));
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
function mmdbStr(s){
  const b=Buffer.from(s,"utf8");
  if(b.length<29) return Buffer.concat([Buffer.from([(2<<5)|b.length]),b]);
  return Buffer.concat([Buffer.from([(2<<5)|29,b.length-29]),b]);
}
function mmdbUint32(n){
  const b=Buffer.alloc(4); b.writeUInt32BE(n,0);
  return Buffer.concat([Buffer.from([(6<<5)|4]),b]);
}
function mmdbUint16(n){
  const b=Buffer.alloc(2); b.writeUInt16BE(n,0);
  return Buffer.concat([Buffer.from([(5<<5)|2]),b]);
}
function mmdbMap(entries){
  const parts=[Buffer.from([(7<<5)|entries.length])];
  for(const [k,v] of entries) parts.push(mmdbStr(k),v);
  return Buffer.concat(parts);
}
function makeIpv4MmdbFixture(databaseType,prefixByte,recordBuf){
  // IPv4-only MMDB (ip_version=4, record_size=24): 8 nodes matching first octet == prefixByte
  const nodeCount=9;
  const tree=Buffer.alloc(nodeCount*6);
  const setRec=(node,bit,val)=>{
    const off=node*6+(bit*3);
    tree[off]=(val>>16)&0xff; tree[off+1]=(val>>8)&0xff; tree[off+2]=val&0xff;
  };
  for(let i=0;i<8;i++){
    const bit=(prefixByte>>(7-i))&1;
    const next=i===7?(nodeCount+16):(i+1);
    setRec(i,bit,next);
    setRec(i,1-bit,nodeCount); // empty sentinel
  }
  setRec(8,0,nodeCount); setRec(8,1,nodeCount);
  const sep=Buffer.alloc(16,0);
  const marker=Buffer.from([0xab,0xcd,0xef,...Buffer.from("MaxMind.com","ascii")]);
  const meta=mmdbMap([
    ["node_count",mmdbUint32(nodeCount)],
    ["record_size",mmdbUint16(24)],
    ["ip_version",mmdbUint16(4)],
    ["database_type",mmdbStr(databaseType)],
  ]);
  return Buffer.concat([tree,sep,recordBuf,marker,meta]);
}
test("v0.6.0: audit_companions self-healing after subscription node rename, MMDB (Country + ASN) lookup & IP-ASN rules, and real .mrs v1 binary ruleset evaluation",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    // 1. Seed synthetic Country.mmdb (104.x.x.x -> US) and ASN.mmdb (104.x.x.x -> AS13335 Cloudflare)
    const countryRec=mmdbMap([["country",mmdbMap([["iso_code",mmdbStr("US")],["names",mmdbMap([["en",mmdbStr("United States")]])]])]]);
    const asnRec=mmdbMap([["autonomous_system_number",mmdbUint32(13335)],["autonomous_system_organization",mmdbStr("CLOUDFLARENET")]]);
    await writeFile(path.join(f.root,"Country.mmdb"),makeIpv4MmdbFixture("GeoLite2-Country",104,countryRec));
    await writeFile(path.join(f.root,"ASN.mmdb"),makeIpv4MmdbFixture("GeoLite2-ASN",104,asnRec));

    const mmdbLookup=await tool(f.v,"inspect_geodata",{kind:"mmdb",ip:"104.18.32.47"});
    assert.equal(mmdbLookup.available,true,JSON.stringify(mmdbLookup));
    assert.equal(mmdbLookup.countryCode,"US");
    assert.equal(mmdbLookup.asn,13335);
    assert.equal(mmdbLookup.asnOrg,"CLOUDFLARENET");

    // 2. Compile real .mrs v1 domain & ipcidr binary rule-sets using verge-mihomo convert-ruleset (when coreAvailable)
    await mkdir(path.join(f.root,"ruleset"),{recursive:true});
    if(coreAvailable){
      const domSrc=path.join(f.root,"ruleset","mrs-dom-src.txt");
      const domMrs=path.join(f.root,"ruleset","mrs-domains.mrs");
      const ipSrc=path.join(f.root,"ruleset","mrs-ip-src.txt");
      const ipMrs=path.join(f.root,"ruleset","mrs-ips.mrs");
      await writeFile(domSrc,"+.mrs-ai.example.test\nexact-mrs.example.test\n*.wild-mrs.example.test\n");
      await writeFile(ipSrc,"203.0.113.0/24\n2001:db8:abcd::/48\n");
      await new Promise((res,rej)=>{
        const p=spawn(core,["convert-ruleset","domain","text",domSrc,domMrs]);
        p.on("exit",code=>code===0?res():rej(new Error("convert domain mrs exit "+code)));
      });
      await new Promise((res,rej)=>{
        const p=spawn(core,["convert-ruleset","ipcidr","text",ipSrc,ipMrs]);
        p.on("exit",code=>code===0?res():rej(new Error("convert ipcidr mrs exit "+code)));
      });

      const mainWithMrs=config(
        `rule-providers:\n  mrs-domains:\n    type: file\n    behavior: domain\n    format: mrs\n    path: ./ruleset/mrs-domains.mrs\n  mrs-ips:\n    type: file\n    behavior: ipcidr\n    format: mrs\n    path: ./ruleset/mrs-ips.mrs\n`
      );
      await writeFile(path.join(f.root,"profiles","L-main.yaml"),mainWithMrs);

      const mrsServer=http.createServer((_req,res)=>{
        res.writeHead(200,{"content-type":"application/json"});
        res.end(JSON.stringify({rules:[
          {index:0,type:"RuleSet",payload:"mrs-domains",proxy:"Proxy",extra:{hitCount:1,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
          {index:1,type:"RuleSet",payload:"mrs-ips",proxy:"Auto",extra:{hitCount:1,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
          {index:2,type:"IP-ASN",payload:"13335",proxy:"Proxy",extra:{hitCount:4,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
          {index:3,type:"Match",payload:"",proxy:"DIRECT",extra:{hitCount:9,disabled:false,hitAt:"2026-12-28T00:00:00Z"}},
        ]}));
      });
      await new Promise(r=>mrsServer.listen(0,"127.0.0.1",r));
      try {
        const mp=mrsServer.address().port;
        const rDom=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${mp}`,domain:"api.mrs-ai.example.test"});
        assert.equal(rDom.rulesetEvaluated,true,JSON.stringify(rDom));
        assert.equal(rDom.binaryRuleSetsSkipped,undefined,"no binary rulesets should be skipped");
        assert.equal(rDom.firstMatch.payload,"mrs-domains");

        const rWild=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${mp}`,domain:"sub.wild-mrs.example.test"});
        assert.equal(rWild.firstMatch.payload,"mrs-domains");

        const rIp=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${mp}`,ip:"203.0.113.77"});
        assert.equal(rIp.firstMatch.payload,"mrs-ips");

        const rAsn=await tool(f.v,"inspect_rules",{controller:`127.0.0.1:${mp}`,ip:"104.18.1.1"});
        assert.equal(rAsn.asnEvaluated,true,JSON.stringify(rAsn));
        assert.equal(rAsn.firstMatch.type,"IP-ASN");
        assert.equal(rAsn.firstMatch.payload,"13335");
      } finally { await new Promise(r=>mrsServer.close(r)); }
    }

    // 3. audit_companions: simulate remote subscription node rename ("US-OpenAI-01" -> "US-OpenAI-v2-01") + shadowed dead rule + dropped provider DNS
    const subRenamed=`mode: rule\nmixed-port: 18997\nallow-lan: false\nipv6: false\ndns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  nameserver-policy:\n    entry.provider.test: https://dns.provider.test/dns-query\nproxies:\n  - { name: US-OpenAI-v2-01, type: socks5, server: localhost, port: 11080 }\n  - { name: US-OpenAI-v2-02, type: socks5, server: localhost, port: 11081 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [US-OpenAI-v2-01, US-OpenAI-v2-02, DIRECT] }\nrules:\n  - 'MATCH,DIRECT'\n`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),subRenamed);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),`prepend:\n  - name: US-Fallback\n    type: fallback\n    proxies:\n      - US-OpenAI-01\n      - US-OpenAI-v2-02\n    url: https://www.gstatic.com/generate_204\n    interval: 300\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-rules.yaml"),`prepend:\n  - 'DOMAIN-SUFFIX,openai.example.test,US-Fallback'\n  - 'DOMAIN,api.openai.example.test,US-Fallback'\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),`dns:\n  nameserver-policy:\n    other.test: 223.5.5.5\n  fallback:\n    - https://1.1.1.1/dns-query#GhostGroup\n`);
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: Sub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    const audit=await tool(f.v,"audit_companions",{});
    assert.equal(audit.healthy,false,JSON.stringify(audit));
    assert.equal(audit.issues.danglingGroupMembers.length,1);
    assert.equal(audit.issues.danglingGroupMembers[0].missingMember,"US-OpenAI-01");
    assert.equal(audit.issues.danglingGroupMembers[0].suggestions[0],"US-OpenAI-v2-01");
    assert.equal(audit.issues.shadowedRules.length,1);
    assert.equal(audit.issues.danglingDnsRefs.length,1);
    assert.equal(audit.issues.danglingDnsRefs[0].target,"GhostGroup");
    assert.deepEqual(audit.issues.droppedProviderPolicies,["entry.provider.test"]);
    assert.ok(audit.suggestedPreviewArgs,"self-heal preview args generated");

    // Fix merge GhostGroup -> US-Fallback and apply suggested self-heal bundle -> verifies clean mihomo -t & healthy audit!
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),`dns:\n  fallback:\n    - https://1.1.1.1/dns-query#US-Fallback\n`);
    const healPrev=await tool(f.v,"preview_change",audit.suggestedPreviewArgs);
    assert.equal(healPrev.valid,true,JSON.stringify(healPrev));
    const healApp=await tool(f.v,"apply_change",{preview_id:healPrev.preview_id,confirm_preview:healPrev.confirm_preview});
    assert.equal(healApp.ok,true);

    const auditAfter=await tool(f.v,"audit_companions",{});
    assert.equal(auditAfter.healthy,true,JSON.stringify(auditAfter));
  } finally {delete process.env.CLASH_VERGE_SECRET;await m.close();await rm(f.root,{recursive:true,force:true});}
});
test("v0.7.0: --doctor CLI (Markdown & JSON privacy), MCP resources/prompts protocol, and compare_profiles migration readiness",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  let client;
  try {
    // Prepare primary & backup remote profiles + companions + geodata
    const primaryYaml=`mode: rule\nmixed-port: 18997\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver-policy:\n    sub1.provider.test: https://dns1.provider.test/dns-query\nproxies:\n  - { name: "🇺🇸 US-01", type: socks5, server: localhost, port: 11080 }\n  - { name: "🇭🇰 HK-01", type: socks5, server: localhost, port: 11081 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["🇺🇸 US-01", "🇭🇰 HK-01", DIRECT] }\n  - { name: OpenAI, type: select, proxies: ["🇺🇸 US-01"] }\nrules:\n  - 'MATCH,DIRECT'\n`;
    const backupYaml=`mode: rule\nmixed-port: 18997\ndns:\n  enable: true\n  enhanced-mode: fake-ip\nproxies:\n  - { name: "🇯🇵 JP-01", type: socks5, server: localhost, port: 12080 }\n  - { name: "🇸🇬 SG-01", type: socks5, server: localhost, port: 12081 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["🇯🇵 JP-01", "🇸🇬 SG-01", DIRECT] }\nrules:\n  - 'MATCH,DIRECT'\n`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),primaryYaml);
    await writeFile(path.join(f.root,"profiles","R-backup.yaml"),backupYaml);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),`prepend:\n  - name: US-Fallback\n    type: fallback\n    proxies:\n      - "🇺🇸 US-01"\n    url: https://www.gstatic.com/generate_204\n    interval: 300\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-rules.yaml"),`prepend:\n  - 'DOMAIN-SUFFIX,chatgpt.example.test,US-Fallback'\n  - 'DOMAIN-SUFFIX,legacy.example.test,OpenAI'\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: PrimarySub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n  - uid: R-backup\n    type: remote\n    name: BackupSub\n    file: R-backup.yaml\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n`);
    await writeFile(path.join(f.root,"geosite.dat"),makeGeoSiteFixture({OPENAI:[[2,"openai.com"]]}));
    await writeFile(path.join(f.root,"geoip.dat"),makeGeoIpFixture({CN:[[[223,5,5,0],24]]}));

    // 1. compare_profiles detects region coverage, missing groups, and companion migration gaps
    const cmp=await tool(f.v,"compare_profiles",{target_profile:"R-backup"});
    assert.equal(cmp.baseProfile.regions.US,1,JSON.stringify(cmp));
    assert.equal(cmp.targetProfile.regions.JP,1);
    assert.deepEqual(cmp.comparison.sharedGroups,["Proxy"]);
    assert.deepEqual(cmp.comparison.groupsMissingInTarget,["OpenAI"]);
    assert.equal(cmp.comparison.companionMigration.readyWithoutEdits,false);
    assert.equal(cmp.comparison.companionMigration.incompatibleCompanionNodes[0].missingNodeInTarget,"🇺🇸 US-01");
    assert.deepEqual(cmp.comparison.companionMigration.incompatibleCompanionRuleTargets,["OpenAI"]);

    // 2. MCP stdio Resources & Prompts verification
    const transport=new StdioClientTransport({
      command:process.execPath,
      args:[path.join(repo,"dist/cli.js")],
      env:{...process.env,CLASH_VERGE_DIR:f.root,CLASH_VERGE_CONTROLLER:`127.0.0.1:${m.port}`,CLASH_VERGE_SECRET:"mock-local-secret"},
    });
    client=new Client({name:"v070-client",version:"0.7.0"});
    await client.connect(transport);

    const resList=await client.listResources();
    const uris=resList.resources.map(r=>r.uri);
    assert.ok(uris.includes("clash-verge://status"),JSON.stringify(uris));
    assert.ok(uris.includes("clash-verge://companions/audit"));
    const statusResource=await client.readResource({uri:"clash-verge://status"});
    const statusJson=JSON.parse(statusResource.contents[0].text);
    assert.equal(statusJson.controllerAvailable,true);
    assert.doesNotMatch(statusResource.contents[0].text,/mock-local-secret/);

    const promptList=await client.listPrompts();
    const promptNames=promptList.prompts.map(p=>p.name);
    assert.deepEqual(promptNames.sort(),["diagnose-domain","heal-after-update","optimize-browsing","optimize-daily-browsing","route-services","unlock-meta-and-copilot"]);
    const routePrompt=await client.getPrompt({name:"route-services",arguments:{services:"chatgpt,google",node_filter:"US",group_name:"US-Auto"}});
    assert.match(routePrompt.messages[0].content.text,/service_egress/);
    assert.match(routePrompt.messages[0].content.text,/US-Auto/);

    // 3. CLI --doctor --json & Markdown privacy verification (no paths, secrets, or profile UIDs leaked)
    const runDoc=(extraArgs)=>new Promise((res,rej)=>{
      const p=spawn(process.execPath,[path.join(repo,"dist/cli.js"),"--doctor",...extraArgs],{
        env:{...process.env,CLASH_VERGE_DIR:f.root,CLASH_VERGE_CONTROLLER:`127.0.0.1:${m.port}`,CLASH_VERGE_SECRET:"mock-local-secret"},
      });
      let out="",err="";
      p.stdout.on("data",d=>out+=d.toString("utf8"));
      p.stderr.on("data",d=>err+=d.toString("utf8"));
      p.on("exit",code=>res({code,out,err}));
      p.on("error",rej);
    });
    const docJson=await runDoc(["--json"]);
    assert.equal(docJson.code,0,docJson.out+docJson.err);
    const parsedDoc=JSON.parse(docJson.out);
    assert.equal(parsedDoc.controlPlaneReady,true);
    assert.doesNotMatch(docJson.out,/mock-local-secret|L-main|PrimarySub|clash-agent-fixture/);

    const docMd=await runDoc([]);
    assert.equal(docMd.code,0);
    assert.match(docMd.out,/# Clash Verge Agent MCP Doctor/);
    assert.doesNotMatch(docMd.out,/mock-local-secret|L-main|clash-agent-fixture/);
  } finally {
    if(client) await client.close().catch(()=>{});
    delete process.env.CLASH_VERGE_SECRET;
    await m.close();
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v0.8.0: deep redaction (DoH path tokens, URL query secrets, PEM private keys) & anti-ClickFix repository hygiene gate",async()=>{
  const sample={
    doh:"https://resolver.example.test:10455/dns-query/SecretDoHPathToken987654",
    subUrl:"https://sub.example.test/api/v1/client/subscribe?token=SubSecretToken12345&flag=meta",
    pem:["-----BEGIN","PRIVATE KEY-----","\nFAKE_UNIT_TEST_KEY_PAYLOAD\n","-----END","PRIVATE KEY-----"].join(" ").replace(" \n","\n").replace("\n ","\n"),
    wg:"private-key: WgSuperSecretKeyValue12345=",
  };
  const redactedStr=JSON.stringify(redact(sample));
  assert.doesNotMatch(redactedStr,/SecretDoHPathToken987654|SubSecretToken12345|FAKE_UNIT_TEST_KEY_PAYLOAD|WgSuperSecretKeyValue12345/);
  assert.match(redactedStr,/\/dns-query\/\[REDACTED\]/);
  assert.match(redactedStr,/token=\[REDACTED\]/);
  assert.match(redactedStr,/\[REDACTED-PRIVATE-KEY\]/);

  // Verify repository hygiene & anti-ClickFix check passes
  const hygiene=await new Promise((res,rej)=>{
    const p=spawn(process.execPath,[path.join(repo,"scripts","check-hygiene.mjs")],{cwd:repo});
    let out="",err="";
    p.stdout.on("data",d=>out+=d.toString("utf8"));
    p.stderr.on("data",d=>err+=d.toString("utf8"));
    p.on("exit",code=>res({code,out,err}));
    p.on("error",rej);
  });
  assert.equal(hygiene.code,0,hygiene.out+hygiene.err);
});
test("v0.9.0: stream telemetry (inspect_runtime_metrics & read_logs stream), subscription_quota, audit_routing batch trace, flush_dns_cache, config.yaml render parity & --print-mcp-config",async()=>{
  const f=await fixture();
  let streamServer;
  let flushedCalls=[];
  try {
    streamServer=http.createServer(async(req,res)=>{
      if(req.headers.authorization!=="Bearer mock-stream-secret"){res.writeHead(401);res.end("denied");return;}
      const u=new URL(req.url,"http://localhost");
      if(u.pathname==="/traffic"){
        res.writeHead(200,{"content-type":"application/json"});
        res.write(JSON.stringify({up:2048,down:8192})+"\n");
        res.write(JSON.stringify({up:4096,down:16384})+"\n");
        setTimeout(()=>{try{res.end();}catch{}},120);
        return;
      }
      if(u.pathname==="/memory"){
        res.writeHead(200,{"content-type":"application/json"});
        res.write(JSON.stringify({inuse:52428800,oslimit:0})+"\n");
        res.end();
        return;
      }
      if(u.pathname==="/logs"){
        res.writeHead(200,{"content-type":"application/json"});
        res.write(JSON.stringify({type:"info",payload:"[TCP] dial US-Fallback Authorization: Bearer secret-stream-tok"})+"\n");
        res.end();
        return;
      }
      if(u.pathname==="/connections"){
        res.writeHead(200,{"content-type":"application/json"});
        res.end(JSON.stringify({
          uploadTotal:100000,downloadTotal:500000,
          connections:[
            {id:"c1",metadata:{host:"chatgpt.com",process:"chrome.exe"},chains:["Node-A","US-Fallback"],upload:40000,download:200000},
            {id:"c2",metadata:{host:"baidu.com",process:"curl.exe"},chains:["DIRECT"],upload:1000,download:5000},
          ],
        }));
        return;
      }
      if(u.pathname==="/cache/fakeip/flush"&&req.method==="POST"){flushedCalls.push("fakeip");res.writeHead(204);res.end();return;}
      if(u.pathname==="/cache/dns/flush"&&req.method==="POST"){flushedCalls.push("dns");res.writeHead(204);res.end();return;}
      if(u.pathname==="/dns/query"){
        const qn=u.searchParams.get("name");
        const ip=qn==="www.baidu.com"?"223.5.5.5":"104.18.32.47";
        res.writeHead(200,{"content-type":"application/json"});
        res.end(JSON.stringify({Status:0,Answer:[{name:qn,type:1,TTL:60,data:ip}]}));
        return;
      }
      if(u.pathname==="/rules"){
        res.writeHead(200,{"content-type":"application/json"});
        res.end(JSON.stringify({rules:[
          {index:0,type:"GeoSite",payload:"openai",proxy:"Proxy",extra:{disabled:false}},
          {index:1,type:"GeoIP",payload:"cn",proxy:"DIRECT",extra:{disabled:false}},
          {index:2,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
        ]}));
        return;
      }
      if(u.pathname==="/configs"){
        res.writeHead(200,{"content-type":"application/json"});
        res.end(JSON.stringify({mode:"rule",ipv6:true,"mixed-port":18997,tun:{enable:false}}));
        return;
      }
      if(u.pathname==="/proxies"){
        res.writeHead(200,{"content-type":"application/json"});
        res.end(JSON.stringify({proxies:{Proxy:{name:"Proxy",type:"Selector",now:"Node-A",all:["Node-A","Node-B","DIRECT"]},Auto:{name:"Auto",type:"URLTest",now:"Node-A",all:["Node-A","Node-B"]}}}));
        return;
      }
      res.writeHead(404); res.end("{}");
    });
    await new Promise(r=>streamServer.listen(0,"127.0.0.1",r));
    const sp=streamServer.address().port;
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${sp}`;
    process.env.CLASH_VERGE_SECRET="mock-stream-secret";

    // 1. inspect_runtime_metrics samples /traffic + /memory + /connections process aggregation
    const metrics=await tool(f.v,"inspect_runtime_metrics",{sample_ms:400});
    assert.equal(metrics.traffic.sampleCount,2,JSON.stringify(metrics));
    assert.equal(metrics.traffic.downPeakBps,16384);
    assert.equal(metrics.memory.inuseMB,50);
    assert.equal(metrics.connectionsSummary.topProcesses[0].process,"chrome.exe");

    // 2. read_logs source='stream' samples live /logs and redacts credentials
    const liveLogs=await tool(f.v,"read_logs",{source:"stream",duration_ms:400,level:"info"});
    assert.equal(liveLogs.source,"stream",JSON.stringify(liveLogs));
    assert.equal(liveLogs.returnedLines,1);
    assert.doesNotMatch(JSON.stringify(liveLogs),/secret-stream-tok/);
    assert.match(JSON.stringify(liveLogs),/REDACTED/);

    // 3. subscription_quota reads cached extra metadata without leaking URL
    const futureTs=Math.floor(Date.now()/1000)+30*86400;
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: MainSub\n    url: https://sub.secret.example.test/link?token=TopSecretSubUrlToken\n    file: L-main.yaml\n    updated: 1767000000\n    extra:\n      upload: 10737418240\n      download: 42949672960\n      total: 214748364800\n      expire: ${futureTs}\n    option:\n      rules: M-rules\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n`);
    const quota=await tool(f.v,"subscription_quota",{});
    assert.equal(quota.subscriptions.length,1,JSON.stringify(quota));
    assert.equal(quota.subscriptions[0].usedGB,50);
    assert.equal(quota.subscriptions[0].totalGB,200);
    assert.equal(quota.subscriptions[0].remainingGB,150);
    assert.equal(quota.subscriptions[0].usagePercent,25);
    assert.doesNotMatch(JSON.stringify(quota),/TopSecretSubUrlToken|sub\.secret\.example/);

    // 4. audit_routing batch traces domains + auto-resolved IPs across GeoSite & GeoIP
    await writeFile(path.join(f.root,"geosite.dat"),makeGeoSiteFixture({OPENAI:[[2,"chatgpt.com"]]}));
    await writeFile(path.join(f.root,"geoip.dat"),makeGeoIpFixture({CN:[[[223,5,5,0],24]]}));
    const batch=await tool(f.v,"audit_routing",{domains:["chatgpt.com","www.baidu.com"]});
    assert.equal(batch.totalDomains,2,JSON.stringify(batch));
    assert.equal(batch.results[0].target,"Proxy");
    assert.equal(batch.results[0].ruleType,"GeoSite");
    assert.equal(batch.results[1].target,"DIRECT");
    assert.equal(batch.results[1].ruleType,"GeoIP");

    // 5. flush_dns_cache requires confirm and flushes both fakeip and dns caches
    assert.equal((await tool(f.v,"flush_dns_cache",{cache:"both"})).error,true);
    const fl=await tool(f.v,"flush_dns_cache",{cache:"both",confirm:"flush stale fakeip after rule edit"});
    assert.equal(fl.ok,true,JSON.stringify(fl));
    assert.deepEqual(fl.flushed,["fakeip","dns"]);
    assert.deepEqual(flushedCalls,["fakeip","dns"]);

    // 6. config.yaml ipv6:true parity eliminates false settingDrifts in diff_runtime
    await writeFile(path.join(f.root,"config.yaml"),"ipv6: true\nmixed-port: 18997\n");
    const dr=await tool(f.v,"diff_runtime",{});
    assert.deepEqual(dr.settingDrifts,[],JSON.stringify(dr.settingDrifts));

    // 7. --print-mcp-config outputs forward-slash zero-secret JSON
    const snippetOut=await new Promise((res,rej)=>{
      const p=spawn(process.execPath,[path.join(repo,"dist/cli.js"),"--print-mcp-config","--client","opencode"],{
        env:{...process.env,CLASH_VERGE_DIR:f.root},
      });
      let out=""; p.stdout.on("data",d=>out+=d.toString("utf8"));
      p.on("exit",code=>res({code,out})); p.on("error",rej);
    });
    assert.equal(snippetOut.code,0);
    const snippetJson=JSON.parse(snippetOut.out);
    assert.equal(snippetJson.mcp["clash-verge"].type,"local");
    assert.doesNotMatch(snippetOut.out,/mock-stream-secret|\\\\/);
  } finally {
    delete process.env.CLASH_VERGE_SECRET;
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(streamServer) await new Promise(r=>streamServer.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v0.9.1: structured [CODE] error envelope with Recovery hints, Codex TOML & Claude/Cursor --print-mcp-config, and bilingual README parity",async()=>{
  const f=await fixture();
  try {
    // 1. Structured error envelope across validation, confirmation, policy, and profile errors
    const e1=await tool(f.v,"read_config",{profile:"NoSuchProfile"});
    assert.equal(e1.error,true);
    assert.match(e1.message,/^\[UNKNOWN_PROFILE\] .* \(Recovery: .*\)$/);

    const e2=await tool(f.v,"apply_change",{preview_id:"b-missing"});
    assert.equal(e2.error,true);
    assert.match(e2.message,/^\[APPLY_REQUIRES_CONFIRMATION\] .* \(Recovery: .*\)$/);

    const e3=await tool(f.v,"flush_dns_cache",{cache:"fakeip"});
    assert.equal(e3.error,true);
    assert.match(e3.message,/^\[CONFIRMATION_REQUIRED\] .* \(Recovery: .*\)$/);

    const e4=await tool(f.v,"query_dns",{name:"example.com",controller:"127.0.0.1:1"});
    assert.equal(e4.error,true);
    assert.match(e4.message,/^\[UNAVAILABLE\] .* \(Recovery: .*\)$/);

    // 2. --print-mcp-config supports claude, cursor, and codex (TOML)
    const runCfg=(clientName)=>new Promise((res,rej)=>{
      const p=spawn(process.execPath,[path.join(repo,"dist/cli.js"),"--print-mcp-config","--client",clientName],{
        env:{...process.env,CLASH_VERGE_DIR:f.root},
      });
      let out="",err="";
      p.stdout.on("data",d=>out+=d.toString("utf8"));
      p.stderr.on("data",d=>err+=d.toString("utf8"));
      p.on("exit",code=>res({code,out,err}));
      p.on("error",rej);
    });

    const codexToml=await runCfg("codex");
    assert.equal(codexToml.code,0,codexToml.err);
    assert.match(codexToml.out,/\[mcp_servers\.clash-verge\]/);
    assert.match(codexToml.out,/\[mcp_servers\.clash-verge\.env\]/);
    assert.doesNotMatch(codexToml.out,/\\\\/);

    const claudeJson=await runCfg("claude");
    assert.equal(claudeJson.code,0);
    assert.equal(JSON.parse(claudeJson.out).mcpServers["clash-verge"].command,"node");

    const cursorJson=await runCfg("cursor");
    assert.equal(cursorJson.code,0);
    assert.equal(JSON.parse(cursorJson.out).mcpServers["clash-verge"].type,"stdio");

    // 3. Bilingual documentation exists & cross-links
    const zh=await readFile(path.join(repo,"README.md"),"utf8");
    const en=await readFile(path.join(repo,"README.en.md"),"utf8");
    assert.match(zh,/README\.en\.md/);
    assert.match(en,/README\.md/);
  } finally {
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.0.0 GA: guarded selector_snapshot (save/list/restore/delete, GLOBAL rejection, disappeared node skip), pure Node ESM packaging & SECURITY.md/server.json parity",async()=>{
  const m=await mock(),f=await fixture("127.0.0.1:"+m.port); process.env.CLASH_VERGE_SECRET="mock-local-secret";
  try {
    // 1. Refuse saving snapshot if live mode is global
    m.state.mode="global";
    const rejGlobal=await tool(f.v,"selector_snapshot",{action:"save",name:"bad-global"});
    assert.equal(rejGlobal.error,true);
    assert.match(rejGlobal.message,/\[POLICY_REJECTED\]/);
    m.state.mode="rule";

    // 2. Save current selector choices ("Proxy" -> "Node-B")
    await tool(f.v,"set_proxy",{group:"Proxy",target:"Node-B",confirm:"select Node-B before snapshot"});
    const saved=await tool(f.v,"selector_snapshot",{action:"save",name:"daily-work",description:"Low latency work setup"});
    assert.equal(saved.ok,true,JSON.stringify(saved));
    assert.equal(saved.selections.Proxy,"Node-B");

    const listed=await tool(f.v,"selector_snapshot",{action:"list"});
    assert.equal(listed.count,1);
    assert.equal(listed.snapshots[0].name,"daily-work");

    // 3. Mutate live selector & mode, verify restore requires confirm, then restore
    await tool(f.v,"set_proxy",{group:"Proxy",target:"Node-A",confirm:"switch to Node-A"});
    await tool(f.v,"set_mode",{mode:"direct",temporary:true,confirm:"switch to direct"});
    assert.equal((await tool(f.v,"selector_snapshot",{action:"restore",name:"daily-work"})).error,true);

    const restored=await tool(f.v,"selector_snapshot",{action:"restore",name:"daily-work",confirm:"restore daily-work snapshot"});
    assert.equal(restored.ok,true,JSON.stringify(restored));
    assert.equal(restored.modeChanged,true);
    assert.equal(m.state.mode,"rule");
    assert.equal(m.groups.Proxy.now,"Node-B");

    // 4. If a saved node disappears from the group, restore skips it gracefully instead of failing
    m.groups.Proxy.all=["Node-A","DIRECT"];
    m.groups.Proxy.now="Node-A";
    const partial=await tool(f.v,"selector_snapshot",{action:"restore",name:"daily-work",confirm:"restore after node removal"});
    assert.equal(partial.ok,true);
    assert.equal(partial.skippedCount,1);
    assert.match(partial.skipped.Proxy,/no longer a member/);

    // 5. Delete snapshot
    const del=await tool(f.v,"selector_snapshot",{action:"delete",name:"daily-work"});
    assert.equal(del.ok,true);
    assert.equal((await tool(f.v,"selector_snapshot",{action:"list"})).count,0);

    // 6. Verify v1.0.0 GA artifacts & removal of legacy Python/probe scripts
    const pkg=JSON.parse(await readFile(path.join(repo,"package.json"),"utf8"));
    const srv=JSON.parse(await readFile(path.join(repo,"server.json"),"utf8"));
    const sec=await readFile(path.join(repo,"SECURITY.md"),"utf8");
    assert.equal(pkg.version,srv.version);
    assert.equal(srv.version,srv.packages[0].version);
    assert.match(pkg.version,/^[12]\.\d+\.\d+$/);
    assert.match(sec,/Threat Model/);
    await assert.rejects(readFile(path.join(repo,"scripts","verifier.py")));
    await assert.rejects(readFile(path.join(repo,"adapters","loopback-probe.mjs")));
  } finally {
    delete process.env.CLASH_VERGE_SECRET;
    await m.close();
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.1.0: audit_ip_leak detects subscription DIRECT IP-check bypasses (whatismyip.com) + TUN strict-route:false risk, and ip_check service recipe",async()=>{
  const f=await fixture();
  let leakServer;
  try {
    leakServer=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:true,"mixed-port":18997,tun:{enable:true,"auto-route":true,"strict-route":false}}));
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{"US-Fallback":{name:"US-Fallback",type:"Fallback",now:"Node-A",all:["Node-A","Node-B"]},Proxy:{name:"Proxy",type:"Selector",now:"Node-A",all:["Node-A","Node-B"]}}}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"DomainSuffix",payload:"whatismyip.com",proxy:"DIRECT",extra:{disabled:false}},
        {index:1,type:"DomainSuffix",payload:"ipip.net",proxy:"DIRECT",extra:{disabled:false}},
        {index:2,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
      ]}));
      res.end("{}");
    });
    await new Promise(r=>leakServer.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${leakServer.address().port}`;

    const leak=await tool(f.v,"audit_ip_leak",{});
    assert.equal(leak.leakDetected,true,JSON.stringify(leak));
    const codes=leak.vectors.map(v=>v.code);
    assert.ok(codes.includes("IP_CHECK_DIRECT_RULE_LEAK"),JSON.stringify(codes));
    assert.ok(codes.includes("TUN_SOFT_ROUTE_INTERFACE_LEAK"),JSON.stringify(codes));
    assert.ok(leak.leakedSites.some(s=>s.domain==="whatismyip.com"));
    assert.ok(leak.suggestedPreviewArgs.rules.includes("DOMAIN-SUFFIX,whatismyip.com,US-Fallback"));
    assert.ok(leak.suggestedPreviewArgs.rules.includes("DOMAIN-SUFFIX,ipip.net,US-Fallback"));

    // Verify suggestedPreviewArgs passes real mihomo -t when US-Fallback group companion is present
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),`prepend:\n  - name: US-Fallback\n    type: fallback\n    proxies: [Node-A, Node-B]\n    url: https://www.gstatic.com/generate_204\n    interval: 300\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: Sub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);
    const pv=await tool(f.v,"preview_change",leak.suggestedPreviewArgs);
    assert.equal(pv.valid,true,JSON.stringify(pv));

    // Also verify ip_check service catalog works in service_egress recipe
    const rec=await tool(f.v,"preview_change",{
      recipe:"service_egress",
      recipe_spec:{services:["ip_check"],group_name:"US-Fallback",filter_regex:"^Node-"},
    });
    assert.equal(rec.valid,true,JSON.stringify(rec));
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(leakServer) await new Promise(r=>leakServer.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.2.0: audit_captcha_friction, cloudflare_human_friendly recipe (unifying challenge egress + residential group + dns.ipv6=false), and parenthesis node delay encoding",async()=>{
  const f=await fixture();
  let cfServer;
  try {
    const mainWithHome=`mode: rule\nmixed-port: 18997\nipv6: true\ndns:\n  enable: true\n  ipv6: true\n  nameserver:\n    - 223.5.5.5\nproxies:\n  - { name: "US-DC-01", type: socks5, server: localhost, port: 11080 }\n  - { name: "HK-08(家宽)", type: socks5, server: localhost, port: 11081 }\n  - { name: "TW-03(home)", type: socks5, server: localhost, port: 11082 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["US-DC-01", "HK-08(家宽)", "TW-03(home)", DIRECT] }\n  - { name: Others, type: select, proxies: [Proxy, DIRECT] }\nrules:\n  - 'MATCH,Others'\n`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),mainWithHome);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),`prepend:\n  - name: US-Fallback\n    type: fallback\n    proxies: ["US-DC-01"]\n    url: https://www.gstatic.com/generate_204\n    interval: 300\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-rules.yaml"),`prepend:\n  - 'DOMAIN,challenges.cloudflare.com,US-Fallback'\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: Sub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    cfServer=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:true,"mixed-port":18997}));
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"US-DC-01",all:["US-DC-01","HK-08(家宽)","TW-03(home)"]},
        Others:{name:"Others",type:"Selector",now:"Proxy",all:["Proxy","DIRECT"]},
        "US-Fallback":{name:"US-Fallback",type:"Fallback",now:"US-DC-01",all:["US-DC-01"]},
        "HK-08(家宽)":{name:"HK-08(家宽)",type:"Socks5"},
      }}));
      if(u.pathname.includes("/delay")) return res.end(JSON.stringify({delay:52}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"Domain",payload:"challenges.cloudflare.com",proxy:"US-Fallback",extra:{disabled:false}},
        {index:1,type:"Match",payload:"",proxy:"Others",extra:{disabled:false}},
      ]}));
      res.end("{}");
    });
    await new Promise(r=>cfServer.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${cfServer.address().port}`;

    // 1. Parenthesis node name works cleanly in test_delay without INVALID_ENDPOINT
    const dHome=await tool(f.v,"test_delay",{target:"HK-08(家宽)"});
    assert.equal(dHome.delay,52,JSON.stringify(dHome));

    // 2. audit_captcha_friction detects CHALLENGE_SPLIT_EGRESS, DUAL_STACK_IPV6_CHALLENGE_DRIFT, and DATACENTER_DEFAULT_EGRESS
    const friction=await tool(f.v,"audit_captcha_friction",{});
    assert.equal(friction.frictionDetected,true,JSON.stringify(friction));
    const codes=friction.vectors.map(v=>v.code);
    assert.ok(codes.includes("CHALLENGE_SPLIT_EGRESS"),JSON.stringify(codes));
    assert.ok(codes.includes("DUAL_STACK_IPV6_CHALLENGE_DRIFT"),JSON.stringify(codes));
    assert.ok(codes.includes("DATACENTER_DEFAULT_EGRESS"),JSON.stringify(codes));
    assert.deepEqual(friction.browsingPosture.availableResidentialNodes,["HK-08(家宽)","TW-03(home)"]);

    // 3. Apply suggested cloudflare_human_friendly recipe & verify mihomo -t passes
    const pv=await tool(f.v,"preview_change",friction.suggestedPreviewArgs);
    assert.equal(pv.valid,true,JSON.stringify(pv));
    const ap=await tool(f.v,"apply_change",{preview_id:pv.preview_id,confirm_preview:pv.confirm_preview});
    assert.equal(ap.ok,true,JSON.stringify(ap));

    const savedRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.ok(!savedRules.prepend.includes("DOMAIN,challenges.cloudflare.com,US-Fallback"));
    assert.ok(savedRules.prepend.includes("DOMAIN-SUFFIX,challenges.cloudflare.com,Proxy"));
    const savedGroups=parseConfig(await readFile(path.join(f.root,"profiles","M-groups.yaml"),"utf8")).data;
    assert.ok(savedGroups.prepend.some(g=>g.name==="Residential-Auto"&&g.proxies.length===2));
    const savedMerge=parseConfig(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8")).data;
    assert.equal(savedMerge.dns.ipv6,false);
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(cfServer) await new Promise(r=>cfServer.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.3.0: select_fastest_proxy (dry_run Top5 + filter_regex + scoped drain), upsert_ruleset/remove_ruleset HTTPS sandbox, and configure_tun_posture 2-phase rollback",async()=>{
  const f=await fixture();
  let fastServer;
  try {
    // 1. select_fastest_proxy: dry_run -> confirm + filter_regex + scoped drain_domains (preserving unrelated connections)
    let activeNow="US-01";
    const conns=[
      {id:"conn-oai-stale",metadata:{host:"api.chatgpt.example.test"}},
      {id:"conn-ssh-keep",metadata:{host:"prod.ssh.unrelated.test"}},
    ];
    fastServer=http.createServer(async(req,res)=>{
      const chunks=[]; for await(const c of req) chunks.push(c);
      let body; try{body=JSON.parse(Buffer.concat(chunks).toString("utf8"));}catch{}
      const u=new URL(req.url,"http://localhost");
      if(u.pathname==="/proxies"&&req.method==="GET"){
        res.writeHead(200,{"content-type":"application/json"});
        return res.end(JSON.stringify({proxies:{Proxy:{name:"Proxy",type:"Selector",now:activeNow,all:["US-01","US-02","HK-01","US-Dead","DIRECT"]}}}));
      }
      if(u.pathname==="/proxies/Proxy"&&req.method==="GET"){
        res.writeHead(200,{"content-type":"application/json"});
        return res.end(JSON.stringify({name:"Proxy",type:"Selector",now:activeNow,all:["US-01","US-02","HK-01","US-Dead","DIRECT"]}));
      }
      if(u.pathname==="/proxies/Proxy"&&req.method==="PUT"){
        activeNow=body.name; res.writeHead(204); return res.end();
      }
      if(u.pathname==="/group/Proxy/delay"){
        res.writeHead(200,{"content-type":"application/json"});
        return res.end(JSON.stringify({"US-01":210,"US-02":145,"HK-01":42,"US-Dead":0}));
      }
      if(u.pathname==="/connections"&&req.method==="GET"){
        res.writeHead(200,{"content-type":"application/json"});
        return res.end(JSON.stringify({connections:conns}));
      }
      if(u.pathname.startsWith("/connections/")&&req.method==="DELETE"){
        const id=decodeURIComponent(u.pathname.slice("/connections/".length));
        const idx=conns.findIndex(c=>c.id===id);
        if(idx>=0) conns.splice(idx,1);
        res.writeHead(204); return res.end();
      }
      if(u.pathname==="/configs"){
        res.writeHead(200,{"content-type":"application/json"});
        return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18997}));
      }
      res.writeHead(404); res.end("{}");
    });
    await new Promise(r=>fastServer.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${fastServer.address().port}`;

    // Dry-run filtered to ^US- recommends US-02 (145ms) over HK-01 (42ms) and lists US-Dead
    const dry=await tool(f.v,"select_fastest_proxy",{group:"Proxy",filter_regex:"^US-",dry_run:true});
    assert.equal(dry.dryRun,true,JSON.stringify(dry));
    assert.equal(dry.recommended.name,"US-02");
    assert.deepEqual(dry.deadNodes,["US-Dead"]);
    assert.equal(activeNow,"US-01");

    // Live switch with confirm + scoped drain_domains
    const sw=await tool(f.v,"select_fastest_proxy",{
      group:"Proxy",
      filter_regex:"^US-",
      dry_run:false,
      drain_domains:["chatgpt.example.test"],
      confirm:"switch to fastest US node and drain stale chatgpt pool",
    });
    assert.equal(sw.ok,true,JSON.stringify(sw));
    assert.equal(sw.selected,"US-02");
    assert.equal(activeNow,"US-02");
    assert.equal(sw.drainedConnections.closedCount,1);
    assert.equal(conns.length,1);
    assert.equal(conns[0].id,"conn-ssh-keep");

    // 2. upsert_ruleset & remove_ruleset: HTTPS sandbox + pre-seeded cache passes mihomo -t
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: Sub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    // Reject plain http:// or private IP URLs
    const badHttp=await tool(f.v,"preview_change",{
      action:"upsert_ruleset",
      ruleset_spec:{name:"bad_rs",url:"http://ruleset.example.test/a.yaml",target:"Proxy"},
    });
    assert.equal(badHttp.error,true);
    assert.match(badHttp.message,/SECURITY_SANDBOX/);

    const badPriv=await tool(f.v,"preview_change",{
      action:"upsert_ruleset",
      ruleset_spec:{name:"bad_priv",url:"https://192.168.1.1/a.yaml",target:"Proxy"},
    });
    assert.equal(badPriv.error,true);

    // Pre-seed local cached ruleset in agent-mcp-core/ruleset so offline mihomo -t succeeds without network
    await mkdir(path.join(f.root,"agent-mcp-core","ruleset"),{recursive:true});
    await writeFile(path.join(f.root,"agent-mcp-core","ruleset","privacy_guard.yaml"),"payload:\n  - '+.tracker.example.test'\n");

    const rsPrev=await tool(f.v,"preview_change",{
      changes:[
        {companion:"merge",action:"configure_dns",dns:{ipv6:false}},
        {
          action:"upsert_ruleset",
          ruleset_spec:{
            name:"privacy_guard",
            url:"https://rules.example.test/privacy_guard.yaml",
            target:"Proxy",
            behavior:"domain",
            format:"yaml",
          },
        },
      ],
    });
    assert.equal(rsPrev.valid,true,JSON.stringify(rsPrev));
    assert.equal(rsPrev.bundle,true);
    const rsApp=await tool(f.v,"apply_change",{preview_id:rsPrev.preview_id,confirm_preview:rsPrev.confirm_preview});
    assert.equal(rsApp.ok,true,JSON.stringify(rsApp));

    const mAfterRs=parseConfig(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8")).data;
    assert.equal(mAfterRs.dns.ipv6,false);
    assert.equal(mAfterRs["rule-providers"].privacy_guard.path,"./ruleset/privacy_guard.yaml");
    const rAfterRs=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.ok(rAfterRs.prepend.includes("RULE-SET,privacy_guard,Proxy"));

    // remove_ruleset cleans both merge rule-providers and rules RULE-SET entry
    const rmPrev=await tool(f.v,"preview_change",{action:"remove_ruleset",ruleset_spec:{name:"privacy_guard"}});
    assert.equal(rmPrev.valid,true,JSON.stringify(rmPrev));
    const rmApp=await tool(f.v,"apply_change",{preview_id:rmPrev.preview_id,confirm_preview:rmPrev.confirm_preview});
    assert.equal(rmApp.ok,true);
    const rCleaned=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.ok(!rCleaned.prepend.includes("RULE-SET,privacy_guard,Proxy"));

    // 3. configure_tun_posture: inspect -> preview -> apply -> rollback
    await writeFile(path.join(f.root,"config.yaml"),"mixed-port: 18997\ntun:\n  enable: false\n  stack: gvisor\n  strict-route: false\n");
    const tunInsp=await tool(f.v,"configure_tun_posture",{action:"inspect"});
    assert.equal(tunInsp.tun.strictRoute,false);

    const tunPrev=await tool(f.v,"configure_tun_posture",{
      action:"preview",
      strict_route:true,
      route_exclude_address:["192.168.0.0/16","fc00::/7"],
    });
    assert.equal(tunPrev.dryRun,true,JSON.stringify(tunPrev));
    assert.equal(tunPrev.afterTun["strict-route"],true);

    const tunApp=await tool(f.v,"configure_tun_posture",{
      action:"apply",
      preview_id:tunPrev.preview_id,
      confirm_preview:tunPrev.confirm_preview,
      confirm:"enable strict-route and LAN route exclusions",
    });
    assert.equal(tunApp.ok,true,JSON.stringify(tunApp));
    const savedCfg=parseConfig(await readFile(path.join(f.root,"config.yaml"),"utf8")).data;
    assert.equal(savedCfg.tun["strict-route"],true);
    assert.deepEqual(savedCfg.tun["route-exclude-address"],["192.168.0.0/16","fc00::/7"]);

    const tunRb=await tool(f.v,"configure_tun_posture",{
      action:"rollback",
      backup_id:tunApp.backup_id,
      txn:tunApp.rollback_ticket,
      confirm:"rollback tun posture",
    });
    assert.equal(tunRb.rolledBack,true,JSON.stringify(tunRb));
    const restoredCfg=parseConfig(await readFile(path.join(f.root,"config.yaml"),"utf8")).data;
    assert.equal(restoredCfg.tun["strict-route"],false);
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(fastServer) await new Promise(r=>fastServer.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.4.0: select_optimal_proxy (ASN.mmdb ISP vs Datacenter scoring + latency), compound AND/OR/NOT Logic rule penetration, and browser_privacy_shield QUIC/STUN recipe",async()=>{
  const f=await fixture();
  let optServer;
  try {
    // Seed ASN.mmdb where 203.x.x.x -> AS46997 Black Mesa Corporation (datacenter hosting)
    const dcAsnRec=mmdbMap([["autonomous_system_number",mmdbUint32(46997)],["autonomous_system_organization",mmdbStr("Black Mesa Corporation")]]);
    const usCountryRec=mmdbMap([["country",mmdbMap([["iso_code",mmdbStr("US")]])]]);
    await writeFile(path.join(f.root,"ASN.mmdb"),makeIpv4MmdbFixture("GeoLite2-ASN",203,dcAsnRec));
    await writeFile(path.join(f.root,"Country.mmdb"),makeIpv4MmdbFixture("GeoLite2-Country",203,usCountryRec));

    const mainCfg=`mode: rule\nmixed-port: 18997\ndns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\nproxies:\n  - { name: "US-FastDC", type: socks5, server: 203.0.113.10, port: 1080 }\n  - { name: "HK-08(家宽)", type: socks5, server: 198.51.100.20, port: 1081 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["US-FastDC", "HK-08(家宽)", DIRECT] }\nrules:\n  - 'MATCH,Proxy'\n`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),mainCfg);
    await writeFile(path.join(f.root,"profiles","M-rules.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: Sub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    let currentProxy="US-FastDC";
    optServer=http.createServer(async(req,res)=>{
      const chunks=[]; for await(const c of req) chunks.push(c);
      let body; try{body=JSON.parse(Buffer.concat(chunks).toString("utf8"));}catch{}
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/proxies"&&req.method==="GET"){
        return res.end(JSON.stringify({proxies:{Proxy:{name:"Proxy",type:"Selector",now:currentProxy,all:["US-FastDC","HK-08(家宽)","DIRECT"]}}}));
      }
      if(u.pathname==="/proxies/Proxy"&&req.method==="GET"){
        return res.end(JSON.stringify({name:"Proxy",type:"Selector",now:currentProxy,all:["US-FastDC","HK-08(家宽)","DIRECT"]}));
      }
      if(u.pathname==="/proxies/Proxy"&&req.method==="PUT"){
        currentProxy=body.name; return res.end("{}");
      }
      if(u.pathname==="/group/Proxy/delay"){
        // US-FastDC has slightly lower ping (45ms) than HK-08(家宽) (60ms), but US-FastDC is AS46997 datacenter hosting!
        return res.end(JSON.stringify({"US-FastDC":45,"HK-08(家宽)":60}));
      }
      if(u.pathname==="/rules"){
        return res.end(JSON.stringify({rules:[
          {index:0,type:"Logic",payload:"((NETWORK,UDP) AND (DST-PORT,443) AND (DOMAIN-SUFFIX,chatgpt.example.test))",proxy:"REJECT",extra:{disabled:false}},
          {index:1,type:"OR",payload:"((DST-PORT,3478),(DST-PORT,19302))",proxy:"REJECT",extra:{disabled:false}},
          {index:2,type:"NOT",payload:"((NETWORK,UDP))",proxy:"Proxy",extra:{disabled:false}},
          {index:3,type:"DomainSuffix",payload:"chatgpt.example.test",proxy:"Proxy",extra:{disabled:false}},
          {index:4,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
        ]}));
      }
      if(u.pathname==="/dns/query"){
        return res.end(JSON.stringify({Status:0,Answer:[{name:"chatgpt.example.test.",type:1,TTL:60,data:"198.51.100.5"}]}));
      }
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18997}));
      res.end("{}");
    });
    await new Promise(r=>optServer.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${optServer.address().port}`;

    // 1. select_optimal_proxy: balanced/residential prefers HK-08(家宽) (60ms residential_isp) over US-FastDC (45ms AS46997 datacenter_hosting)
    const optBal=await tool(f.v,"select_optimal_proxy",{group:"Proxy",prefer:"balanced",dry_run:true});
    assert.equal(optBal.recommended.name,"HK-08(家宽)",JSON.stringify(optBal));
    assert.equal(optBal.recommended.reputationTier,"residential_isp");
    const dcEntry=optBal.top5.find(x=>x.name==="US-FastDC");
    assert.equal(dcEntry.reputationTier,"datacenter_hosting");
    assert.equal(dcEntry.asn,46997);

    // lowest_latency prefers US-FastDC (45ms)
    const optLow=await tool(f.v,"select_optimal_proxy",{group:"Proxy",prefer:"lowest_latency",dry_run:true});
    assert.equal(optLow.recommended.name,"US-FastDC");

    // Apply optimal switch with confirm
    const optSw=await tool(f.v,"select_optimal_proxy",{group:"Proxy",prefer:"residential",dry_run:false,confirm:"prefer residential ISP"});
    assert.equal(optSw.selected,"HK-08(家宽)");
    assert.equal(currentProxy,"HK-08(家宽)");

    // 2. Compound AND/OR/NOT (Logic) rule simulation in inspect_rules & audit_routing
    // 2a. When network & dst_port are omitted, Kleene 3-valued logic prevents UDP QUIC rule (#0) and NOT((NETWORK,UDP)) (#2) from misfiring!
    const plainDom=await tool(f.v,"inspect_rules",{domain:"api.chatgpt.example.test"});
    assert.equal(plainDom.firstMatch.index,3,JSON.stringify(plainDom.firstMatch));
    assert.equal(plainDom.firstMatch.proxy,"Proxy");

    // 2b. QUIC HTTP/3 trace (network="udp", dst_port=443) hits Logic rule #0 -> REJECT
    const quicDom=await tool(f.v,"inspect_rules",{domain:"api.chatgpt.example.test",network:"udp",dst_port:443});
    assert.equal(quicDom.firstMatch.index,0,JSON.stringify(quicDom.firstMatch));
    assert.equal(quicDom.firstMatch.proxy,"REJECT");

    // 2c. WebRTC STUN UDP 19302 hits OR rule #1 -> REJECT
    const stunHit=await tool(f.v,"inspect_rules",{network:"udp",dst_port:19302});
    assert.equal(stunHit.firstMatch.index,1,JSON.stringify(stunHit.firstMatch));

    // 2d. TCP 443 hits NOT((NETWORK,UDP)) rule #2 -> Proxy
    const tcpHit=await tool(f.v,"inspect_rules",{domain:"api.chatgpt.example.test",network:"tcp",dst_port:443});
    assert.equal(tcpHit.firstMatch.index,2,JSON.stringify(tcpHit.firstMatch));

    // 2e. audit_routing with network="udp", dst_port=443 diagnoses QUIC rejection
    const audQuic=await tool(f.v,"audit_routing",{domains:["api.chatgpt.example.test"],network:"udp",dst_port:443});
    assert.equal(audQuic.results[0].target,"REJECT",JSON.stringify(audQuic));

    // 3. browser_privacy_shield recipe passes real verge-mihomo -t validation!
    const shieldPrev=await tool(f.v,"preview_change",{
      recipe:"browser_privacy_shield",
      recipe_spec:{
        quic_policy:"reject_domains",
        quic_domains:["chatgpt.example.test","youtube.example.test"],
        block_webrtc_stun:true,
        prefer_ipv4_dns:true,
      },
    });
    assert.equal(shieldPrev.valid,true,JSON.stringify(shieldPrev));
    const shieldApp=await tool(f.v,"apply_change",{preview_id:shieldPrev.preview_id,confirm_preview:shieldPrev.confirm_preview});
    assert.equal(shieldApp.ok,true,JSON.stringify(shieldApp));
    const savedShieldRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.ok(savedShieldRules.prepend.includes("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt.example.test)),REJECT"));
    assert.ok(savedShieldRules.prepend.includes("AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT"));
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(optServer) await new Promise(r=>optServer.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.5.0: Multi-Client Profile Driver (Clash Nyanpasu, Mihomo Party +rules/+proxy-groups override & rollback, FlClash config.json), probe_active_exit ASN lookup, and Glama Dockerfile/empty-dir stdio readiness",async()=>{
  const nyanDir=await mkdtemp(path.join(tmpdir(),"clash-nyan-"));
  const mpDir=await mkdtemp(path.join(tmpdir(),"mihomo-party-"));
  const flDir=await mkdtemp(path.join(tmpdir(),"flclash-"));
  const emptyDir=await mkdtemp(path.join(tmpdir(),"glama-empty-"));
  let ctrlSrv,proxySrv,stdioClient;
  try {
    let mixedPort=0;
    proxySrv=http.createServer((req,res)=>{
      res.writeHead(200,{"content-type":"text/plain"});
      res.end("fl=29f1\nip=119.237.242.10\nloc=HK\n");
    });
    await new Promise(r=>proxySrv.listen(0,"127.0.0.1",r));
    mixedPort=proxySrv.address().port;

    ctrlSrv=http.createServer((req,res)=>{
      if(req.headers.authorization==="Bearer flclash-auto-secret"||!req.headers.authorization||req.headers.authorization.startsWith("Bearer ")){
        const u=new URL(req.url,"http://localhost");
        res.writeHead(200,{"content-type":"application/json"});
        if(u.pathname==="/version") return res.end(JSON.stringify({version:"v1.19.35",meta:true}));
        if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":mixedPort,tun:{enable:false}}));
        if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[{index:0,type:"Match",payload:"",proxy:"Proxy"}]}));
        if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{Proxy:{name:"Proxy",type:"Selector",now:"HK-Transit-01",all:["HK-Transit-01","US-DC-01"]}}}));
        if(u.pathname==="/group/Proxy/delay") return res.end(JSON.stringify({"HK-Transit-01":54,"US-DC-01":48}));
        return res.end("{}");
      }
      res.writeHead(401); res.end("{}");
    });
    await new Promise(r=>ctrlSrv.listen(0,"127.0.0.1",r));
    const ctrlAddr=`127.0.0.1:${ctrlSrv.address().port}`;
    delete process.env.CLASH_VERGE_CONTROLLER;
    delete process.env.CLASH_VERGE_SECRET;

    // 1. Clash Nyanpasu driver (array current: [uid] + nyanpasu.yaml)
    await mkdir(path.join(nyanDir,"profiles"),{recursive:true});
    await writeFile(path.join(nyanDir,"nyanpasu.yaml"),"enable_tun_mode: false\nenable_system_proxy: true\n");
    await writeFile(path.join(nyanDir,"profiles","L-nyan.yaml"),config());
    await writeFile(path.join(nyanDir,"profiles","N-rules.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(nyanDir,"profiles.yaml"),`current:\n  - L-nyan\nitems:\n  - uid: L-nyan\n    type: remote\n    name: NyanSub\n    file: L-nyan.yaml\n    option:\n      rules: N-rules\n  - uid: N-rules\n    type: rules\n    file: N-rules.yaml\n`);
    const vNyan=new Vault(resolvePaths(nyanDir));
    const lpNyan=await tool(vNyan,"list_profiles",{});
    assert.equal(lpNyan.clientKind,"clash-nyanpasu",JSON.stringify(lpNyan));
    assert.equal(lpNyan.current,"L-nyan");

    // 2. Mihomo Party driver (profile.yaml + lazy override/*.yaml in native +rules / +proxy-groups dialect + 2-phase rollback)
    await mkdir(path.join(mpDir,"profiles"),{recursive:true});
    await writeFile(path.join(mpDir,"config.yaml"),`external-controller: ${ctrlAddr}\nsecret: mp-secret\nmixed-port: ${mixedPort}\n`);
    await writeFile(path.join(mpDir,"profiles","mp_sub1.yaml"),config());
    await writeFile(path.join(mpDir,"profile.yaml"),`current: mp_sub1\nitems:\n  - id: mp_sub1\n    name: PartySub\n    type: remote\n    override: []\n    extra:\n      upload: 1073741824\n      download: 2147483648\n      total: 10737418240\n`);
    const vMp=new Vault(resolvePaths(mpDir));
    const lpMp=await tool(vMp,"list_profiles",{});
    assert.equal(lpMp.clientKind,"mihomo-party",JSON.stringify(lpMp));
    assert.equal(lpMp.current,"mp_sub1");
    const quotaMp=await tool(vMp,"subscription_quota",{});
    assert.equal(quotaMp.clientKind,"mihomo-party");
    assert.equal(quotaMp.subscriptions[0].usedGB,3);

    const mpPrev=await tool(vMp,"preview_change",{
      changes:[
        {companion:"groups",action:"upsert_group",group_spec:{name:"MP-Fallback",type:"fallback",proxies:["Node-A","Node-B"]}},
        {companion:"rules",action:"prepend_rules",rules:["DOMAIN-SUFFIX,party.example.test,MP-Fallback"]},
        {companion:"merge",action:"configure_dns",dns:{ipv6:false}},
      ],
    });
    assert.equal(mpPrev.valid,true,JSON.stringify(mpPrev));
    const mpApp=await tool(vMp,"apply_change",{preview_id:mpPrev.preview_id,confirm_preview:mpPrev.confirm_preview});
    assert.equal(mpApp.ok,true,JSON.stringify(mpApp));

    // Verify Mihomo Party native +rules / +proxy-groups override files & profile.yaml registration!
    const mpRulesYaml=parseConfig(await readFile(path.join(mpDir,"override","mp-rules-mp_sub1.yaml"),"utf8")).data;
    assert.deepEqual(mpRulesYaml["+rules"],["DOMAIN-SUFFIX,party.example.test,MP-Fallback"]);
    const mpGroupsYaml=parseConfig(await readFile(path.join(mpDir,"override","mp-groups-mp_sub1.yaml"),"utf8")).data;
    assert.equal(mpGroupsYaml["+proxy-groups"][0].name,"MP-Fallback");
    const mpProfAfter=parseConfig(await readFile(path.join(mpDir,"profile.yaml"),"utf8")).data;
    assert.ok(mpProfAfter.items[0].override.includes("mp-rules-mp_sub1"));

    // Rollback cleans virtual override files and restores profile.yaml!
    const mpRb=await tool(vMp,"rollback_change",{backup_id:mpApp.preview_id,txn:mpApp.rollback_ticket,confirm:"rollback mihomo-party bundle"});
    assert.equal(mpRb.rolledBack,true,JSON.stringify(mpRb));
    const mpProfRestored=parseConfig(await readFile(path.join(mpDir,"profile.yaml"),"utf8")).data;
    assert.deepEqual(mpProfRestored.items[0].override,[]);

    // 3. FlClash driver (config.json with currentProfileId, subscriptionInfo, patchClashConfig + probe_active_exit ASN lookup)
    await mkdir(path.join(flDir,"profiles"),{recursive:true});
    // Seed ASN.mmdb where 119.x.x.x -> AS4760 HKT Limited (residential ISP) and 203.x.x.x -> AS46997 Black Mesa (datacenter)
    const hktAsnRec=mmdbMap([["autonomous_system_number",mmdbUint32(4760)],["autonomous_system_organization",mmdbStr("HKT Limited")]]);
    await writeFile(path.join(flDir,"ASN.mmdb"),makeIpv4MmdbFixture("GeoLite2-ASN",119,hktAsnRec));
    const flProfileYaml=`mode: rule\nmixed-port: ${mixedPort}\nproxies:\n  - { name: "HK-Transit-01", type: socks5, server: 120.24.0.1, port: 1080 }\n  - { name: "US-DC-01", type: socks5, server: 198.51.100.9, port: 1081 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["HK-Transit-01", "US-DC-01", DIRECT] }\nrules:\n  - 'MATCH,Proxy'\n`;
    await writeFile(path.join(flDir,"profiles","fl_01.yaml"),flProfileYaml);
    await writeFile(path.join(flDir,"config.json"),JSON.stringify({
      currentProfileId:"fl_01",
      profiles:[{
        id:"fl_01",
        label:"FlClashSub",
        type:"url",
        url:"https://secret-sub.example.test/token",
        subscriptionInfo:{upload:5368709120,download:5368709120,total:21474836480,expire:1893456000},
      }],
      patchClashConfig:{"external-controller":ctrlAddr,secret:"flclash-auto-secret","mixed-port":mixedPort},
    },null,2));
    const vFl=new Vault(resolvePaths(flDir));
    const lpFl=await tool(vFl,"list_profiles",{});
    assert.equal(lpFl.clientKind,"flclash",JSON.stringify(lpFl));
    assert.equal(lpFl.current,"fl_01");
    const qFl=await tool(vFl,"subscription_quota",{});
    assert.equal(qFl.subscriptions[0].usedGB,10);

    // Verify probe_active_exit probes HTTP trace over mixed-port (119.237.242.10 -> AS4760 HKT Limited residential_isp!)
    const optProbe=await tool(vFl,"select_optimal_proxy",{
      group:"Proxy",
      prefer:"residential",
      probe_active_exit:true,
      exit_probe_url:"http://trace.example.test/cdn-cgi/trace",
      dry_run:true,
    });
    assert.equal(optProbe.activeExitProbed,true,JSON.stringify(optProbe));
    assert.equal(optProbe.recommended.name,"HK-Transit-01");
    assert.equal(optProbe.recommended.asn,4760);
    assert.equal(optProbe.recommended.reputationTier,"residential_isp");

    // 4. Glama Dockerfile non-root contract & empty-directory MCP stdio handshake
    const dockerText=await readFile(path.join(repo,"Dockerfile"),"utf8");
    assert.match(dockerText,/^USER node$/m);
    assert.match(dockerText,/ENTRYPOINT \["node", "dist\/cli\.js"\]/);

    stdioClient=new Client({name:"glama-inspector",version:"1.0.0"});
    const transport=new StdioClientTransport({
      command:process.execPath,
      args:[path.join(repo,"dist","cli.js")],
      env:{...process.env,CLASH_VERGE_DIR:emptyDir,CLASH_VERGE_CONTROLLER:"127.0.0.1:1"},
    });
    await stdioClient.connect(transport);
    const [tList,rList,pList]=await Promise.all([stdioClient.listTools(),stdioClient.listResources(),stdioClient.listPrompts()]);
    assert.equal(tList.tools.length,toolNames.length);
    assert.equal(rList.resources.length,4);
    assert.equal(pList.prompts.length,6);
  } finally {
    if(stdioClient) await stdioClient.close().catch(()=>{});
    if(ctrlSrv) await new Promise(r=>ctrlSrv.close(r));
    if(proxySrv) await new Promise(r=>proxySrv.close(r));
    await rm(nyanDir,{recursive:true,force:true});
    await rm(mpDir,{recursive:true,force:true});
    await rm(flDir,{recursive:true,force:true});
    await rm(emptyDir,{recursive:true,force:true});
  }
});
test("v1.6.0: diff_subscription_update (added/removed/residential/multiplier delta + audit_companions self-heal), sync_runtime_ui (ui-sync preview parity + Selector preservation), and optimize-daily-browsing / optimize-browsing prompts",async()=>{
  const f=await fixture();
  let uiSrv,stdioClient;
  try {
    // 1. Pre-update profile with 1x US node, 1 HK residential node, and US-Fallback companion group
    const preProfile=`mode: rule\nmixed-port: 18997\nproxies:\n  - { name: "🇺🇸美国01 | 1.0x", type: socks5, server: 198.51.100.10, port: 1080 }\n  - { name: "🇭🇰香港07(家宽)", type: socks5, server: 119.237.0.10, port: 1081 }\n  - { name: "🇸🇬狮城01", type: socks5, server: 203.0.113.20, port: 1082 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["🇺🇸美国01 | 1.0x", "🇭🇰香港07(家宽)", "🇸🇬狮城01", DIRECT] }\nrules:\n  - 'MATCH,Proxy'\n`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),preProfile);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),`prepend:\n  - name: US-Fallback\n    type: fallback\n    proxies: ["🇺🇸美国01 | 1.0x"]\n    url: https://www.gstatic.com/generate_204\n    interval: 300\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-rules.yaml"),`prepend:\n  - 'DOMAIN-SUFFIX,chatgpt.example.test,US-Fallback'\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: MainSub\n    file: L-main.yaml\n    option:\n      rules: M-rules\n      groups: M-groups\n      merge: M-merge\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    const snapRes=await tool(f.v,"diff_subscription_update",{action:"snapshot",label:"before-airport-refresh"});
    assert.equal(snapRes.ok,true,JSON.stringify(snapRes));
    assert.equal(snapRes.nodeCount,3);
    assert.deepEqual(snapRes.residentialNodes,["🇭🇰香港07(家宽)"]);

    // Simulate subscription refresh:
    // - "🇺🇸美国01 | 1.0x" renamed + multiplier bumped to "🇺🇸美国01 | 2.0x" (leaving dangling member in US-Fallback!)
    // - "🇸🇬狮城01" removed
    // - "🇭🇰香港08(家宽)" and "🇹🇼台湾03(home)" added!
    const postProfile=`mode: rule\nmixed-port: 18997\nproxies:\n  - { name: "🇺🇸美国01 | 2.0x", type: socks5, server: 198.51.100.11, port: 1080 }\n  - { name: "🇭🇰香港07(家宽)", type: socks5, server: 119.237.0.10, port: 1081 }\n  - { name: "🇭🇰香港08(家宽)", type: socks5, server: 119.237.0.11, port: 1083 }\n  - { name: "🇹🇼台湾03(home)", type: socks5, server: 111.249.0.12, port: 1084 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["🇺🇸美国01 | 2.0x", "🇭🇰香港07(家宽)", "🇭🇰香港08(家宽)", "🇹🇼台湾03(home)", DIRECT] }\nrules:\n  - 'MATCH,Proxy'\n`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),postProfile);

    const diffRes=await tool(f.v,"diff_subscription_update",{action:"diff"});
    assert.equal(diffRes.baselineExists,true,JSON.stringify(diffRes));
    assert.equal(diffRes.changed,true);
    assert.equal(diffRes.summary.beforeCount,3);
    assert.equal(diffRes.summary.afterCount,4);
    assert.deepEqual(diffRes.residentialDelta.added,["🇭🇰香港08(家宽)","🇹🇼台湾03(home)"]);
    assert.ok(diffRes.removedNodes.includes("🇸🇬狮城01"));
    assert.equal(diffRes.multiplierChanges.length,1,JSON.stringify(diffRes.multiplierChanges));
    assert.equal(diffRes.multiplierChanges[0].beforeMultiplier,1);
    assert.equal(diffRes.multiplierChanges[0].afterMultiplier,2);
    // Automatic audit_companions self-heal bridge catches dangling "🇺🇸美国01 | 1.0x" in US-Fallback!
    assert.equal(diffRes.companionHealth.healthy,false,JSON.stringify(diffRes.companionHealth));
    assert.ok(diffRes.companionHealth.suggestedSelfHealPreviewArgs);

    // Self-heal companion via suggestedSelfHealPreviewArgs
    const healPrev=await tool(f.v,"preview_change",diffRes.companionHealth.suggestedSelfHealPreviewArgs);
    assert.equal(healPrev.valid,true,JSON.stringify(healPrev));
    const healApp=await tool(f.v,"apply_change",{preview_id:healPrev.preview_id,confirm_preview:healPrev.confirm_preview});
    assert.equal(healApp.ok,true);

    // 2. sync_runtime_ui & CLASH_VERGE_ADAPTER_MODE=ui-sync: hot-reloads, preserves Selector choice across reload reset, and syncs clash-verge.yaml!
    let liveProxyNow="🇭🇰香港08(家宽)";
    let reloadedPayload="";
    let fakeIpFlushes=0;
    uiSrv=http.createServer(async(req,res)=>{
      const chunks=[]; for await(const c of req) chunks.push(c);
      let body; try{body=JSON.parse(Buffer.concat(chunks).toString("utf8"));}catch{}
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs"&&req.method==="PUT"){
        reloadedPayload=body.payload||"";
        // Simulate mihomo resetting Selector to first member on PUT /configs?force=true!
        liveProxyNow="🇺🇸美国01 | 2.0x";
        return res.end("{}");
      }
      if(u.pathname==="/configs"&&req.method==="GET"){
        return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18997}));
      }
      if(u.pathname==="/proxies"&&req.method==="GET"){
        return res.end(JSON.stringify({proxies:{
          Proxy:{name:"Proxy",type:"Selector",now:liveProxyNow,all:["🇺🇸美国01 | 2.0x","🇭🇰香港07(家宽)","🇭🇰香港08(家宽)","🇹🇼台湾03(home)","DIRECT"]},
        }}));
      }
      if(u.pathname==="/proxies/Proxy"&&req.method==="PUT"){
        liveProxyNow=body.name; return res.end("{}");
      }
      if(u.pathname==="/cache/fakeip/flush"&&req.method==="POST"){
        fakeIpFlushes++; return res.end("{}");
      }
      if(u.pathname==="/rules"&&req.method==="GET"){
        const parsed=reloadedPayload?parseConfig(reloadedPayload).data:{rules:[]};
        const rList=(parsed.rules||[]).map((r,idx)=>({index:idx,type:"Rule",payload:r,proxy:"Proxy"}));
        return res.end(JSON.stringify({rules:rList}));
      }
      res.end("{}");
    });
    await new Promise(r=>uiSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${uiSrv.address().port}`;
    await writeFile(path.join(f.root,"clash-verge.yaml"),`external-controller: 127.0.0.1:${uiSrv.address().port}\nmixed-port: 18997\n`);

    const syncRes=await tool(f.v,"sync_runtime_ui",{confirm:"sync runtime and desktop UI view"});
    assert.equal(syncRes.applied,true,JSON.stringify(syncRes));
    assert.equal(syncRes.adapter,"ui-sync");
    assert.equal(syncRes.uiPreviewFile,"clash-verge.yaml");
    assert.equal(syncRes.ruleCountAligned,true);
    assert.equal(syncRes.fakeIpFlushed,true);
    assert.equal(fakeIpFlushes,1);
    // Selector "Proxy" was preserved as "🇭🇰香港08(家宽)" despite core resetting it on PUT /configs!
    assert.deepEqual(syncRes.restoredSelectors,["Proxy"]);
    assert.equal(liveProxyNow,"🇭🇰香港08(家宽)");
    const syncedVergeYaml=parseConfig(await readFile(path.join(f.root,"clash-verge.yaml"),"utf8")).data;
    assert.ok(syncedVergeYaml.rules.includes("DOMAIN-SUFFIX,chatgpt.example.test,US-Fallback"));

    // 3. Verify new MCP Prompts optimize-daily-browsing & optimize-browsing over stdio
    stdioClient=new Client({name:"v160-prompt-check",version:"1.0.0"});
    const transport=new StdioClientTransport({
      command:process.execPath,
      args:[path.join(repo,"dist","cli.js")],
      env:{...process.env,CLASH_VERGE_DIR:f.root},
    });
    await stdioClient.connect(transport);
    const pDaily=await stdioClient.getPrompt({name:"optimize-daily-browsing",arguments:{browsing_group:"Proxy"}});
    assert.match(pDaily.messages[0].content.text,/probe_active_exit/);
    assert.match(pDaily.messages[0].content.text,/browser_privacy_shield/);
    const pPassive=await stdioClient.getPrompt({name:"optimize-browsing",arguments:{browsing_group:"Proxy"}});
    assert.match(pPassive.messages[0].content.text,/inspect_runtime_metrics/);
    assert.match(pPassive.messages[0].content.text,/select_optimal_proxy/);
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(stdioClient) await stdioClient.close().catch(()=>{});
    if(uiSrv) await new Promise(r=>uiSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.7.0: export_policy_bundle (zero-credential provider DNS stripping & semantic region/residential generalization) -> import_policy_bundle cross-client rebinding onto Mihomo Party with real mihomo -t",async()=>{
  const srcVergeDir=await mkdtemp(path.join(tmpdir(),"bp-verge-src-"));
  const dstMpDir=await mkdtemp(path.join(tmpdir(),"bp-mp-dst-"));
  try {
    // 1. Source Machine: Clash Verge Rev with Airport-A ("entry-a.secret-airport.test", tokenized DoH, US-Fallback + Residential-Auto)
    await mkdir(path.join(srcVergeDir,"profiles"),{recursive:true});
    const srcHost=`mode: rule\nmixed-port: 18997\ndns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  nameserver-policy:\n    entry-a.secret-airport.test: 223.5.5.5\nproxies:\n  - { name: "🇺🇸US-AirportA-01", type: socks5, server: entry-a.secret-airport.test, port: 1080, password: secret-a-pwd }\n  - { name: "🇭🇰HK-AirportA-家宽08", type: socks5, server: entry-a.secret-airport.test, port: 1081, password: secret-a-pwd }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: ["🇺🇸US-AirportA-01", "🇭🇰HK-AirportA-家宽08", DIRECT] }\nrules:\n  - 'MATCH,Proxy'\n`;
    await writeFile(path.join(srcVergeDir,"profiles","L-src.yaml"),srcHost);
    await writeFile(path.join(srcVergeDir,"profiles","G-src.yaml"),`prepend:\n  - name: US-Fallback\n    type: fallback\n    proxies: ["🇺🇸US-AirportA-01"]\n    url: https://www.gstatic.com/generate_204\n    interval: 300\n  - name: Residential-Auto\n    type: fallback\n    proxies: ["🇭🇰HK-AirportA-家宽08"]\n    url: https://www.gstatic.com/generate_204\n    interval: 300\nappend: []\ndelete: []\n`);
    await writeFile(path.join(srcVergeDir,"profiles","R-src.yaml"),`prepend:\n  - 'DOMAIN-SUFFIX,chatgpt.example.test,US-Fallback'\n  - 'DOMAIN-SUFFIX,challenges.cloudflare.com,Proxy'\n  - 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'\nappend: []\ndelete: []\n`);
    await writeFile(path.join(srcVergeDir,"profiles","M-src.yaml"),`dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  nameserver:\n    - https://doh.pub/dns-query\n  fallback:\n    - https://1.1.1.1/dns-query#US-Fallback\n  nameserver-policy:\n    entry-a.secret-airport.test: 223.5.5.5\n    secret-doh.example.test: https://dns.example.test/dns-query/super-secret-token-12345\n    '+.cn': 223.5.5.5\n`);
    await writeFile(path.join(srcVergeDir,"profiles.yaml"),`current: L-src\nitems:\n  - uid: L-src\n    type: remote\n    name: AirportA\n    url: https://sub.secret-airport.test/api/v1?token=TOPSECRET123\n    file: L-src.yaml\n    option:\n      groups: G-src\n      rules: R-src\n      merge: M-src\n  - uid: G-src\n    type: groups\n    file: G-src.yaml\n  - uid: R-src\n    type: rules\n    file: R-src.yaml\n  - uid: M-src\n    type: merge\n    file: M-src.yaml\n`);

    const vSrc=new Vault(resolvePaths(srcVergeDir));
    const exported=await tool(vSrc,"export_policy_bundle",{label:"Golden Anti-CAPTCHA + US AI Blueprint"});
    assert.equal(exported.ok,true,JSON.stringify(exported));
    const bpText=JSON.stringify(exported.blueprint);
    // Strict zero-credential verification: no airport server domain, no subscription token, no node names, no DoH secret token!
    assert.doesNotMatch(bpText,/secret-airport|TOPSECRET|secret-a-pwd|super-secret-token|AirportA-01|AirportA-家宽08/);
    assert.equal(exported.blueprint.dns["nameserver-policy"]["+.cn"],"223.5.5.5");
    assert.equal(exported.blueprint.groups.length,2);

    // 2. Destination Machine: Mihomo Party with Airport-B (different node names, main Selector named "🚀 节点选择", and ASN.mmdb identifying HKT residential IP!)
    await mkdir(path.join(dstMpDir,"profiles"),{recursive:true});
    const hktAsnRec=mmdbMap([["autonomous_system_number",mmdbUint32(4760)],["autonomous_system_organization",mmdbStr("HKT Limited")]]);
    await writeFile(path.join(dstMpDir,"ASN.mmdb"),makeIpv4MmdbFixture("GeoLite2-ASN",119,hktAsnRec));
    await writeFile(path.join(dstMpDir,"Country.mmdb"),makeIpv4MmdbFixture("GeoLite2-Country",223,mmdbMap([["country",mmdbMap([["iso_code",mmdbStr("CN")]])]])));
    const dstHost=`mode: rule\nmixed-port: 18997\ndns:\n  enable: true\n  nameserver:\n    - 119.29.29.29\n  nameserver-policy:\n    entry-b.other-provider.test: 119.29.29.29\nproxies:\n  - { name: "America-Premium-B1", type: socks5, server: 198.51.100.55, port: 1080 }\n  - { name: "HongKong-PCCW-B2", type: socks5, server: 119.237.88.10, port: 1081 }\nproxy-groups:\n  - { name: "🚀 节点选择", type: select, proxies: ["America-Premium-B1", "HongKong-PCCW-B2", DIRECT] }\nrules:\n  - 'MATCH,🚀 节点选择'\n`;
    await writeFile(path.join(dstMpDir,"profiles","mp_b.yaml"),dstHost);
    await writeFile(path.join(dstMpDir,"profile.yaml"),`current: mp_b\nitems:\n  - id: mp_b\n    name: AirportB\n    type: remote\n    override: []\n`);

    const vDst=new Vault(resolvePaths(dstMpDir));
    const impPrev=await tool(vDst,"import_policy_bundle",{blueprint:exported.blueprint});
    assert.equal(impPrev.valid,true,JSON.stringify(impPrev));
    assert.equal(impPrev.rebindingReport.targetClientKind,"mihomo-party");
    // Proxy automatically remapped to "🚀 节点选择"!
    assert.equal(impPrev.rebindingReport.remappedTargets.Proxy,"🚀 节点选择");
    // US-Fallback rebound to "America-Premium-B1", Residential-Auto rebound via ASN.mmdb AS4760 HKT to "HongKong-PCCW-B2"!
    const usRebind=impPrev.rebindingReport.groupRebindings.find(g=>g.group==="US-Fallback");
    const resRebind=impPrev.rebindingReport.groupRebindings.find(g=>g.group==="Residential-Auto");
    assert.deepEqual(usRebind.matchedNodes,["America-Premium-B1"]);
    assert.deepEqual(resRebind.matchedNodes,["HongKong-PCCW-B2"]);

    // Apply imported bundle onto Mihomo Party & verify Airport-B's provider nameserver-policy was preserved!
    const impApp=await tool(vDst,"apply_change",{preview_id:impPrev.preview_id,confirm_preview:impPrev.confirm_preview});
    assert.equal(impApp.ok,true,JSON.stringify(impApp));
    const dstMerge=parseConfig(await readFile(path.join(dstMpDir,"override","mp-merge-mp_b.yaml"),"utf8")).data;
    assert.equal(dstMerge.dns["nameserver-policy"]["entry-b.other-provider.test"],"119.29.29.29");
    const dstRules=parseConfig(await readFile(path.join(dstMpDir,"override","mp-rules-mp_b.yaml"),"utf8")).data;
    assert.ok(dstRules["+rules"].includes("DOMAIN-SUFFIX,challenges.cloudflare.com,🚀 节点选择"));
  } finally {
    await rm(srcVergeDir,{recursive:true,force:true});
    await rm(dstMpDir,{recursive:true,force:true});
  }
});
test("v1.8.0: audit_proxy_security (MITM skip-cert-verify, weak stream cipher, missing uTLS, active Grade-F exposure & zero secret leak) and diagnose_connection_stall (dead node, QUIC UDP:443 blackhole, TLS x509 log & stale connection pool)",async()=>{
  const f=await fixture();
  let stallSrv;
  try {
    const secProfile=`mode: rule
mixed-port: 18997
proxies:
  - name: "Node-Reality-A"
    type: vless
    server: reality-entry.secret-node.test
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: REALITY_SECRET_PUBKEY_XYZ
      short-id: 01ab
  - name: "Node-Trojan-NoUtls-B"
    type: trojan
    server: trojan-entry.secret-node.test
    port: 443
    password: trojan-secret-password
    sni: cdn.example.test
  - name: "Node-VMess-LegacyMD5-C"
    type: vmess
    server: vmess-entry.secret-node.test
    port: 443
    uuid: 22222222-3333-4444-5555-666666666666
    alterId: 16
    cipher: auto
    tls: true
    client-fingerprint: chrome
  - name: "Node-MITM-SkipCert-F"
    type: trojan
    server: mitm-risk.secret-node.test
    port: 443
    password: mitm-secret-password
    skip-cert-verify: true
  - name: "Node-WeakSS-RC4-F"
    type: ss
    server: weak-ss.secret-node.test
    port: 8388
    cipher: rc4-md5
    password: weak-ss-password
proxy-groups:
  - { name: Proxy, type: select, proxies: ["Node-MITM-SkipCert-F", "Node-Reality-A", "Node-Trojan-NoUtls-B", DIRECT] }
rules:
  - 'DOMAIN-SUFFIX,chatgpt.example.test,Proxy'
  - 'MATCH,Proxy'
`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),secProfile);
    await mkdir(path.join(f.root,"logs"),{recursive:true});
    await writeFile(path.join(f.root,"logs","clash-verge.log"),[
      'time="2026-12-29T01:00:01Z" level=warning msg="[TCP] dial Proxy (match DomainSuffix/chatgpt.example.test) to api.chatgpt.example.test:443 error: remote error: tls: handshake failure"',
      'time="2026-12-29T01:00:02Z" level=error msg="[UDP] quic dial 443 i/o timeout"',
      'time="2026-12-29T01:00:03Z" level=warning msg="[DNS] dns resolve failed: server misbehaving"',
    ].join("\n")+"\n");

    stallSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18997}));
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"Node-MITM-SkipCert-F",all:["Node-MITM-SkipCert-F","Node-Reality-A","Node-Trojan-NoUtls-B"]},
      }}));
      if(u.pathname.startsWith("/proxies/")&&u.pathname.endsWith("/delay")){
        // Active node Node-MITM-SkipCert-F times out (delay: 0)!
        return res.end(JSON.stringify({delay:0,message:"Timeout"}));
      }
      if(u.pathname==="/group/Proxy/delay"){
        return res.end(JSON.stringify({"Node-MITM-SkipCert-F":0,"Node-Reality-A":52,"Node-Trojan-NoUtls-B":68}));
      }
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"DomainSuffix",payload:"chatgpt.example.test",proxy:"Proxy",extra:{disabled:false}},
        {index:1,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
      ]}));
      if(u.pathname==="/connections") return res.end(JSON.stringify({connections:[
        {
          id:"c-quic-blackhole",
          start:new Date(Date.now()-8000).toISOString(),
          upload:2450,
          download:0,
          chains:["Node-MITM-SkipCert-F","Proxy"],
          metadata:{network:"udp",destinationPort:"443",host:"api.chatgpt.example.test"},
        },
        {
          id:"c-stale-pool",
          start:new Date(Date.now()-20000).toISOString(),
          upload:1200,
          download:5000,
          chains:["Node-Trojan-NoUtls-B","Proxy"],
          metadata:{network:"tcp",destinationPort:"443",host:"api.chatgpt.example.test"},
        },
      ]}));
      if(u.pathname==="/logs") return res.end("");
      res.end("{}");
    });
    await new Promise(r=>stallSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${stallSrv.address().port}`;

    // 1. audit_proxy_security grades A/B/C/F accurately, detects active Grade-F exposure, and leaks ZERO secrets/hosts
    const sec=await tool(f.v,"audit_proxy_security",{include_all_nodes:true});
    const secJson=JSON.stringify(sec);
    assert.doesNotMatch(secJson,/secret-node\.test|11111111-2222|REALITY_SECRET_PUBKEY|trojan-secret-password|mitm-secret-password|weak-ss-password/);
    assert.equal(sec.highRiskDetected,true,secJson);
    assert.deepEqual(sec.gradeSummary,{A:1,B:1,C:1,F:2});
    assert.equal(sec.activeExposure.exposedGroups.length,1);
    assert.equal(sec.activeExposure.exposedGroups[0].activeLeaf,"Node-MITM-SkipCert-F");
    const vCodes=sec.vectors.map(v=>v.code);
    assert.ok(vCodes.includes("TLS_SKIP_CERT_VERIFY_MITM"));
    assert.ok(vCodes.includes("DEPRECATED_WEAK_CIPHER"));
    assert.ok(vCodes.includes("VMESS_LEGACY_MD5_ALTERID"));
    assert.ok(vCodes.includes("MISSING_UTLS_CLIENT_FINGERPRINT"));

    // 2. diagnose_connection_stall fuses dead-node probe, QUIC UDP:443 0-byte blackhole, TLS log errors, DNS failure & stale connection pool
    const stall=await tool(f.v,"diagnose_connection_stall",{domain:"api.chatgpt.example.test",sample_logs_ms:300});
    assert.equal(stall.healthy,false,JSON.stringify(stall));
    assert.equal(stall.activeRoute.activeLeaf,"Node-MITM-SkipCert-F");
    assert.equal(stall.activeRoute.activeLeafAlive,false);
    assert.equal(stall.activeRoute.healthyAlternatives[0].name,"Node-Reality-A");
    const rcCodes=stall.rootCauses.map(r=>r.code);
    assert.ok(rcCodes.includes("ACTIVE_NODE_DEAD_OR_BLOCKED"),JSON.stringify(rcCodes));
    assert.ok(rcCodes.includes("QUIC_UDP_443_BLACKHOLE"),JSON.stringify(rcCodes));
    assert.ok(rcCodes.includes("TLS_HANDSHAKE_OR_CERT_FAILURE"),JSON.stringify(rcCodes));
    assert.ok(rcCodes.includes("DNS_OR_PROVIDER_RESOLVE_FAILURE"),JSON.stringify(rcCodes));
    assert.ok(rcCodes.includes("STALE_CONNECTION_POOL_OR_FAKEIP_DRIFT"),JSON.stringify(rcCodes));
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(stallSrv) await new Promise(r=>stallSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v1.9.0: upsert_chained_proxy & remove_chained_proxy (native dialer-proxy 2-hop separation, cycle & MITM guards, real mihomo -t) and deep TUN/DNS escape vectors in audit_ip_leak",async()=>{
  const f=await fixture();
  let deepLeakSrv;
  try {
    await writeFile(path.join(f.root,"profiles","M-proxies.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: Sub\n    file: L-main.yaml\n    option:\n      proxies: M-proxies\n      groups: M-groups\n      rules: M-rules\n      merge: M-merge\n  - uid: M-proxies\n    type: proxies\n    file: M-proxies.yaml\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    // 1a. Reject skip-cert-verify:true and weak ciphers on landing_node
    const badMitm=await tool(f.v,"preview_change",{
      action:"upsert_chained_proxy",
      chained_proxy_spec:{
        name:"Bad-Landing",
        dialer_proxy:"Proxy",
        landing_node:{type:"trojan",server:"198.51.100.88",port:443,password:"p","skip-cert-verify":true},
      },
    });
    assert.equal(badMitm.error,true);
    assert.match(badMitm.message,/SECURITY_SANDBOX/);

    const badSelfCycle=await tool(f.v,"preview_change",{
      action:"upsert_chained_proxy",
      chained_proxy_spec:{
        name:"Self-Loop",
        dialer_proxy:"Self-Loop",
        landing_node:{type:"ss",server:"198.51.100.88",port:8388,cipher:"aes-256-gcm",password:"strong-aead-pass"},
      },
    });
    assert.equal(badSelfCycle.error,true);
    assert.match(badSelfCycle.message,/DIALER_PROXY_CYCLE/);

    // 1b. Valid 2-hop separation: Transit-Front (Node-A/Node-B) -> Static-Home-US (SS-2022 + dialer-proxy) -> Dedicated-Home-Egress -> domain rule
    const ss2022Key=Buffer.alloc(16,9).toString("base64");
    const chainPrev=await tool(f.v,"preview_change",{
      action:"upsert_chained_proxy",
      chained_proxy_spec:{
        name:"Static-Home-US",
        front_group_spec:{
          name:"Transit-Front",
          type:"url-test",
          filter_regex:"^Node-",
        },
        landing_node:{
          type:"ss",
          server:"198.51.100.99",
          port:18443,
          cipher:"2022-blake3-aes-128-gcm",
          password:ss2022Key,
          udp:true,
        },
        expose_group:{
          name:"Dedicated-Home-Egress",
          type:"fallback",
          fallback_to:"Proxy",
        },
        route_domains:["openai-pro.example.test"],
      },
    });
    assert.equal(chainPrev.valid,true,JSON.stringify(chainPrev));
    const chainApp=await tool(f.v,"apply_change",{preview_id:chainPrev.preview_id,confirm_preview:chainPrev.confirm_preview});
    assert.equal(chainApp.ok,true,JSON.stringify(chainApp));

    const savedProxies=parseConfig(await readFile(path.join(f.root,"profiles","M-proxies.yaml"),"utf8")).data;
    assert.equal(savedProxies.prepend[0].name,"Static-Home-US");
    assert.equal(savedProxies.prepend[0]["dialer-proxy"],"Transit-Front");
    const savedRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.ok(savedRules.prepend.includes("DOMAIN-SUFFIX,openai-pro.example.test,Dedicated-Home-Egress"));

    // 1c. remove_chained_proxy cleanly unmounts landing node, HA group, front group & routed rules (passes real mihomo -t)
    const rmChainPrev=await tool(f.v,"preview_change",{
      action:"remove_chained_proxy",
      chained_proxy_spec:{
        name:"Static-Home-US",
        expose_group_name:"Dedicated-Home-Egress",
        remove_front_group_name:"Transit-Front",
      },
    });
    assert.equal(rmChainPrev.valid,true,JSON.stringify(rmChainPrev));
    const rmChainApp=await tool(f.v,"apply_change",{preview_id:rmChainPrev.preview_id,confirm_preview:rmChainPrev.confirm_preview});
    assert.equal(rmChainApp.ok,true);
    const cleanedProxies=parseConfig(await readFile(path.join(f.root,"profiles","M-proxies.yaml"),"utf8")).data;
    assert.equal(cleanedProxies.prepend.length,0);

    // 2. Deep TUN / DNS escape checks in audit_ip_leak (missing any:53 dns-hijack, mtu > 1500, and bootstrap DNS deadlock)
    const riskyHost=`mode: rule\nmixed-port: 18997\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - https://1.1.1.1/dns-query\nproxies:\n  - { name: Node-Domain, type: ss, server: entry.unbootstrapped-provider.test, port: 443, cipher: aes-256-gcm, password: pwd }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [Node-Domain, DIRECT] }\nrules:\n  - 'MATCH,Proxy'\n`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),riskyHost);
    deepLeakSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs") return res.end(JSON.stringify({
        mode:"rule",
        "mixed-port":18997,
        tun:{enable:true,"strict-route":false,"dns-hijack":[],mtu:9000},
      }));
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{Proxy:{name:"Proxy",type:"Selector",now:"Node-Domain",all:["Node-Domain"]}}}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[{index:0,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}}]}));
      res.end("{}");
    });
    await new Promise(r=>deepLeakSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${deepLeakSrv.address().port}`;

    const deepLeak=await tool(f.v,"audit_ip_leak",{});
    assert.equal(deepLeak.leakDetected,true,JSON.stringify(deepLeak));
    const lCodes=deepLeak.vectors.map(v=>v.code);
    assert.ok(lCodes.includes("TUN_DNS_HIJACK_MISSING_ANY53"),JSON.stringify(lCodes));
    assert.ok(lCodes.includes("TUN_MTU_FRAGMENTATION_RISK"),JSON.stringify(lCodes));
    assert.ok(lCodes.includes("PROVIDER_BOOTSTRAP_DNS_DEADLOCK_OR_LEAK"),JSON.stringify(lCodes));
    assert.ok(deepLeak.suggestedTunPostureArgs);
    assert.equal(deepLeak.suggestedTunPostureArgs.strict_route,true);
    assert.deepEqual(deepLeak.suggestedTunPostureArgs.dns_hijack,["any:53"]);
    assert.equal(deepLeak.suggestedTunPostureArgs.mtu,1400);

    // Verify suggestedTunPostureArgs works directly with configure_tun_posture preview
    const tunFixPrev=await tool(f.v,"configure_tun_posture",deepLeak.suggestedTunPostureArgs);
    assert.equal(tunFixPrev.dryRun,true,JSON.stringify(tunFixPrev));
    assert.equal(tunFixPrev.afterTun.mtu,1400);
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(deepLeakSrv) await new Promise(r=>deepLeakSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.0.0 GA: inspect_node_reliability + 4D select_optimal_proxy (penalizing flapping & excluding Grade-F MITM nodes), multi_provider_federation failover recipe, and travel_region_mode (Russia EU->US adaptation) with real mihomo -t",async()=>{
  const f=await fixture();
  let v2Srv;
  try {
    const primaryProfile=`mode: rule
mixed-port: 18997
dns:
  enable: true
  nameserver:
    - 223.5.5.5
  nameserver-policy:
    cn-entry.primary-airport.test: 223.5.5.5
proxies:
  - { name: "🇩🇪DE-Frankfurt-01", type: ss, server: 198.51.100.40, port: 443, cipher: aes-256-gcm, password: p1 }
  - { name: "🇺🇸US-Flapping-01", type: ss, server: 198.51.100.41, port: 443, cipher: aes-256-gcm, password: p2 }
  - { name: "🇺🇸US-Stable-02", type: ss, server: 198.51.100.42, port: 443, cipher: aes-256-gcm, password: p3 }
  - { name: "🇺🇸US-InsecureMITM-03", type: trojan, server: 198.51.100.43, port: 443, password: p4, skip-cert-verify: true }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇺🇸US-Flapping-01", "🇺🇸US-Stable-02", "🇺🇸US-InsecureMITM-03", "🇩🇪DE-Frankfurt-01", DIRECT] }
rules:
  - 'MATCH,Proxy'
`;
    const backupProfile=`mode: rule
mixed-port: 18997
proxies:
  - { name: "🇳🇱NL-GlobalBackup-01", type: ss, server: eu-entry.global-backup.test, port: 443, cipher: aes-256-gcm, password: b1 }
  - { name: "🇺🇸US-GlobalBackup-02", type: ss, server: us-entry.global-backup.test, port: 443, cipher: aes-256-gcm, password: b2 }
  - { name: "Bad-Backup-SkipCert", type: trojan, server: bad.global-backup.test, port: 443, password: b3, skip-cert-verify: true }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇳🇱NL-GlobalBackup-01", "🇺🇸US-GlobalBackup-02", DIRECT] }
rules:
  - 'MATCH,Proxy'
`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),primaryProfile);
    await writeFile(path.join(f.root,"profiles","L-backup.yaml"),backupProfile);
    await writeFile(path.join(f.root,"profiles","M-proxies.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main
items:
  - uid: L-main
    type: remote
    name: ChinaPrimary
    file: L-main.yaml
    option:
      proxies: M-proxies
      groups: M-groups
      rules: M-rules
      merge: M-merge
  - uid: L-backup
    type: remote
    name: GlobalBackup
    file: L-backup.yaml
  - uid: M-proxies
    type: proxies
    file: M-proxies.yaml
  - uid: M-groups
    type: groups
    file: M-groups.yaml
  - uid: M-rules
    type: rules
    file: M-rules.yaml
  - uid: M-merge
    type: merge
    file: M-merge.yaml
`);

    // 1. Passive reliability ledger + 4D select_optimal_proxy
    let probeRound=0;
    v2Srv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"🇺🇸US-Flapping-01",all:["🇺🇸US-Flapping-01","🇺🇸US-Stable-02","🇺🇸US-InsecureMITM-03","🇩🇪DE-Frankfurt-01"]},
      }}));
      if(u.pathname==="/group/Proxy/delay"){
        probeRound++;
        // Rounds 1-3: US-Flapping-01 times out (0); Round 4: US-Flapping-01 suddenly replies 48ms, US-Stable-02 consistently 62ms, US-InsecureMITM-03 30ms!
        if(probeRound<=3){
          return res.end(JSON.stringify({"🇺🇸US-Flapping-01":0,"🇺🇸US-Stable-02":62,"🇺🇸US-InsecureMITM-03":30,"🇩🇪DE-Frankfurt-01":40}));
        }
        return res.end(JSON.stringify({"🇺🇸US-Flapping-01":48,"🇺🇸US-Stable-02":62,"🇺🇸US-InsecureMITM-03":30,"🇩🇪DE-Frankfurt-01":40}));
      }
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18997}));
      res.end("{}");
    });
    await new Promise(r=>v2Srv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${v2Srv.address().port}`;

    // Accumulate 3 historical probe rounds via test_delay
    await tool(f.v,"test_delay",{target:"Proxy",kind:"group"});
    await tool(f.v,"test_delay",{target:"Proxy",kind:"group"});
    await tool(f.v,"test_delay",{target:"Proxy",kind:"group"});

    const rel=await tool(f.v,"inspect_node_reliability",{});
    assert.equal(rel.trackedNodeCount,4,JSON.stringify(rel));
    assert.ok(rel.flappingNodes.some(n=>n.name==="🇺🇸US-Flapping-01"));

    // Round 4: 4D select_optimal_proxy filtered to ^🇺🇸US- excludes Grade-F US-InsecureMITM-03 (30ms) AND penalizes flapping US-Flapping-01 (48ms, 25% successRate), recommending US-Stable-02 (62ms, 100% successRate, Grade A)!
    const opt4d=await tool(f.v,"select_optimal_proxy",{group:"Proxy",filter_regex:"^🇺🇸US-",prefer:"balanced",dry_run:true});
    assert.deepEqual(opt4d.excludedInsecureNodes,["🇺🇸US-InsecureMITM-03"],JSON.stringify(opt4d));
    assert.equal(opt4d.recommended.name,"🇺🇸US-Stable-02",JSON.stringify(opt4d));
    assert.equal(opt4d.recommended.securityGrade,"A");
    assert.equal(opt4d.recommended.reliability.successRate,1);

    // 2. multi_provider_federation recipe: federates ChinaPrimary + GlobalBackup (auto-skipping Bad-Backup-SkipCert & bootstrapping backup DNS!)
    const fedPrev=await tool(f.v,"preview_change",{
      recipe:"multi_provider_federation",
      recipe_spec:{
        backup_profile:"L-backup",
        federation_group_name:"Federated-HA",
        route_domains:["chatgpt.example.test"],
      },
    });
    assert.equal(fedPrev.valid,true,JSON.stringify(fedPrev));
    const fedApp=await tool(f.v,"apply_change",{preview_id:fedPrev.preview_id,confirm_preview:fedPrev.confirm_preview});
    assert.equal(fedApp.ok,true);
    const savedProxies=parseConfig(await readFile(path.join(f.root,"profiles","M-proxies.yaml"),"utf8")).data;
    assert.equal(savedProxies.prepend.length,2); // Bad-Backup-SkipCert excluded!
    const savedMerge1=parseConfig(await readFile(path.join(f.root,"profiles","M-merge.yaml"),"utf8")).data;
    assert.ok(savedMerge1.dns["nameserver-policy"]["eu-entry.global-backup.test"]);
    assert.equal(savedMerge1.dns["nameserver-policy"]["cn-entry.primary-airport.test"],"223.5.5.5");

    // 3. travel_region_mode recipe (Russia business trip: .ru/.рф local direct + Yandex/Quad9 bootstrap + EU->US 2-hop chain + QUIC UDP:443 block)
    const ruPrev=await tool(f.v,"preview_change",{
      recipe:"travel_region_mode",
      recipe_spec:{
        host_country:"ru",
        international_group:"Federated-HA",
        eu_relay_group_name:"EU-LowLatency",
        eu_relay_filter_regex:"🇩🇪|🇳🇱",
        us_via_eu_group_name:"US-via-EU",
        us_via_eu_filter_regex:"^🇺🇸US-Stable",
      },
    });
    assert.equal(ruPrev.valid,true,JSON.stringify(ruPrev));
    const ruApp=await tool(f.v,"apply_change",{preview_id:ruPrev.preview_id,confirm_preview:ruPrev.confirm_preview});
    assert.equal(ruApp.ok,true);
    const savedRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    assert.ok(savedRules.prepend.includes("DOMAIN-SUFFIX,ru,DIRECT"));
    assert.ok(savedRules.prepend.includes("DOMAIN-SUFFIX,xn--p1ai,DIRECT"));
    assert.ok(savedRules.prepend.includes("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"));
    const savedGroups=parseConfig(await readFile(path.join(f.root,"profiles","M-groups.yaml"),"utf8")).data;
    const usViaEu=savedGroups.prepend.find(g=>g.name==="US-via-EU");
    assert.equal(usViaEu["dialer-proxy"],"EU-LowLatency");
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(v2Srv) await new Promise(r=>v2Srv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.1.0: audit_tiktok_access + tiktok_multiplatform recipe (HK ban & 127.0.0.1 loopback hijack fix), audit_travel_readiness, and LAN Gateway Read-Only mode (CLASH_VERGE_ALLOW_LAN_READONLY=1)",async()=>{
  const f=await fixture();
  let ttSrv;
  try {
    // 1. Setup TikTok split-egress & 127.0.0.1 loopback hijack fixture:
    // - Proxy defaults to "🇭🇰香港08(家宽)" (banned by TikTok)
    // - US-Fallback has "🇺🇸美国01"
    // - IP-CIDR,127.0.0.0/8,DIRECT sits at index 0 above DOMAIN-SUFFIX,tiktok.com,US-Fallback, while ttdns2.com / bytegecko-i18n.com fall into MATCH -> Proxy -> 🇭🇰香港08(家宽)!
    const ttProfile=`mode: rule
mixed-port: 18997
dns:
  enable: true
  default-nameserver:
    - 223.5.5.5
  nameserver:
    - 223.5.5.5
proxies:
  - { name: "🇭🇰香港08(家宽)", type: ss, server: cn-transit.single-entry.test, port: 443, cipher: aes-256-gcm, password: p1 }
  - { name: "🇺🇸美国01", type: ss, server: cn-transit.single-entry.test, port: 444, cipher: aes-256-gcm, password: p2 }
  - { name: "🇹🇼台湾03(home)", type: ss, server: cn-transit.single-entry.test, port: 445, cipher: aes-256-gcm, password: p3 }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇭🇰香港08(家宽)", "🇺🇸美国01", "🇹🇼台湾03(home)", DIRECT] }
rules:
  - 'MATCH,Proxy'
`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),ttProfile);
    await writeFile(path.join(f.root,"profiles","M-groups.yaml"),`prepend:\n  - name: US-Fallback\n    type: fallback\n    proxies: ["🇺🇸美国01"]\n    url: https://www.gstatic.com/generate_204\n    interval: 300\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-rules.yaml"),`prepend:\n  - 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'\n  - 'DOMAIN-SUFFIX,tiktok.com,US-Fallback'\nappend: []\ndelete: []\n`);
    await writeFile(path.join(f.root,"profiles","M-merge.yaml"),"# merge\n\n");
    await writeFile(path.join(f.root,"profiles.yaml"),`current: L-main\nitems:\n  - uid: L-main\n    type: remote\n    name: Sub\n    file: L-main.yaml\n    option:\n      groups: M-groups\n      rules: M-rules\n      merge: M-merge\n  - uid: M-groups\n    type: groups\n    file: M-groups.yaml\n  - uid: M-rules\n    type: rules\n    file: M-rules.yaml\n  - uid: M-merge\n    type: merge\n    file: M-merge.yaml\n`);

    ttSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"🇭🇰香港08(家宽)",all:["🇭🇰香港08(家宽)","🇺🇸美国01","🇹🇼台湾03(home)"]},
        "US-Fallback":{name:"US-Fallback",type:"Fallback",now:"🇺🇸美国01",all:["🇺🇸美国01"]},
      }}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"IPCIDR",payload:"127.0.0.0/8",proxy:"DIRECT",extra:{disabled:false}},
        {index:1,type:"DomainSuffix",payload:"tiktok.com",proxy:"US-Fallback",extra:{disabled:false}},
        {index:2,type:"DomainSuffix",payload:"douyin.com",proxy:"DIRECT",extra:{disabled:false}},
        {index:3,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
      ]}));
      if(u.pathname==="/dns/query"){
        return res.end(JSON.stringify({Status:0,Answer:[{name:"ttoversea.net.",type:1,TTL:60,data:"127.0.0.1"}]}));
      }
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18997}));
      res.end("{}");
    });
    await new Promise(r=>ttSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${ttSrv.address().port}`;

    // 1a. audit_tiktok_access catches HK ban leaks, 127.0.0.1 loopback hijack, sniffer disabled & clean non-HK residential TW node
    const ttAudit=await tool(f.v,"audit_tiktok_access",{});
    assert.equal(ttAudit.tiktokReadyOnPcNetwork,false,JSON.stringify(ttAudit));
    const ttVecs=ttAudit.vectors.map(v=>v.code);
    assert.ok(ttVecs.includes("TIKTOK_BLOCKED_REGION_OR_DIRECT_LEAK"),JSON.stringify(ttVecs));
    assert.ok(ttVecs.includes("TIKTOK_SPLIT_EGRESS_OR_LOOPBACK_POISON_HIJACK"),JSON.stringify(ttVecs));
    assert.ok(ttVecs.includes("TTNET_TLS_SNIFFER_DISABLED"),JSON.stringify(ttVecs));
    assert.deepEqual(ttAudit.posture.cleanNonHkResidentialNodes,["🇹🇼台湾03(home)"]);

    // 1b. Apply tiktok_multiplatform recipe & verify real verge-mihomo -t passes!
    const ttPrev=await tool(f.v,"preview_change",ttAudit.suggestedPreviewArgs);
    assert.equal(ttPrev.valid,true,JSON.stringify(ttPrev));
    const ttApp=await tool(f.v,"apply_change",{preview_id:ttPrev.preview_id,confirm_preview:ttPrev.confirm_preview});
    assert.equal(ttApp.ok,true);
    const savedTtRules=parseConfig(await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8")).data;
    // Domain rules for ttoversea.net / bytegecko-i18n.com / ttdns2.com are prepended ABOVE IP-CIDR,127.0.0.0/8,DIRECT!
    const idxTtoversea=savedTtRules.prepend.indexOf("DOMAIN-SUFFIX,ttoversea.net,US-Fallback");
    const idxLoopback=savedTtRules.prepend.indexOf("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
    assert.ok(idxTtoversea>=0 && idxTtoversea<idxLoopback,JSON.stringify(savedTtRules.prepend));
    assert.ok(savedTtRules.prepend.includes("DOMAIN-SUFFIX,bytegecko-i18n.com,US-Fallback"));
    assert.ok(savedTtRules.prepend.includes("DOMAIN-SUFFIX,ttdns2.com,US-Fallback"));

    // 2. audit_travel_readiness detects single domestic transit SPOF & domestic-only bootstrap DNS
    const travelAudit=await tool(f.v,"audit_travel_readiness",{});
    assert.equal(travelAudit.travelReady,false,JSON.stringify(travelAudit));
    const trCodes=travelAudit.risks.map(r=>r.code);
    assert.ok(trCodes.includes("SINGLE_OR_CN_TRANSIT_ENTRY_SPOF"),JSON.stringify(trCodes));
    assert.ok(trCodes.includes("DOMESTIC_ONLY_BOOTSTRAP_DNS"),JSON.stringify(trCodes));

    // 3. Controlled LAN Gateway Read-Only mode (OpenWrt side-router / Android FlClash over home Wi-Fi)
    // Default rejects private LAN IP
    assert.throws(()=>new MihomoClient({endpoint:"192.168.1.2:9090",secret:"lan-sec"}));
    // Even with allowLanReadOnly:true, public IP & 0.0.0.0 are strictly rejected
    assert.throws(()=>new MihomoClient({endpoint:"8.8.8.8:9090",secret:"lan-sec",allowLanReadOnly:true}));
    assert.throws(()=>new MihomoClient({endpoint:"0.0.0.0:9090",secret:"lan-sec",allowLanReadOnly:true}));
    // Private RFC1918 LAN IP without secret is rejected with LAN_SECRET_REQUIRED
    assert.throws(()=>new MihomoClient({endpoint:"192.168.1.2:9090",allowLanReadOnly:true}),(e)=>e.code==="LAN_SECRET_REQUIRED");
    // Private RFC1918 LAN IP with secret constructs cleanly in read-only gateway mode and blocks PUT/POST/DELETE mutations!
    const lanClient=new MihomoClient({endpoint:"192.168.1.2:9090",secret:"lan-sec",allowLanReadOnly:true});
    assert.equal(lanClient.isLanGateway,true);
    await assert.rejects(()=>lanClient.put("/proxies/Proxy",{name:"DIRECT"}),(e)=>e.code==="LAN_READONLY_ENFORCED");
    await assert.rejects(()=>lanClient.post("/cache/fakeip/flush"),(e)=>e.code==="LAN_READONLY_ENFORCED");
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(ttSrv) await new Promise(r=>ttSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.2.0: audit_process_egress detects P2P BitTorrent, domestic cloud-drive, OS updater & high-multiplier quota drains (stripping user directory paths) and generates valid PROCESS-NAME DIRECT offload preview",async()=>{
  const f=await fixture();
  let procSrv;
  try {
    let snapRound=0;
    procSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule","find-process-mode":"strict","mixed-port":18997}));
      if(u.pathname==="/connections"){
        snapRound++;
        const boost=snapRound>1?2097152:0; // +2MB delta on second sample
        return res.end(JSON.stringify({connections:[
          {
            id:"c-p2p",
            upload:52428800,
            download:104857600+boost,
            chains:["🇺🇸US-Premium | 2.0x","Proxy"],
            rule:"Match",
            rulePayload:"",
            metadata:{processPath:"C:\\Users\\SecretUsername\\AppData\\Local\\qBittorrent\\qbittorrent.exe",host:"tracker.torrent.example.test"},
          },
          {
            id:"c-domestic-cloud",
            upload:10485760,
            download:62914560,
            chains:["Node-A","Proxy"],
            rule:"Match",
            rulePayload:"",
            metadata:{processPath:"C:\\Users\\SecretUsername\\BaiduNetdisk\\BaiduNetdisk.exe",host:"d.pcs.baidu.example.test"},
          },
          {
            id:"c-updater",
            upload:1048576,
            download:31457280,
            chains:["Node-A","Proxy"],
            rule:"Match",
            rulePayload:"",
            metadata:{process:"msedgeupdate.exe",host:"msedge.b.tlu.dl.delivery.mp.microsoft.com"},
          },
          {
            id:"c-browser-legit",
            upload:2097152,
            download:15728640,
            chains:["Node-A","Proxy"],
            rule:"GeoSite",
            rulePayload:"openai",
            metadata:{processPath:"/Users/SecretMacUser/Applications/Google Chrome.app/Contents/MacOS/chrome",host:"chatgpt.com"},
          },
        ]}));
      }
      res.end("{}");
    });
    await new Promise(r=>procSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${procSrv.address().port}`;

    const audit=await tool(f.v,"audit_process_egress",{sample_ms:260});
    const rawJson=JSON.stringify(audit);
    // Strict privacy check: full user home paths ("SecretUsername" / "SecretMacUser") MUST NEVER leak!
    assert.doesNotMatch(rawJson,/SecretUsername|SecretMacUser/);
    assert.equal(audit.quotaDrainDetected,true,rawJson);
    const vCodes=audit.vectors.map(v=>v.code);
    assert.ok(vCodes.includes("P2P_BITTORRENT_OVER_PROXY"),JSON.stringify(vCodes));
    assert.ok(vCodes.includes("DOMESTIC_APP_ROUTED_VIA_PROXY"),JSON.stringify(vCodes));
    assert.ok(vCodes.includes("OS_UPDATER_OR_SYNC_QUOTA_DRAIN"),JSON.stringify(vCodes));
    assert.ok(vCodes.includes("HIGH_MULTIPLIER_NODE_QUOTA_AMPLIFICATION"),JSON.stringify(vCodes));

    // Browser ('chrome') must NOT be auto-offloaded to DIRECT, while qbittorrent.exe, BaiduNetdisk.exe & msedgeupdate.exe ARE!
    assert.ok(audit.suggestedPreviewArgs);
    const suggestedRules=audit.suggestedPreviewArgs.rules;
    assert.ok(suggestedRules.includes("PROCESS-NAME,qbittorrent.exe,DIRECT"),JSON.stringify(suggestedRules));
    assert.ok(suggestedRules.includes("PROCESS-NAME,BaiduNetdisk.exe,DIRECT"));
    assert.ok(suggestedRules.includes("PROCESS-NAME,msedgeupdate.exe,DIRECT"));
    assert.ok(!suggestedRules.some(r=>/chrome/i.test(r)));

    // Verify suggestedPreviewArgs passes real verge-mihomo -t validation!
    const pv=await tool(f.v,"preview_change",audit.suggestedPreviewArgs);
    assert.equal(pv.valid,true,JSON.stringify(pv));
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(procSrv) await new Promise(r=>procSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.3.0: audit_service_matrix (10-service geo-unlock & CDN split-egress detection), audit_sni_privacy (Type-65 HTTPS ECH DNS + sniffer override-destination collision), and harness-inspired double-lstat workspaceIntegrityDigest",async()=>{
  const f=await fixture();
  let matSrv;
  try {
    // 1. Verify workspaceIntegrityDigest in list_backups (zero-secret cryptographic boundary hash)
    const bkBefore=await tool(f.v,"list_backups",{});
    assert.ok(bkBefore.workspaceIntegrity);
    assert.match(bkBefore.workspaceIntegrity.workspaceSha256,/^[a-f0-9]{64}$/);

    // 2. Configure profile with plaintext DNS + sniffer override-destination:true + split Netflix/HK-blocked OpenAI
    const sniProfile=`mode: rule
mixed-port: 18997
sniffer:
  enable: true
  override-destination: true
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 114.114.114.114
proxies:
  - { name: "🇭🇰香港08(家宽)", type: vless, server: 198.51.100.70, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true }
  - { name: "🇺🇸美国01", type: vless, server: 198.51.100.71, port: 443, uuid: 11111111-2222-3333-4444-555555555556, tls: true, client-fingerprint: chrome }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇭🇰香港08(家宽)", "🇺🇸美国01", DIRECT] }
  - { name: US-Auto, type: fallback, proxies: ["🇺🇸美国01"] }
rules:
  - 'DOMAIN-SUFFIX,netflix.com,US-Auto'
  - 'MATCH,Proxy'
`;
    await writeFile(path.join(f.root,"profiles","L-main.yaml"),sniProfile);
    const bkAfter=await tool(f.v,"list_backups",{});
    assert.notEqual(bkAfter.workspaceIntegrity.workspaceSha256,bkBefore.workspaceIntegrity.workspaceSha256);

    matSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"🇭🇰香港08(家宽)",all:["🇭🇰香港08(家宽)","🇺🇸美国01"]},
        "US-Auto":{name:"US-Auto",type:"Fallback",now:"🇺🇸美国01",all:["🇺🇸美国01"]},
      }}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"DomainSuffix",payload:"netflix.com",proxy:"US-Auto",extra:{disabled:false}},
        {index:1,type:"DomainSuffix",payload:"tiktok.com",proxy:"US-Auto",extra:{disabled:false}},
        {index:2,type:"DomainSuffix",payload:"tiktokv.com",proxy:"US-Auto",extra:{disabled:false}},
        {index:3,type:"DomainSuffix",payload:"ttoversea.net",proxy:"US-Auto",extra:{disabled:false}},
        {index:4,type:"DomainSuffix",payload:"bytegecko-i18n.com",proxy:"US-Auto",extra:{disabled:false}},
        {index:5,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
      ]}));
      if(u.pathname==="/dns/query"){
        if(u.searchParams.get("type")==="HTTPS"){
          return res.end(JSON.stringify({Status:0,Answer:[{name:"cloudflare.com.",type:65,TTL:300,data:'1 . alpn="h3,h2" ech="AEX+DQBB..."'}]}));
        }
        return res.end(JSON.stringify({Status:0,Answer:[]}));
      }
      if(u.pathname==="/traffic") return res.end('{"up":1000,"down":4000}\n{"up":3000,"down":9000}\n');
      if(u.pathname==="/memory") return res.end('{"inuse":41943040}\n');
      if(u.pathname==="/connections") return res.end(JSON.stringify({connections:[]}));
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18997}));
      res.end("{}");
    });
    await new Promise(r=>matSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${matSrv.address().port}`;

    // 3. Verify P50/P95 percentile metrics in inspect_runtime_metrics
    const met=await tool(f.v,"inspect_runtime_metrics",{sample_ms:350});
    assert.equal(met.traffic.downP50Bps,4000,JSON.stringify(met.traffic));
    assert.equal(met.traffic.downP95Bps,9000);

    // 4. audit_service_matrix detects OpenAI on HK (region_blocked), Netflix main(US) vs nflxvideo.net(HK) (degraded_split_egress), and TikTok (unlocked on US)!
    const mat=await tool(f.v,"audit_service_matrix",{});
    assert.equal(mat.allServicesHealthy,false,JSON.stringify(mat.summary));
    const oaiRow=mat.matrix.find(r=>r.id==="openai_chatgpt");
    const nflxRow=mat.matrix.find(r=>r.id==="netflix");
    const ttRow=mat.matrix.find(r=>r.id==="tiktok");
    assert.equal(oaiRow.status,"region_blocked");
    assert.equal(nflxRow.status,"degraded_split_egress");
    assert.equal(ttRow.status,"unlocked");

    // 5. audit_sni_privacy detects Type-65 HTTPS ech= parameter, plaintext DNS risk, and sniffer override-destination ECH collision!
    const sni=await tool(f.v,"audit_sni_privacy",{probe_domain:"cloudflare.com"});
    assert.equal(sni.posture.echConfigObservedInDns,true,JSON.stringify(sni));
    assert.equal(sni.sniPrivacyHealthy,false);
    const sniCodes=sni.vectors.map(v=>v.code);
    assert.ok(sniCodes.includes("PLAINTEXT_DNS_STRIPS_ECH_AND_LEAKS_SNI_INTENT"),JSON.stringify(sniCodes));
    assert.ok(sniCodes.includes("SNIFFER_OVERRIDE_DESTINATION_BREAKS_ECH_ROUTING"),JSON.stringify(sniCodes));
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(matSrv) await new Promise(r=>matSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.4.0: export_standalone_profile (android_cmfa/ios_stash/openwrt_openclash/mihomo_generic real mihomo -t + zero-secret redaction + sandboxed agent-exports/) and diff_backup_versions (semantic rules/groups/DNS diff & drift detection)",async()=>{
  const f=await fixture();
  try {
    // Prepare remote profile + companions with secrets, desktop & Android process rules, and provider DNS
    const remoteYaml=`mode: rule
mixed-port: 18998
secret: ctrl-super-secret-999
external-controller-pipe: '\\\\.\\pipe\\verge-mihomo-test'
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://doh.pub/dns-query
  nameserver-policy:
    '+.airport-entry-secret.example.net': 223.5.5.5
proxies:
  - name: "🇺🇸US-Node-01"
    type: vless
    server: airport-entry-secret.example.net
    port: 443
    uuid: 11111111-aaaa-bbbb-cccc-999999999999
    tls: true
    servername: sni-secret.example.net
    network: ws
    ws-opts:
      path: /super-secret-ws-path
      headers:
        Host: ws-host-secret.example.net
  - name: "🇭🇰HK-Node-01"
    type: trojan
    server: 198.51.100.88
    port: 443
    password: trojan-secret-pass-777
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇺🇸US-Node-01", "🇭🇰HK-Node-01", DIRECT] }
rules:
  - 'PROCESS-NAME,ToDesk.exe,DIRECT'
  - 'PROCESS-NAME,com.ss.android.ugc.aweme,DIRECT'
  - 'DOMAIN-SUFFIX,openai.com,Proxy'
  - 'MATCH,DIRECT'
`;
    await writeFile(path.join(f.root,"profiles.yaml"),`current: R-main
items:
  - uid: R-main
    type: remote
    name: RemoteSub
    file: R-main.yaml
    url: https://sub.example.invalid/token/secret-sub-token-123
    option:
      rules: R-rules
      groups: R-groups
      merge: R-merge
  - uid: R-rules
    type: rules
    file: R-rules.yaml
  - uid: R-groups
    type: groups
    file: R-groups.yaml
  - uid: R-merge
    type: merge
    file: R-merge.yaml
`);
    await writeFile(path.join(f.root,"profiles","R-main.yaml"),remoteYaml);
    await writeFile(path.join(f.root,"profiles","R-rules.yaml"),"prepend:\n  - 'PROCESS-NAME,BaiduNetdisk.exe,DIRECT'\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","R-groups.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","R-merge.yaml"),"dns:\n  ipv6: true\n");

    // 1. Compile for android_cmfa (read-only preview + real mihomo -t)
    const expAndroid=await tool(f.v,"export_standalone_profile",{profile:"R-main",target_platform:"android_cmfa"});
    assert.equal(expAndroid.coreValidation,"passed",JSON.stringify(expAndroid));
    assert.equal(expAndroid.containsSecretsInResponse,false);
    assert.equal(expAndroid.exportedFile,null);
    assert.equal(expAndroid.stats.strippedProcessRuleCount,2,JSON.stringify(expAndroid.stats)); // ToDesk.exe & BaiduNetdisk.exe stripped; com.ss.android.ugc.aweme preserved!
    assert.ok(expAndroid.redactedPreviewYaml.includes("com.ss.android.ugc.aweme"));
    assert.ok(!expAndroid.redactedPreviewYaml.includes("ToDesk.exe"));
    assert.ok(!expAndroid.redactedPreviewYaml.includes("BaiduNetdisk.exe"));
    // Verify ZERO secrets/entry-domains leaked into preview
    for (const secretStr of ["11111111-aaaa-bbbb-cccc-999999999999","trojan-secret-pass-777","airport-entry-secret.example.net","sni-secret.example.net","/super-secret-ws-path","ws-host-secret.example.net","ctrl-super-secret-999"]) {
      assert.ok(!expAndroid.redactedPreviewYaml.includes(secretStr),`Secret leaked into preview: ${secretStr}`);
    }

    // 2. Compile for ios_stash, openwrt_openclash, and mihomo_generic — all pass real mihomo -t!
    const expIos=await tool(f.v,"export_standalone_profile",{profile:"R-main",target_platform:"ios_stash"});
    assert.equal(expIos.coreValidation,"passed",JSON.stringify(expIos));
    assert.equal(expIos.stats.strippedProcessRuleCount,3); // all 3 PROCESS-NAME rules stripped on iOS
    assert.ok(!expIos.redactedPreviewYaml.includes("\ntun:"));

    const expOpenwrt=await tool(f.v,"export_standalone_profile",{profile:"R-main",target_platform:"openwrt_openclash"});
    assert.equal(expOpenwrt.coreValidation,"passed",JSON.stringify(expOpenwrt));
    assert.equal(expOpenwrt.stats.strippedProcessRuleCount,3);
    assert.ok(expOpenwrt.redactedPreviewYaml.includes("allow-lan: true"));
    assert.ok(expOpenwrt.redactedPreviewYaml.includes("find-process-mode: off"));

    const expGeneric=await tool(f.v,"export_standalone_profile",{profile:"R-main",target_platform:"mihomo_generic"});
    assert.equal(expGeneric.coreValidation,"passed",JSON.stringify(expGeneric));
    assert.equal(expGeneric.stats.strippedProcessRuleCount,0);

    // 3. Guarded sandboxed export write (requires confirm & rejects traversal)
    const noConfirmErr=await callTool("export_standalone_profile",{profile:"R-main",target_platform:"android_cmfa",write_to_exports:true,export_filename:"phone.yaml"},f.v);
    assert.equal(noConfirmErr.isError,true);
    assert.match(noConfirmErr.content[0].text,/CONFIRMATION_REQUIRED/);

    const travErr=await callTool("export_standalone_profile",{profile:"R-main",target_platform:"android_cmfa",write_to_exports:true,export_filename:"../escape.yaml",confirm:"approve export"},f.v);
    assert.equal(travErr.isError,true);
    assert.match(travErr.content[0].text,/INVALID_EXPORT_FILENAME/);

    const expWritten=await tool(f.v,"export_standalone_profile",{profile:"R-main",target_platform:"android_cmfa",write_to_exports:true,export_filename:"android-ready.yaml",confirm:"approve android export"});
    assert.equal(expWritten.exportedFile.written,true);
    assert.equal(expWritten.exportedFile.relativePath,"agent-exports/android-ready.yaml");
    assert.equal(expWritten.exportedFile.redacted,false);
    const diskBytes=await readFile(path.join(f.root,"agent-exports","android-ready.yaml"),"utf8");
    assert.ok(diskBytes.includes("airport-entry-secret.example.net"));
    assert.ok(!diskBytes.includes("ctrl-super-secret-999"));

    // 4. Semantic backup diff: apply Tx1 (bundle: group + rules + DNS) then Tx2 (rule hoist)
    const pv1=await tool(f.v,"preview_change",{
      profile:"R-main",
      label:"tx1-bundle",
      changes:[
        {companion:"groups",action:"upsert_group",group_spec:{name:"US-Auto",type:"fallback",proxies:["🇺🇸US-Node-01"]}},
        {companion:"rules",action:"prepend_rules",rules:["DOMAIN-SUFFIX,chatgpt.com,US-Auto","DOMAIN-SUFFIX,claude.ai,US-Auto"]},
        {companion:"merge",action:"configure_dns",dns:{ipv6:false}},
      ],
    });
    assert.equal(pv1.valid,true,JSON.stringify(pv1));
    const ap1=await tool(f.v,"apply_change",{profile:"R-main",preview_id:pv1.preview_id,confirm_preview:pv1.confirm_preview});
    assert.equal(ap1.ok,true);

    const diff1=await tool(f.v,"diff_backup_versions",{backup_id:pv1.preview_id});
    assert.equal(diff1.compareMode,"transaction_delta");
    assert.equal(diff1.identical,false);
    assert.equal(diff1.rollbackReadiness.isRollbackEligible,true,JSON.stringify(diff1.rollbackReadiness));
    const grpTarget=diff1.targets.find(t=>t.role==="groups");
    const ruleTarget=diff1.targets.find(t=>t.role==="rules");
    const mergeTarget=diff1.targets.find(t=>t.role==="merge");
    assert.equal(grpTarget.groups.addedGroups[0].name,"US-Auto");
    assert.equal(ruleTarget.rules.prepend.totalAdded,2);
    assert.ok(mergeTarget.settingsChanged.some(s=>s.path==="dns.ipv6"&&s.before===true&&s.after===false),JSON.stringify(mergeTarget.settingsChanged));

    // Apply Tx2: prepend a new rule to the top (shifting existing rules' indices)
    const pv2=await tool(f.v,"preview_change",{
      profile:"R-main",
      label:"tx2-hoist",
      action:"prepend_rules",
      rules:["DOMAIN-SUFFIX,tiktok.com,US-Auto"],
    });
    assert.equal(pv2.valid,true,JSON.stringify(pv2));
    await tool(f.v,"apply_change",{profile:"R-main",preview_id:pv2.preview_id,confirm_preview:pv2.confirm_preview});

    const diff2=await tool(f.v,"diff_backup_versions",{backup_id:pv2.preview_id});
    assert.equal(diff2.targets[0].rules.prepend.added[0],"DOMAIN-SUFFIX,tiktok.com,US-Auto");
    assert.ok(diff2.targets[0].rules.prepend.reordered.some(r=>r.rule==="DOMAIN-SUFFIX,chatgpt.com,US-Auto"&&r.delta===1),JSON.stringify(diff2.targets[0].rules.prepend));

    // Cross-backup diff (Tx1 vs Tx2)
    const diffCross=await tool(f.v,"diff_backup_versions",{backup_id:pv1.preview_id,other_backup_id:pv2.preview_id});
    assert.equal(diffCross.compareMode,"backup_vs_backup");
    assert.ok(diffCross.targets.some(t=>t.role==="rules"&&t.rules.prepend.added.includes("DOMAIN-SUFFIX,tiktok.com,US-Auto")));

    // Simulate external manual edit on R-rules.yaml -> applied_vs_current detects drift!
    const curRules=await readFile(path.join(f.root,"profiles","R-rules.yaml"),"utf8");
    await writeFile(path.join(f.root,"profiles","R-rules.yaml"),curRules.replace("prepend:\n","prepend:\n  - 'DOMAIN,manual-drift.test,DIRECT'\n"));
    const diffDrift=await tool(f.v,"diff_backup_versions",{backup_id:pv2.preview_id,compare_mode:"applied_vs_current"});
    assert.equal(diffDrift.rollbackReadiness.isRollbackEligible,false);
    assert.ok(diffDrift.rollbackReadiness.driftedTargets.includes("R-rules"));
    assert.ok(diffDrift.targets[0].rules.prepend.added.includes("DOMAIN,manual-drift.test,DIRECT"));
  } finally {
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.5.0: audit_dev_toolchain_proxy (Docker/WSL2 fake-ip-filter gaps, Git SSH:22 mismatch & sniffer collision, IPv6 Happy Eyeballs AAAA blackhole, AI API HK block & CN mirror proxy burn) + dev_toolchain_friendly recipe with real mihomo -t",async()=>{
  const f=await fixture();
  let devSrv;
  try {
    await writeFile(path.join(f.root,"profiles.yaml"),`current: R-dev
items:
  - uid: R-dev
    type: remote
    name: DevSub
    file: R-dev.yaml
    url: https://sub.example.invalid/token/dev-sub-secret
    option:
      rules: R-dev-rules
      groups: R-dev-groups
      merge: R-dev-merge
  - uid: R-dev-rules
    type: rules
    file: R-dev-rules.yaml
  - uid: R-dev-groups
    type: groups
    file: R-dev-groups.yaml
  - uid: R-dev-merge
    type: merge
    file: R-dev-merge.yaml
`);
    await writeFile(path.join(f.root,"profiles","R-dev.yaml"),`mode: rule
mixed-port: 18999
ipv6: false
sniffer:
  enable: true
  sniff:
    TLS:
      ports: [22, 443]
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-filter:
    - '+.custom-corp.local'
  nameserver:
    - https://doh.pub/dns-query
  nameserver-policy:
    '+.provider-entry.example.net': 223.5.5.5
proxies:
  - { name: "🇭🇰香港01", type: vless, server: provider-entry.example.net, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, client-fingerprint: chrome }
  - { name: "🇺🇸美国01", type: vless, server: 198.51.100.90, port: 443, uuid: 11111111-2222-3333-4444-555555555556, tls: true, client-fingerprint: chrome }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇭🇰香港01", "🇺🇸美国01", DIRECT] }
  - { name: US-Fallback, type: fallback, proxies: ["🇺🇸美国01"] }
rules:
  - 'AND,((DST-PORT,22),(DOMAIN-SUFFIX,github.com)),DIRECT'
  - 'MATCH,Proxy'
`);
    await writeFile(path.join(f.root,"profiles","R-dev-rules.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","R-dev-groups.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","R-dev-merge.yaml"),"{}\n");

    devSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18999,tun:{enable:true,"strict-route":true}}));
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"🇭🇰香港01",all:["🇭🇰香港01","🇺🇸美国01"]},
        "US-Fallback":{name:"US-Fallback",type:"Fallback",now:"🇺🇸美国01",all:["🇺🇸美国01"]},
      }}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"AND",payload:"((DST-PORT,22),(DOMAIN-SUFFIX,github.com))",proxy:"DIRECT",extra:{disabled:false}},
        {index:1,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
      ]}));
      if(u.pathname==="/dns/query"){
        if(u.searchParams.get("type")==="AAAA") return res.end(JSON.stringify({Status:0,Answer:[{name:"github.com.",type:28,TTL:60,data:"2606:4700::1"}]}));
        return res.end(JSON.stringify({Status:0,Answer:[]}));
      }
      if(u.pathname==="/connections") return res.end(JSON.stringify({connections:[
        {id:"c-dev-1",upload:1200,download:2400,chains:["Proxy","🇭🇰香港01"],metadata:{process:"node.exe",host:"host.docker.internal",destinationPort:"5432"}},
      ]}));
      res.end("{}");
    });
    await new Promise(r=>devSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${devSrv.address().port}`;

    const audit=await tool(f.v,"audit_dev_toolchain_proxy",{profile:"R-dev"});
    assert.equal(audit.devToolchainHealthy,false,JSON.stringify(audit));
    const codes=audit.vectors.map(v=>v.code);
    for(const expected of [
      "PRIVATE_LOOPBACK_OR_CONTAINER_SUBNET_EXPOSED",
      "DEV_PROCESS_LOCAL_TRAFFIC_CAPTURED",
      "AI_CODING_API_BLOCKED_OR_DIRECT",
      "IPV6_HAPPY_EYEBALLS_BLACKHOLE_RISK",
      "DEV_FAKE_IP_FILTER_GAPS",
      "GIT_SSH_PORT_22_MISMATCH_OR_SNIFF_RISK",
      "DOMESTIC_DEV_MIRROR_BURNING_PROXY",
    ]){
      assert.ok(codes.includes(expected),`Missing expected vector ${expected} in ${JSON.stringify(codes)}`);
    }
    assert.equal(audit.suggestedPreviewArgs.recipe,"dev_toolchain_friendly");
    assert.equal(audit.suggestedPreviewArgs.recipe_spec.target_group,"US-Fallback");

    // Feed suggestedPreviewArgs into preview_change -> real verge-mihomo -t validation -> apply!
    const pv=await tool(f.v,"preview_change",audit.suggestedPreviewArgs);
    assert.equal(pv.valid,true,JSON.stringify(pv));
    const ap=await tool(f.v,"apply_change",{profile:"R-dev",preview_id:pv.preview_id,confirm_preview:pv.confirm_preview});
    assert.equal(ap.ok,true);

    // Verify existing custom fake-ip-filter & provider DNS were preserved alongside new dev filters and ipv6:false!
    const mergeDisk=await readFile(path.join(f.root,"profiles","R-dev-merge.yaml"),"utf8");
    assert.ok(mergeDisk.includes("+.custom-corp.local"),mergeDisk);
    assert.ok(mergeDisk.includes("host.docker.internal"),mergeDisk);
    assert.ok(mergeDisk.includes("+.provider-entry.example.net"),mergeDisk);
    assert.ok(mergeDisk.includes("ipv6: false"),mergeDisk);

    const rulesDisk=await readFile(path.join(f.root,"profiles","R-dev-rules.yaml"),"utf8");
    assert.ok(rulesDisk.includes("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve"),rulesDisk);
    assert.ok(rulesDisk.includes("DOMAIN-SUFFIX,registry.npmmirror.com,DIRECT"),rulesDisk);
    assert.ok(rulesDisk.includes("AND,((NETWORK,TCP),(DST-PORT,22),(DOMAIN-SUFFIX,github.com)),US-Fallback"),rulesDisk);
    assert.ok(rulesDisk.includes("DOMAIN-SUFFIX,api.openai.com,US-Fallback"),rulesDisk);
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(devSrv) await new Promise(r=>devSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.6.0: audit_meta_copilot_access + meta_copilot_unlock recipe (Meta AI 4-layer AS32934/QUIC/WhatsApp-offload + dual Direct/Chain residential ISP zero-secret mounting + M365 Copilot .microsoft/Teams/Graph + Windows Update DIRECT + brand-TLD drain_domains) with real mihomo -t",async()=>{
  const f=await fixture();
  let mcSrv;
  const deletedConns=[];
  try {
    // Write ASN.mmdb fixture recognizing 57.0.0.0/8 as AS32934 (Facebook, Inc.) and 198.0.0.0/8 as AS206092 (GTHost datacenter)
    await writeFile(
      path.join(f.root,"ASN.mmdb"),
      makeIpv4MmdbFixture(
        "GeoLite2-ASN",
        57,
        mmdbMap([["autonomous_system_number",mmdbUint32(32934)],["autonomous_system_organization",mmdbStr("Facebook, Inc.")]]),
      ),
    );
    await writeFile(path.join(f.root,"profiles.yaml"),`current: R-mc
items:
  - uid: R-mc
    type: remote
    name: ChinaSub
    file: R-mc.yaml
    url: https://sub.example.invalid/token/mc-sub-secret
    option:
      rules: R-mc-rules
      groups: R-mc-groups
      proxies: R-mc-proxies
      merge: R-mc-merge
  - uid: R-mc-rules
    type: rules
    file: R-mc-rules.yaml
  - uid: R-mc-groups
    type: groups
    file: R-mc-groups.yaml
  - uid: R-mc-proxies
    type: proxies
    file: R-mc-proxies.yaml
  - uid: R-mc-merge
    type: merge
    file: R-mc-merge.yaml
`);
    // Simulate typical Chinese subscription traps:
    // 1. meta.ai hits category-ai -> US01 (GTHost crowded #1 node), while pure-IP 57.144.220.154 falls into MATCH -> Proxy (HK!) and QUIC UDP:443 is unblocked;
    // 2. copilot.cloud.microsoft hits US-Fallback, while teams.microsoft.com & graph.microsoft.com hit subscription's DOMAIN-SUFFIX,microsoft.com,DIRECT!
    await writeFile(path.join(f.root,"profiles","R-mc.yaml"),`mode: rule
mixed-port: 18996
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter:
    - '*.lan'
  nameserver:
    - https://doh.pub/dns-query
  nameserver-policy:
    '+.provider-entry.example.invalid': 223.5.5.5
proxies:
  - { name: "🇭🇰香港01", type: vless, server: provider-entry.example.invalid, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, client-fingerprint: chrome }
  - { name: "🇺🇸美国01-GTHost", type: vless, server: 198.51.100.11, port: 443, uuid: 11111111-2222-3333-4444-555555555556, tls: true, client-fingerprint: chrome }
  - { name: "🇹🇼台湾03(home)", type: vless, server: 198.51.100.12, port: 443, uuid: 11111111-2222-3333-4444-555555555557, tls: true, client-fingerprint: chrome }
  - { name: "🇨🇦加拿大01", type: vless, server: 198.51.100.13, port: 443, uuid: 11111111-2222-3333-4444-555555555558, tls: true, client-fingerprint: chrome }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇭🇰香港01", "🇺🇸美国01-GTHost", "🇹🇼台湾03(home)", "🇨🇦加拿大01", DIRECT] }
  - { name: US-Fallback, type: fallback, proxies: ["🇺🇸美国01-GTHost"] }
rules:
  - 'DOMAIN-SUFFIX,meta.ai,US-Fallback'
  - 'DOMAIN-SUFFIX,cloud.microsoft,US-Fallback'
  - 'DOMAIN-SUFFIX,microsoft.com,DIRECT'
  - 'MATCH,Proxy'
`);
    await writeFile(path.join(f.root,"profiles","R-mc-rules.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","R-mc-groups.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","R-mc-proxies.yaml"),"prepend: []\nappend: []\ndelete: []\n");
    await writeFile(path.join(f.root,"profiles","R-mc-merge.yaml"),"{}\n");

    mcSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      if(req.method==="DELETE"&&u.pathname.startsWith("/connections/")){
        deletedConns.push(decodeURIComponent(u.pathname.slice("/connections/".length)));
        res.writeHead(204);
        return res.end();
      }
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18996}));
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"🇭🇰香港01",all:["🇭🇰香港01","🇺🇸美国01-GTHost","🇹🇼台湾03(home)","🇨🇦加拿大01"]},
        "US-Fallback":{name:"US-Fallback",type:"Fallback",now:"🇺🇸美国01-GTHost",all:["🇺🇸美国01-GTHost"]},
      }}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"DomainSuffix",payload:"meta.ai",proxy:"US-Fallback",extra:{disabled:false}},
        {index:1,type:"DomainSuffix",payload:"cloud.microsoft",proxy:"US-Fallback",extra:{disabled:false}},
        {index:2,type:"DomainSuffix",payload:"microsoft.com",proxy:"DIRECT",extra:{disabled:false}},
        {index:3,type:"Match",payload:"",proxy:"Proxy",extra:{disabled:false}},
      ]}));
      if(u.pathname==="/connections") return res.end(JSON.stringify({connections:[
        {id:"conn-ms-brand",chains:["DIRECT"],metadata:{host:"copilot.cloud.microsoft"}},
        {id:"conn-ms-teams",chains:["DIRECT"],metadata:{host:"teams.microsoft.com"}},
        {id:"conn-unrelated",chains:["Proxy"],metadata:{host:"www.youtube.com"}},
      ]}));
      res.end("{}");
    });
    await new Promise(r=>mcSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${mcSrv.address().port}`;

    // 1. Audit detects all real-world Meta AI & Microsoft Copilot traps + 12-service matrix detects them too!
    const [mcAudit,mat12]=await Promise.all([
      tool(f.v,"audit_meta_copilot_access",{profile:"R-mc"}),
      tool(f.v,"audit_service_matrix",{profile:"R-mc"}),
    ]);
    assert.equal(mcAudit.allHealthy,false,JSON.stringify(mcAudit));
    assert.equal(mcAudit.metaAiReady,false);
    assert.equal(mcAudit.copilotReady,false);
    const vCodes=mcAudit.vectors.map(x=>x.code);
    for(const exp of [
      "META_AI_GEO_BLOCKED_OR_DIRECT", // imagine.meta.com / facebook.com falling into HK Proxy!
      "META_AI_PURE_IP_DOH_BYPASS_UNPROTECTED", // 57.144.220.154 falling into Match -> HK!
      "META_MVFST_QUIC_NOT_SUPPRESSED",
      "COPILOT_MICROSOFT_DIRECT_OR_GEO_BLOCKED", // teams.microsoft.com & graph.microsoft.com hitting microsoft.com,DIRECT!
      "WINDOWS_UPDATE_BURNING_PROXY_QUOTA", // windowsupdate.com falling into Match -> Proxy!
    ]){
      assert.ok(vCodes.includes(exp),`Expected ${exp} in ${JSON.stringify(vCodes)}`);
    }
    assert.ok(mcAudit.metaAi.availableOpenRegionResidentialNodes.includes("🇹🇼台湾03(home)"));
    assert.ok(mcAudit.metaAi.availableColdOpenRegionNodes.includes("🇨🇦加拿大01"));
    assert.equal(mat12.summary.totalEvaluated,12);
    assert.equal(mat12.matrix.find(r=>r.id==="microsoft_copilot").status,"region_blocked");

    // 2. Preview meta_copilot_unlock with dual Direct+Chain residential ISP proxy — passes real verge-mihomo -t & leaks ZERO credentials!
    const pv=await tool(f.v,"preview_change",{
      profile:"R-mc",
      recipe:"meta_copilot_unlock",
      recipe_spec:{
        us_group:"US-Fallback",
        isolate_meta_ai_group:true,
        meta_ai_group:"Meta-AI",
        residential_isp_proxy:"isp-gw.example.invalid:51080:synthUserSecret77:synthPassSecret88",
      },
    });
    assert.equal(pv.valid,true,JSON.stringify(pv));
    const serializedPv=JSON.stringify(pv);
    assert.ok(!serializedPv.includes("synthUserSecret77"),"Username leaked in preview diff!");
    assert.ok(!serializedPv.includes("synthPassSecret88"),"Password leaked in preview diff!");

    const ap=await tool(f.v,"apply_change",{profile:"R-mc",preview_id:pv.preview_id,confirm_preview:pv.confirm_preview});
    assert.equal(ap.ok,true);

    // Verify generated companions: Direct+Chain SOCKS5/HTTP, Meta-AI priority order, IP-ASN 32934, WhatsApp offload, Windows Update DIRECT above microsoft.com, and ISP gateway fake-ip-filter!
    const proxiesDisk=await readFile(path.join(f.root,"profiles","R-mc-proxies.yaml"),"utf8");
    assert.ok(proxiesDisk.includes("US-ISP-Direct-SOCKS5")&&proxiesDisk.includes("US-ISP-Chain-SOCKS5"),proxiesDisk);
    const groupsDisk=await readFile(path.join(f.root,"profiles","R-mc-groups.yaml"),"utf8");
    assert.ok(groupsDisk.includes("Meta-AI")&&groupsDisk.includes("🇹🇼台湾03(home)")&&groupsDisk.includes("🇨🇦加拿大01"),groupsDisk);
    const rulesDisk=await readFile(path.join(f.root,"profiles","R-mc-rules.yaml"),"utf8");
    assert.ok(rulesDisk.indexOf("DOMAIN-SUFFIX,windowsupdate.com,DIRECT")<rulesDisk.indexOf("DOMAIN-SUFFIX,microsoft.com,US-Fallback"),rulesDisk);
    assert.ok(rulesDisk.indexOf("DOMAIN-SUFFIX,whatsapp.com,US-Fallback")<rulesDisk.indexOf("IP-ASN,32934,Meta-AI,no-resolve"),rulesDisk);
    assert.ok(rulesDisk.includes("DOMAIN-SUFFIX,microsoft,US-Fallback"),rulesDisk);
    const mergeDisk=await readFile(path.join(f.root,"profiles","R-mc-merge.yaml"),"utf8");
    assert.ok(mergeDisk.includes("+.example.invalid")&&mergeDisk.includes("+.provider-entry.example.invalid"),mergeDisk);

    // 3. Verify brand-TLD 'microsoft' works in drain_domains while generic TLD 'com' is still rejected!
    const badTld=await callTool("inspect_connections",{drain_domains:["com"],confirm:"reject generic com"},f.v);
    assert.equal(badTld.isError,true);
    const okDrain=await tool(f.v,"inspect_connections",{drain_domains:["microsoft","microsoft.com"],confirm:"drain stale copilot sockets"});
    assert.equal(okDrain.closedCount,2,JSON.stringify(okDrain));
    assert.deepEqual(deletedConns.sort(),["conn-ms-brand","conn-ms-teams"]);
    // Also verify static CDN fbcdn.net was hoisted onto US-Fallback above Meta-AI!
    assert.ok(rulesDisk.indexOf("DOMAIN-SUFFIX,fbcdn.net,US-Fallback")<rulesDisk.indexOf("IP-ASN,32934,Meta-AI,no-resolve"),rulesDisk);
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(mcSrv) await new Promise(r=>mcSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.7.0: audit_ruleset_supply_chain (non-HTTPS source, HTML error-page corrupted cache, orphaned provider, undeclared RULE-SET & >=50% duplicate overlap), CLI --audit-json zero-PII 0-100 health gate, and META_STATIC_CDN_CHOKING_RESIDENTIAL_ISP detection",async()=>{
  const f=await fixture();
  let scSrv;
  try {
    await mkdir(path.join(f.root,"ruleset"),{recursive:true});
    await writeFile(path.join(f.root,"ruleset","html-corrupt.yaml"),"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>\n");
    await writeFile(path.join(f.root,"ruleset","ai-set-a.yaml"),"payload:\n  - '+.openai.com'\n  - '+.chatgpt.com'\n  - '+.claude.ai'\n  - '+.meta.ai'\n  - '+.llama.com'\n  - '+.gemini.google.com'\n");
    await writeFile(path.join(f.root,"ruleset","ai-set-b.yaml"),"payload:\n  - '+.openai.com'\n  - '+.chatgpt.com'\n  - '+.claude.ai'\n  - '+.meta.ai'\n  - '+.llama.com'\n");
    await writeFile(path.join(f.root,"ruleset","untracked-leftover.txt"),"+.old-orphan.example.test\n");

    await writeFile(path.join(f.root,"profiles","L-main.yaml"),`mode: rule
mixed-port: 18994
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver:
    - https://doh.pub/dns-query
  fallback:
    - https://1.1.1.1/dns-query#US-Fallback
rule-providers:
  insecure-http:
    type: http
    behavior: domain
    format: yaml
    url: http://insecure.example.invalid/rules.yaml
    path: ./ruleset/insecure-http.yaml
    interval: 86400
  html-corrupt:
    type: http
    behavior: domain
    format: yaml
    url: https://cdn.example.invalid/corrupt.yaml
    path: ./ruleset/html-corrupt.yaml
    interval: 86400
  ai-set-a:
    type: http
    behavior: domain
    format: yaml
    url: https://cdn.example.invalid/a.yaml
    path: ./ruleset/ai-set-a.yaml
    interval: 86400
  ai-set-b:
    type: http
    behavior: domain
    format: yaml
    url: https://cdn.example.invalid/b.yaml
    path: ./ruleset/ai-set-b.yaml
    interval: 86400
  unused-orphan:
    type: http
    behavior: domain
    format: yaml
    url: https://cdn.example.invalid/orphan.yaml
    path: ./ruleset/ai-set-b.yaml
    interval: 86400
proxies:
  - { name: "US-ISP-Direct-SOCKS5", type: socks5, server: 198.51.100.55, port: 1080 }
  - { name: "🇺🇸美国01", type: vless, server: 198.51.100.56, port: 443, uuid: 11111111-2222-3333-4444-555555555556, tls: true, client-fingerprint: chrome }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇺🇸美国01", DIRECT] }
  - { name: US-Fallback, type: fallback, proxies: ["🇺🇸美国01"] }
  - { name: Meta-AI, type: select, proxies: ["US-ISP-Direct-SOCKS5", "US-Fallback"] }
rules:
  - 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'
  - 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve'
  - 'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve'
  - 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve'
  - 'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve'
  - 'IP-CIDR6,::1/128,DIRECT,no-resolve'
  - 'IP-CIDR6,fc00::/7,DIRECT,no-resolve'
  - 'IP-CIDR6,fe80::/10,DIRECT,no-resolve'
  - 'AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,meta.ai)),REJECT'
  - 'DOMAIN-SUFFIX,meta.ai,Meta-AI'
  - 'DOMAIN-SUFFIX,facebook.com,Meta-AI'
  - 'DOMAIN-SUFFIX,instagram.com,Meta-AI'
  - 'DOMAIN-SUFFIX,fbcdn.net,Meta-AI'
  - 'IP-CIDR,57.144.0.0/14,Meta-AI,no-resolve'
  - 'RULE-SET,insecure-http,US-Fallback'
  - 'RULE-SET,html-corrupt,US-Fallback'
  - 'RULE-SET,ai-set-a,US-Fallback'
  - 'RULE-SET,ai-set-b,US-Fallback'
  - 'RULE-SET,ghost-undeclared,US-Fallback'
  - 'MATCH,US-Fallback'
`);

    // 1. Verify audit_ruleset_supply_chain catches every supply-chain fault + overlap + untracked file!
    const sc=await tool(f.v,"audit_ruleset_supply_chain",{});
    assert.equal(sc.supplyChainHealthy,false,JSON.stringify(sc));
    const scCodes=sc.vectors.map(x=>x.code);
    for(const expected of [
      "NON_HTTPS_OR_UNSAFE_RULESET_SOURCE",
      "EMPTY_OR_CORRUPTED_RULESET_PAYLOAD",
      "ORPHANED_RULE_PROVIDER",
      "UNDECLARED_RULESET_REFERENCED",
      "REDUNDANT_OVERLAPPING_RULESETS",
    ]){
      assert.ok(scCodes.includes(expected),`Missing ${expected} in ${JSON.stringify(scCodes)}`);
    }
    assert.equal(sc.summary.untrackedDiskCacheFilesCount,1);
    assert.equal(sc.untrackedCacheFiles[0].relativePath,"ruleset/untracked-leftover.txt");

    // 2. Verify META_STATIC_CDN_CHOKING_RESIDENTIAL_ISP is caught when fbcdn.net shares custom SOCKS5 residential node!
    const mc=await tool(f.v,"audit_meta_copilot_access",{});
    assert.equal(mc.metaAi.staticCdnAccelerated,false);
    assert.ok(mc.vectors.some(v=>v.code==="META_STATIC_CDN_CHOKING_RESIDENTIAL_ISP"),JSON.stringify(mc.vectors));

    // 3. Verify CLI --audit-json headless health gate outputs pure valid JSON, 0..100 score, and zero PII/UID/secrets!
    scSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/version") return res.end(JSON.stringify({version:"v1.19.35",meta:true}));
      if(u.pathname==="/configs") return res.end(JSON.stringify({mode:"rule",ipv6:false,"mixed-port":18994,tun:{enable:true,"strict-route":true}}));
      if(u.pathname==="/proxies") return res.end(JSON.stringify({proxies:{
        Proxy:{name:"Proxy",type:"Selector",now:"🇺🇸美国01",all:["🇺🇸美国01"]},
        "US-Fallback":{name:"US-Fallback",type:"Fallback",now:"🇺🇸美国01",all:["🇺🇸美国01"]},
        "Meta-AI":{name:"Meta-AI",type:"Selector",now:"US-ISP-Direct-SOCKS5",all:["US-ISP-Direct-SOCKS5","US-Fallback"]},
      }}));
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"Match",payload:"",proxy:"US-Fallback",extra:{disabled:false}},
      ]}));
      res.end("{}");
    });
    await new Promise(r=>scSrv.listen(0,"127.0.0.1",r));
    const runAuditCli=(extraArgs)=>new Promise((res,rej)=>{
      const p=spawn(process.execPath,[path.join(repo,"dist/cli.js"),"--audit-json",...extraArgs],{
        env:{...process.env,CLASH_VERGE_DIR:f.root,CLASH_VERGE_CONTROLLER:`127.0.0.1:${scSrv.address().port}`,CLASH_VERGE_SECRET:"cli-secret-token-xyz"},
      });
      let out="",err="";
      p.stdout.on("data",d=>out+=d.toString("utf8"));
      p.stderr.on("data",d=>err+=d.toString("utf8"));
      p.on("exit",code=>res({code,out,err}));
      p.on("error",rej);
    });
    const cliRes=await runAuditCli(["--min-score","95"]);
    const parsedAudit=JSON.parse(cliRes.out);
    assert.equal(parsedAudit.version,"2.8.0");
    assert.equal(typeof parsedAudit.healthScore,"number");
    assert.ok(parsedAudit.healthScore<95,JSON.stringify(parsedAudit));
    assert.equal(parsedAudit.passedGate,false);
    assert.equal(cliRes.code,1); // fails gate cleanly when healthScore < min-score 95!
    assert.ok(parsedAudit.modules.ruleEfficiency?.available);
    assert.ok(!cliRes.out.includes("cli-secret-token-xyz"));
    assert.ok(!cliRes.out.includes("L-main"));
    assert.ok(!cliRes.out.includes(f.root));
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(scSrv) await new Promise(r=>scSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
test("v2.8.0: audit_rule_efficiency detects companion target-conflict shadowing, safe redundant companion rules, CIDR & domain-suffix subsumption, buried hot rules, and generates valid remove_rules compaction preview with real mihomo -t",async()=>{
  const f=await fixture();
  let effSrv;
  try {
    // Companion prepend has:
    // 1. Broad DOMAIN-SUFFIX,microsoft.com,Proxy ABOVE narrower DOMAIN-SUFFIX,update.microsoft.com,DIRECT (HIGH-SEVERITY CONFLICT!)
    // 2. Broad DOMAIN-SUFFIX,openai.com,Proxy ABOVE redundant same-target DOMAIN,api.openai.com,Proxy (SAFE COMPACTABLE!)
    // 3. Broad IP-CIDR,10.0.0.0/8,DIRECT,no-resolve ABOVE redundant same-target IP-CIDR,10.20.0.0/16,DIRECT,no-resolve (SAFE COMPACTABLE!)
    await writeFile(path.join(f.root,"profiles","M-rules.yaml"),`prepend:
  - 'DOMAIN-SUFFIX,microsoft.com,Proxy'
  - 'DOMAIN-SUFFIX,update.microsoft.com,DIRECT'
  - 'DOMAIN-SUFFIX,openai.com,Proxy'
  - 'DOMAIN,api.openai.com,Proxy'
  - 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve'
  - 'IP-CIDR,10.20.0.0/16,DIRECT,no-resolve'
append: []
delete: []
`);

    effSrv=http.createServer((req,res)=>{
      const u=new URL(req.url,"http://localhost");
      res.writeHead(200,{"content-type":"application/json"});
      if(u.pathname==="/rules") return res.end(JSON.stringify({rules:[
        {index:0,type:"DomainSuffix",payload:"microsoft.com",proxy:"Proxy",extra:{hitCount:12,disabled:false}},
        {index:1,type:"DomainSuffix",payload:"update.microsoft.com",proxy:"DIRECT",extra:{hitCount:0,disabled:false}},
        {index:2,type:"DomainSuffix",payload:"openai.com",proxy:"Proxy",extra:{hitCount:40,disabled:false}},
        {index:3,type:"Domain",payload:"api.openai.com",proxy:"Proxy",extra:{hitCount:0,disabled:false}},
        {index:4,type:"IPCIDR",payload:"10.0.0.0/8",proxy:"DIRECT",extra:{hitCount:5,noResolve:true,disabled:false}},
        {index:5,type:"IPCIDR",payload:"10.20.0.0/16",proxy:"DIRECT",extra:{hitCount:0,noResolve:true,disabled:false}},
        {index:350,type:"DomainSuffix",payload:"youtube.com",proxy:"Proxy",extra:{hitCount:280,disabled:false}},
        {index:351,type:"Match",payload:"",proxy:"DIRECT",extra:{hitCount:10,disabled:false}},
      ]}));
      res.end("{}");
    });
    await new Promise(r=>effSrv.listen(0,"127.0.0.1",r));
    process.env.CLASH_VERGE_CONTROLLER=`127.0.0.1:${effSrv.address().port}`;

    const eff=await tool(f.v,"audit_rule_efficiency",{deep_index_threshold:300,min_hot_hits:20});
    assert.equal(eff.efficiencyHealthy,false,JSON.stringify(eff));
    assert.equal(eff.liveTelemetryAvailable,true);
    const vCodes=eff.vectors.map(v=>v.code);
    assert.ok(vCodes.includes("COMPANION_RULE_SHADOWED_CONFLICT"),JSON.stringify(vCodes));
    assert.ok(vCodes.includes("COMPANION_REDUNDANT_RULES_COMPACTABLE"),JSON.stringify(vCodes));
    assert.ok(vCodes.includes("HOT_RULES_BURIED_DEEP"),JSON.stringify(vCodes));

    // Verify conflict was NOT added to auto-delete list, while the 2 safe redundant rules WERE!
    assert.equal(eff.summary.companionConflictCount,1);
    assert.equal(eff.companionConflicts[0].payload,"update.microsoft.com");
    assert.equal(eff.summary.companionCompactableCount,2);
    assert.ok(eff.companionCompactableRules.includes("DOMAIN,api.openai.com,Proxy"));
    assert.ok(eff.companionCompactableRules.includes("IP-CIDR,10.20.0.0/16,DIRECT,no-resolve"));
    assert.ok(!eff.companionCompactableRules.some(r=>r.includes("update.microsoft.com")));
    assert.equal(eff.deepHotRules[0].payload,"youtube.com");

    // Feed suggestedPreviewArgs into preview_change -> real verge-mihomo -t validation -> apply!
    const pv=await tool(f.v,"preview_change",eff.suggestedPreviewArgs);
    assert.equal(pv.valid,true,JSON.stringify(pv));
    const ap=await tool(f.v,"apply_change",{preview_id:pv.preview_id,confirm_preview:pv.confirm_preview});
    assert.equal(ap.ok,true);
    const compacted=await readFile(path.join(f.root,"profiles","M-rules.yaml"),"utf8");
    assert.ok(!compacted.includes("api.openai.com")&&!compacted.includes("10.20.0.0/16"),compacted);
    assert.ok(compacted.includes("update.microsoft.com"),compacted);
  } finally {
    delete process.env.CLASH_VERGE_CONTROLLER;
    if(effSrv) await new Promise(r=>effSrv.close(r));
    await rm(f.root,{recursive:true,force:true});
  }
});
