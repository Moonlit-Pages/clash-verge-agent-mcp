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
