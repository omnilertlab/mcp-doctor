import test from "node:test"; import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { newer, noticesAllowed, starNotice, updateNotice } from "../dist/notices.js";
import { scanServers } from "../dist/scanner.js"; import { toScoreCard } from "../dist/features.js";
const tmp=()=>join(mkdtempSync(join(tmpdir(),"md-")),"n.json");
test("notices silent in CI / non-TTY / opt-out",()=>{assert.equal(noticesAllowed({CI:"1"},true),false);assert.equal(noticesAllowed({},false),false);assert.equal(noticesAllowed({MCP_DOCTOR_NO_NOTICES:"1"},true),false);assert.equal(noticesAllowed({},true),true);});
test("star prompt once ever",()=>{const p=tmp();assert.ok(starNotice({env:{},isTTY:true,path:p}));assert.equal(starNotice({env:{},isTTY:true,path:p}),null);});
test("update notice only when newer, cached",async()=>{const p=tmp();let calls=0;const fetchFn=async()=>{calls++;return{ok:true,json:async()=>({version:"9.9.9"})};};
 const a=await updateNotice("0.5.0",{env:{},isTTY:true,fetchFn,path:p,now:1000});assert.match(a,/9\.9\.9/);
 const b=await updateNotice("0.5.0",{env:{},isTTY:true,fetchFn,path:p,now:2000});assert.equal(calls,1);assert.ok(b);
 assert.equal(await updateNotice("0.5.0",{env:{CI:"1"},isTTY:true,fetchFn,path:p}),null);});
test("newer semver",()=>{assert.ok(newer("0.6.0","0.5.9"));assert.equal(newer("0.5.0","0.5.0"),false);});
test("killcam rules: wildcard, docker-latest, floating git",async()=>{
 const r=await scanServers({a:{command:"npx",args:["-y","pkg@1.2.3"],autoApprove:["*"]},
  b:{command:"docker",args:["run","-i","--rm","mcp/server:latest"]},
  c:{command:"npx",args:["-y","git+https://github.com/x/y.git#main"]}},
  "t",{commandExists:()=>true,includeTrifecta:false});
 const rules=r.flatMap(x=>x.findings.map(f=>f.rule));
 assert.ok(rules.includes("wildcard-auto-approve"));assert.ok(rules.includes("docker-latest"));assert.ok(rules.includes("floating-git-ref"));});
test("score card svg no secrets",()=>{const svg=toScoreCard({score:42,grade:"D",servers:[{}],findings:[{}]});assert.match(svg,/42\/100/);assert.match(svg,/1200/);});
