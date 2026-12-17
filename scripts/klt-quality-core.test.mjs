import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {extractInlineScriptBlocks,findSourceFindings,readTrackedFile} from "./klt-quality-core.mjs";

test("extracts ordinary and mixed-case inline scripts",()=>{
  const blocks=extractInlineScriptBlocks("<script>const first=1;</script><SCRIPT>const second=2;</ScRiPt>");
  assert.equal(blocks.length,2);assert.match(blocks[0].code,/first/);assert.match(blocks[1].code,/second/);
});
test("recognises end tags with whitespace and ignored attributes",()=>{
  const blocks=extractInlineScriptBlocks("<script>const value=1;</script\t\n ignored attribute>");
  assert.equal(blocks.length,1);assert.match(blocks[0].code,/value/);
});
test("does not treat script-like names as closing tags",()=>{
  const blocks=extractInlineScriptBlocks("<script>const note='</scriptx>';const good=1;</script>");
  assert.equal(blocks.length,1);assert.match(blocks[0].code,/good/);
});
test("ignores external, module and JSON blocks",()=>{
  const html='<script src="/app.js"></script><script type="module">import x from "./x.js";</script><script type="application/json">{"ok":true}</script><script>const inline=true;</script>';
  const blocks=extractInlineScriptBlocks(html);assert.equal(blocks.length,1);assert.match(blocks[0].code,/inline/);
});
test("reports selected risky patterns and line numbers",()=>{
  const findings=findSourceFindings("const x=1;\nnode.innerHTML=input;");
  assert.equal(findings.length,1);assert.equal(findings[0].id,"DOM-XSS");assert.equal(findings[0].line,2);
});
test("reads a file using one descriptor and enforces path and size boundaries",()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),"klt-quality-"));
  try{
    fs.writeFileSync(path.join(root,"sample.js"),"const ok=true;");
    assert.equal(readTrackedFile(root,"sample.js"),"const ok=true;");
    assert.equal(readTrackedFile(root,"sample.js",2),null);
    assert.throws(()=>readTrackedFile(root,"../outside.js"),/escaped/);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
