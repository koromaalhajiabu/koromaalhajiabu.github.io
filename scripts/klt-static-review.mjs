#!/usr/bin/env node
import vm from "node:vm";
import {pathToFileURL} from "node:url";
import {extractInlineScriptBlocks,findSourceFindings,getTrackedSourceFiles,readTrackedFile} from "./klt-quality-core.mjs";
export {extractInlineScriptBlocks,findSourceFindings,getTrackedSourceFiles,readTrackedFile};
export function runStaticReview(root=process.cwd()){
  const files=getTrackedSourceFiles(),findings=[];let syntaxChecks=0,unreadable=0;
  for(const file of files){
    let content;
    try{content=readTrackedFile(root,file);}catch{unreadable++;console.warn("Skipped unsafe or unreadable tracked path: "+file);continue;}
    if(content===null)continue;
    for(const finding of findSourceFindings(content))findings.push({file,...finding});
    if(file.toLowerCase().endsWith(".html")){
      for(const block of extractInlineScriptBlocks(content)){new vm.Script(block.code,{filename:file+":"+block.start});syntaxChecks++;}
    }
  }
  console.log("KLT static review completed. Tracked source files inspected: "+files.length+". Inline JavaScript syntax checks: "+syntaxChecks+". Unsafe/unreadable paths skipped: "+unreadable+".");
  for(const finding of findings)console.warn("::warning file="+finding.file+",line="+finding.line+"::"+finding.severity.toUpperCase()+" "+finding.id+": "+finding.label+". "+finding.detail);
  return {files:files.length,syntaxChecks,unreadable,findings};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)runStaticReview();
