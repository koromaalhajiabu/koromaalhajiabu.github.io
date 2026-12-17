import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const SECRET_PATTERNS = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bgsk_[A-Za-z0-9]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsb_secret_[A-Za-z0-9_-]{20,}\b/
];
const RULES = [
  {id:"DOM-XSS",severity:"high",label:"Potential unsafe HTML sink",pattern:/\.\s*(?:innerHTML|outerHTML)\s*=/g,advice:"Check whether untrusted data reaches this sink; prefer textContent or a vetted sanitizer."},
  {id:"HTML-INSERT",severity:"high",label:"HTML string insertion",pattern:/\.insertAdjacentHTML\s*\(/g,advice:"Avoid concatenating untrusted values into HTML."},
  {id:"DYNAMIC-CODE",severity:"high",label:"Dynamic code execution",pattern:/\beval\s*\(|\bnew\s+Function\s*\(/g,advice:"Replace dynamic execution with explicit code paths."},
  {id:"DOC-WRITE",severity:"medium",label:"document.write usage",pattern:/\bdocument\.write\s*\(/g,advice:"Prefer safe DOM APIs."},
  {id:"WEAK-RANDOM",severity:"medium",label:"Non-cryptographic randomness",pattern:/\bMath\.random\s*\(/g,advice:"Do not use Math.random for security-sensitive tokens or codes."},
  {id:"WILDCARD-MESSAGE",severity:"medium",label:"Wildcard postMessage target",pattern:/\.postMessage\s*\([^;\n]*,\s*["']\*["']/g,advice:"Use an explicit trusted target origin."},
  {id:"STRING-TIMER",severity:"high",label:"String-based timer execution",pattern:/\b(?:setTimeout|setInterval)\s*\(\s*["']/g,advice:"Pass a function rather than executable strings."},
  {id:"HTTP-LITERAL",severity:"medium",label:"HTTP URL literal",pattern:/http:\/\/[A-Za-z0-9.-]+/g,advice:"Check whether HTTPS is available."}
];
function isTagSpace(ch){return ch===" "||ch==="\t"||ch==="\n"||ch==="\r"||ch==="\f";}
function findTagEnd(source,start){
  let quote="";
  for(let i=start;i<source.length;i++){
    const ch=source[i];
    if(quote){if(ch===quote)quote="";}
    else if(ch==='"'||ch==="'")quote=ch;
    else if(ch===">")return i;
  }
  return -1;
}
function readAttributes(raw){
  const names=new Set();let i=0;
  while(i<raw.length){
    while(i<raw.length&&(isTagSpace(raw[i])||raw[i]==="/"))i++;
    const start=i;
    while(i<raw.length&&!isTagSpace(raw[i])&&raw[i]!=="="&&raw[i]!=="/"&&raw[i]!==">")i++;
    if(start===i){i++;continue;}
    names.add(raw.slice(start,i).toLowerCase());
    while(i<raw.length&&isTagSpace(raw[i]))i++;
    if(raw[i]!=="=")continue;
    i++;while(i<raw.length&&isTagSpace(raw[i]))i++;
    const quote=raw[i]==='"'||raw[i]==="'"?raw[i++]:"";
    if(quote){while(i<raw.length&&raw[i]!==quote)i++;if(raw[i]===quote)i++;}
    else{while(i<raw.length&&!isTagSpace(raw[i])&&raw[i]!==">")i++;}
  }
  return names;
}
export function extractInlineScriptBlocks(markup){
  const lower=markup.toLowerCase(),blocks=[];let cursor=0;
  while(cursor<markup.length){
    const start=lower.indexOf("<script",cursor);if(start<0)break;
    const boundary=lower[start+7];
    if(boundary&&!isTagSpace(boundary)&&boundary!==">"&&boundary!=="/"){cursor=start+7;continue;}
    const openEnd=findTagEnd(markup,start+7);if(openEnd<0)break;
    const attrsText=markup.slice(start+7,openEnd),attrs=readAttributes(attrsText);
    let search=openEnd+1,closeEnd=-1;
    while(search<markup.length){
      const candidate=lower.indexOf("</script",search);if(candidate<0)break;
      const next=lower[candidate+8];
      if(next&&next!==">"&&next!=="/"&&!isTagSpace(next)){search=candidate+8;continue;}
      closeEnd=markup.indexOf(">",candidate+8);if(closeEnd<0)closeEnd=markup.length;
      const code=markup.slice(openEnd+1,candidate);
      const moduleType=/\btype\s*=\s*["']module["']/i.test(attrsText);
      const jsonType=/\btype\s*=\s*["']application\/(?:ld\+)?json["']/i.test(attrsText);
      if(!attrs.has("src")&&!moduleType&&!jsonType&&code.trim())blocks.push({code,start,end:closeEnd+1});
      break;
    }
    cursor=closeEnd>=0?closeEnd+1:markup.length;
  }
  return blocks;
}
export function findSourceFindings(content){
  const findings=[];
  for(const rule of RULES){
    rule.pattern.lastIndex=0;let match;
    while((match=rule.pattern.exec(content))!==null){
      findings.push({id:rule.id,severity:rule.severity,label:rule.label,line:content.slice(0,match.index).split("\n").length,detail:rule.advice});
      if(findings.length>=100)return findings;
    }
  }
  if(SECRET_PATTERNS.some(pattern=>pattern.test(content)))findings.unshift({id:"POSSIBLE-SECRET",severity:"high",label:"Possible credential in source",line:1,detail:"Remove the credential from source control and rotate it if it was real."});
  return findings;
}
export function getTrackedSourceFiles(){
  return execFileSync("git",["ls-files","-z"],{encoding:"utf8"}).split("\0").filter(Boolean)
    .filter(file=>/\.(?:html|js|mjs|cjs|ts|tsx|jsx|css|json|yml|yaml|py|go|php|java|cs|rb|rs)$/i.test(file))
    .filter(file=>!/(?:^|\/)(?:node_modules|vendor|dist|build|coverage|\.git)(?:\/|$)/i.test(file));
}
export function readTrackedFile(root,relativePath,maxBytes=700000){
  const absolute=path.resolve(root,relativePath),rootPath=path.resolve(root)+path.sep;
  if(!absolute.startsWith(rootPath))throw new Error("Tracked path escaped the repository root.");
  let fd;
  try{
    fd=fs.openSync(absolute,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
    const stat=fs.fstatSync(fd);
    if(!stat.isFile()||stat.size>maxBytes)return null;
    return fs.readFileSync(fd,"utf8");
  }finally{if(fd!==undefined)fs.closeSync(fd);}
}
