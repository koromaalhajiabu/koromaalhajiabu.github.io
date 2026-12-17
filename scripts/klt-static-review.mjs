#!/usr/bin/env node
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import vm from "node:vm";

const tracked = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
const sourceFiles = tracked.filter(file => /\.(?:html|js|mjs|cjs|ts|tsx)$/i.test(file) && !/(?:^|\/)(?:node_modules|dist|build|coverage)(?:\/|$)/i.test(file));
const warnings = [];
let syntaxChecks = 0;
const secretPatterns = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bgsk_[A-Za-z0-9]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsb_secret_[A-Za-z0-9_-]{20,}\b/
];

for (const file of sourceFiles) {
  let fd;
  let source;
  try {
    fd = fs.openSync(file, "r");
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > 700000) {
      fs.closeSync(fd);
      continue;
    }
    source = fs.readFileSync(fd, "utf8");
    fs.closeSync(fd);
  } catch {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    continue;
  }
  const content = source;
  if (secretPatterns.some(pattern => pattern.test(content))) {
    warnings.push(file + ": possible hard-coded credential pattern; inspect manually.");
  }
  if (file === "security-repair.html") {
    const blocks = [...content.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)];
    for (const block of blocks) {
      const attrs = block[1] || "";
      const code = block[2] || "";
      if (!code.trim() || /\bsrc\s*=/.test(attrs) || /application\/(?:ld\+)?json/i.test(attrs) || /\btype\s*=\s*["']module["']/i.test(attrs)) continue;
      new vm.Script(code, { filename: file });
      syntaxChecks++;
    }
  }
}
console.log("KLT static review completed. Tracked source files inspected: " + sourceFiles.length + ". Inline JavaScript syntax checks: " + syntaxChecks + ".");
if (warnings.length) {
  console.warn("Potential credential patterns require manual review:");
  for (const warning of warnings) console.warn("- " + warning);
}
