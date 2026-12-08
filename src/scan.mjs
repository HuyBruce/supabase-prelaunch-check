// Scan a built frontend (what your visitors download) for secrets and wrong config.
import fs from "node:fs";
import path from "node:path";
import { findLeaks, lineOf } from "./patterns.mjs";

export const DEFAULT_DIRS = ["dist", "build", "out", ".next/static", ".output/public"];
const TEXT_EXT = /\.(m?js|cjs|html?|json|css|txt|webmanifest|map|svg|xml)$/i;
const MAX_BYTES = 10 * 1024 * 1024;

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => {
    if (d.name === "node_modules") return [];
    const p = path.join(dir, d.name);
    return d.isDirectory() ? walk(p) : [p];
  });
}

export function findBuildDir(cwd) {
  return DEFAULT_DIRS.map((d) => path.join(cwd, d)).find((d) => fs.existsSync(d) && fs.statSync(d).isDirectory());
}

export function scanBuild(dir) {
  const findings = [];
  const files = walk(dir);
  let scanned = 0;
  let maps = 0;

  for (const file of files) {
    const rel = path.relative(dir, file).split(path.sep).join("/");
    const base = path.basename(file);
    if (/^\.env(\..*)?$/.test(base)) {
      findings.push({ level: "fail", kind: "Env file shipped inside the build", where: rel });
      continue;
    }
    if (!TEXT_EXT.test(base) || fs.statSync(file).size > MAX_BYTES) continue;
    if (base.endsWith(".map")) maps++;
    scanned++;
    const text = fs.readFileSync(file, "utf8");
    for (const hit of findLeaks(text)) {
      findings.push({ level: hit.level, kind: hit.kind, where: `${rel}:${lineOf(text, hit.index)}` });
    }
  }

  if (maps > 0) {
    findings.push({
      level: "warn",
      kind: `Source maps shipped (${maps} .map files): anyone can read your original source`,
      where: dir,
    });
  }
  return { dir, filesScanned: scanned, findings };
}
