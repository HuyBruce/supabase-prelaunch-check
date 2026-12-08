#!/usr/bin/env node
// supabase-prelaunch-check: three quick checks before you launch a Supabase app.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { findBuildDir, scanBuild, DEFAULT_DIRS } from "../src/scan.mjs";
import { checkPublicKey, probe } from "../src/probe.mjs";

const HELP = `supabase-prelaunch-check

Usage:
  supabase-prelaunch-check scan [build-dir]
      Scan your built frontend for secret keys, a local Supabase URL, env files and source maps.
      Default dir: the first of ${DEFAULT_DIRS.join(", ")}. Run your build first.

  supabase-prelaunch-check probe --url https://<ref>.supabase.co --key <anon or publishable key> [--tables a,b]
      Ask your live API which tables an anonymous visitor can read. Read-only, limit=1,
      never prints row contents. Only accepts the public key. Also reads SUPABASE_URL and SUPABASE_ANON_KEY.

  supabase-prelaunch-check sql
      Print read-only SQL to paste into Supabase SQL Editor: tables with RLS off, policies that are
      always true, public buckets, SECURITY DEFINER functions and views that skip RLS.

Exit code 1 when a check fails, so you can put it in CI.`;

const LABEL = { fail: "FAIL", warn: "WARN", info: "INFO", ok: "OK  " };

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=");
      out[k] = v ?? (argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[++i] : true);
    } else out._.push(a);
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];

  if (!cmd || args.help || cmd === "help") {
    console.log(HELP);
    return 0;
  }

  if (cmd === "sql") {
    const sqlPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "checks.sql");
    console.log(fs.readFileSync(sqlPath, "utf8"));
    return 0;
  }

  if (cmd === "scan") {
    const dir = args._[1] ? path.resolve(args._[1]) : findBuildDir(process.cwd());
    if (!dir || !fs.existsSync(dir)) {
      console.error(`No build folder found. Run your build first, or pass the folder: scan ./dist`);
      return 2;
    }
    const { filesScanned, findings } = scanBuild(dir);
    console.log(`Scanned ${filesScanned} files in ${dir}\n`);
    const order = { fail: 0, warn: 1, info: 2 };
    findings.sort((a, b) => order[a.level] - order[b.level]);
    for (const f of findings) console.log(`${LABEL[f.level]} ${f.kind}  (${f.where})`);
    const fails = findings.filter((f) => f.level === "fail").length;
    const warns = findings.filter((f) => f.level === "warn").length;
    console.log(
      fails
        ? `\n${fails} problem(s) must be fixed before launch.${
            findings.some((f) => f.level === "fail" && /key|token|password|Env file/i.test(f.kind))
              ? " A secret that was ever in a deployed build is public: rotate it, removing it is not enough."
              : ""
          }`
        : `\nNo secrets or local URLs found in the build.${warns ? ` ${warns} warning(s) to look at.` : ""}`,
    );
    return fails ? 1 : 0;
  }

  if (cmd === "probe") {
    const url = args.url ?? process.env.SUPABASE_URL;
    const key = args.key ?? process.env.SUPABASE_ANON_KEY;
    if (!url) {
      console.error("Pass --url https://<ref>.supabase.co (or set SUPABASE_URL).");
      return 2;
    }
    const keyProblem = checkPublicKey(key);
    if (keyProblem) {
      console.error(keyProblem);
      return 2;
    }
    const tables = typeof args.tables === "string" ? args.tables.split(",").map((t) => t.trim()).filter(Boolean) : undefined;
    const { origin, results, notes } = await probe({ url, key, tables });
    console.log(`Probing ${origin} as an anonymous visitor (GET, limit=1)\n`);
    for (const n of notes) console.log(`NOTE ${n}`);
    for (const r of results) console.log(`${LABEL[r.level]} ${r.table}: ${r.result}`);
    const readable = results.filter((r) => r.level === "warn").length;
    if (results.length === 0) {
      console.log("\nNo tables were probed.");
      return 2;
    }
    console.log(
      readable
        ? `\n${readable} table(s) answer anonymous reads. Check each one is meant to be public. This probe does not test writes or signed-in users; run "sql" for policies.`
        : `\nNo table returned rows to an anonymous visitor. This probe does not test writes or signed-in users; run "sql" for policies.`,
    );
    return 0;
  }

  console.error(`Unknown command "${cmd}".\n\n${HELP}`);
  return 2;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    console.error(err?.message ?? err);
    process.exitCode = 2;
  },
);
