import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scanBuild } from "../src/scan.mjs";
import { checkPublicKey, probe } from "../src/probe.mjs";

// Fake keys are assembled at runtime so no secret-looking string sits in the repo.
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const fakeJwt = (role) => `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role, iss: "supabase-demo" })}.${"s".repeat(24)}`;
const fakeSecret = () => ["sb", "secret", "x".repeat(24)].join("_");
const fakePublishable = () => ["sb", "publishable", "y".repeat(24)].join("_");

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "cli.mjs");

function makeBuild(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "spc-"));
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}

test("scan flags a service_role key and an sb_secret_ key, never the anon key", () => {
  const dir = makeBuild({
    "assets/index.js": `const a="${fakeJwt("anon")}";\nconst b="${fakeJwt("service_role")}";\nconst c="${fakeSecret()}";`,
  });
  const { findings } = scanBuild(dir);
  const fails = findings.filter((f) => f.level === "fail").map((f) => f.kind);
  assert.deepEqual(fails.sort(), ["Supabase secret key (sb_secret_)", "Supabase service_role key"]);
  assert.ok(findings.some((f) => f.level === "info" && f.kind === "Supabase anon key"));
  assert.ok(findings.every((f) => f.where.startsWith("assets/index.js:")));
});

test("scan flags local Supabase URL, env files and source maps", () => {
  const dir = makeBuild({
    "index.html": "<script>fetch('http://127.0.0.1:54321/rest/v1/')</script>",
    ".env": "X=1",
    "assets/app.js.map": "{}",
  });
  const kinds = scanBuild(dir).findings.map((f) => `${f.level}:${f.kind}`);
  assert.ok(kinds.includes("fail:Build points to local Supabase (port 54321)"));
  assert.ok(kinds.includes("fail:Env file shipped inside the build"));
  assert.ok(kinds.some((k) => k.startsWith("warn:Source maps shipped (1 .map files)")));
});

test("clean build has no failures and CLI exits 0; leaking build exits 1", () => {
  const clean = makeBuild({ "assets/index.js": `const k="${fakePublishable()}";` });
  assert.equal(scanBuild(clean).findings.filter((f) => f.level === "fail").length, 0);
  execFileSync(process.execPath, [CLI, "scan", clean]);

  const leaking = makeBuild({ "assets/index.js": `const k="${fakeSecret()}";` });
  let out = "";
  assert.throws(() => {
    try {
      execFileSync(process.execPath, [CLI, "scan", leaking], { encoding: "utf8" });
    } catch (e) {
      out = e.stdout;
      throw e;
    }
  }, (e) => e.status === 1);
  assert.ok(!out.includes(fakeSecret()), "secret value must never be printed");
});

test("probe refuses secret keys and accepts public ones", () => {
  assert.match(checkPublicKey(fakeSecret()), /SECRET key/);
  assert.match(checkPublicKey(fakeJwt("service_role")), /SECRET key/);
  assert.equal(checkPublicKey(fakeJwt("anon")), null);
  assert.equal(checkPublicKey(fakePublishable()), null);
});

test("probe classifies table responses and only sends GET with limit=1", async () => {
  const calls = [];
  const json = (status, body) => ({ ok: status < 300, status, json: async () => body });
  const fetchImpl = async (url, init) => {
    calls.push({ url, method: init?.method ?? "GET" });
    if (url.endsWith("/rest/v1/")) return json(200, { paths: { "/": {}, "/profiles": {}, "/orders": {}, "/posts": {}, "/rpc/x": {} } });
    if (url.includes("/profiles?")) return json(200, [{ id: 1 }]);
    if (url.includes("/orders?")) return json(200, []);
    if (url.includes("/posts?")) return json(401, { code: "42501" });
    return json(500, {});
  };
  const { results } = await probe({ url: "https://abc.supabase.co", key: fakeJwt("anon"), fetchImpl });
  const byTable = Object.fromEntries(results.map((r) => [r.table, r.level]));
  assert.deepEqual(byTable, { profiles: "warn", orders: "ok", posts: "ok" });
  assert.ok(calls.every((c) => c.method === "GET"));
  assert.ok(calls.filter((c) => !c.url.endsWith("/rest/v1/")).every((c) => c.url.endsWith("limit=1")));
});

test("probe asks for --tables when the API schema is hidden", async () => {
  const fetchImpl = async () => ({ ok: false, status: 401, json: async () => ({}) });
  const { results, notes } = await probe({ url: "https://abc.supabase.co", key: fakePublishable(), fetchImpl });
  assert.equal(results.length, 0);
  assert.match(notes[0], /--tables/);
});
