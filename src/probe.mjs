// Ask your live Supabase API what an anonymous visitor can read, using only the public key
// that is already in your frontend. Read-only: it sends GET requests with limit=1 and never
// prints row contents.
import { jwtRole } from "./patterns.mjs";

export function checkPublicKey(key) {
  if (!key) return "Missing key. Pass the anon or publishable key from your frontend.";
  if (key.startsWith("sb_secret_") || jwtRole(key) === "service_role") {
    return "That is a SECRET key. This tool only needs the public anon/publishable key. Do not paste secret keys anywhere, and rotate this one if it was ever in your frontend.";
  }
  if (!key.startsWith("sb_publishable_") && jwtRole(key) !== "anon") {
    return "This does not look like a Supabase anon or publishable key.";
  }
  return null;
}

export function normalizeUrl(url) {
  const u = new URL(url);
  if (u.protocol !== "https:" && u.hostname !== "localhost" && u.hostname !== "127.0.0.1") {
    throw new Error("Use the https:// URL of your Supabase project.");
  }
  return u.origin;
}

function headersFor(key) {
  const h = { apikey: key, Accept: "application/json" };
  if (key.startsWith("eyJ")) h.Authorization = `Bearer ${key}`;
  return h;
}

export async function listExposedTables(origin, key, fetchImpl = fetch) {
  const res = await fetchImpl(`${origin}/rest/v1/`, { headers: { ...headersFor(key), Accept: "application/openapi+json" } });
  if (!res.ok) return null;
  const spec = await res.json().catch(() => null);
  if (!spec?.paths) return null;
  return Object.keys(spec.paths)
    .filter((p) => p !== "/" && !p.startsWith("/rpc/"))
    .map((p) => p.slice(1));
}

export async function probeTable(origin, key, table, fetchImpl = fetch) {
  const url = `${origin}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`;
  const res = await fetchImpl(url, { headers: headersFor(key) });
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  if (res.ok && Array.isArray(body) && body.length > 0) {
    return { table, level: "warn", result: "anonymous visitors can READ rows. Fine for public content (products, posts), a leak for user data." };
  }
  if (res.ok && Array.isArray(body)) {
    return { table, level: "ok", result: "returns no rows to anonymous visitors (RLS blocks it, or the table is empty)" };
  }
  if (res.status === 401 || res.status === 403) {
    return { table, level: "ok", result: `blocked for anonymous visitors (HTTP ${res.status})` };
  }
  if (res.status === 404) {
    return { table, level: "ok", result: "not exposed through the API" };
  }
  return { table, level: "warn", result: `unexpected response HTTP ${res.status}${body?.code ? ` (${body.code})` : ""}` };
}

export async function probe({ url, key, tables, fetchImpl = fetch }) {
  const origin = normalizeUrl(url);
  let list = tables?.length ? tables : await listExposedTables(origin, key, fetchImpl);
  const notes = [];
  if (!list) {
    notes.push("Could not list tables from the API schema (newer projects hide it). Pass them with --tables a,b,c.");
    list = [];
  }
  const results = [];
  for (const t of list) results.push(await probeTable(origin, key, t, fetchImpl));
  return { origin, results, notes };
}
