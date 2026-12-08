// What counts as a leak in a frontend build. Values are never printed, only the kind and where.

export function jwtRole(token) {
  try {
    const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
    return typeof payload.role === "string" ? payload.role : undefined;
  } catch {
    return undefined;
  }
}

// level: fail = must not ship, warn = look at it, info = expected in a frontend
export const PATTERNS = [
  { kind: "Supabase secret key (sb_secret_)", level: "fail", re: /sb_secret_[A-Za-z0-9_-]{10,}/g },
  {
    kind: "Supabase service_role key",
    level: "fail",
    re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    when: (m) => jwtRole(m) === "service_role",
  },
  { kind: "Postgres connection string with password", level: "fail", re: /postgres(?:ql)?:\/\/[^:\s/@"'`]+:[^@\s"'`]{4,}@[^\s"'`]+/g },
  { kind: "Private key block", level: "fail", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { kind: "Stripe secret key", level: "fail", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g },
  { kind: "OpenAI / Anthropic API key", level: "fail", re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { kind: "AWS access key", level: "fail", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: "GitHub token", level: "fail", re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g },
  { kind: "Build points to local Supabase (port 54321)", level: "fail", re: /(?:localhost|127\.0\.0\.1):54321/g },
  { kind: "Google API key (fine only if restricted)", level: "warn", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: "Supabase publishable key", level: "info", re: /sb_publishable_[A-Za-z0-9_-]{10,}/g },
  {
    kind: "Supabase anon key",
    level: "info",
    re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    when: (m) => jwtRole(m) === "anon",
  },
];

export function findLeaks(text) {
  const hits = [];
  for (const p of PATTERNS) {
    for (const m of text.matchAll(p.re)) {
      if (p.when && !p.when(m[0])) continue;
      hits.push({ kind: p.kind, level: p.level, index: m.index ?? 0 });
    }
  }
  return hits;
}

export function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}
