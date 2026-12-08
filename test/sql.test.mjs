// Runs checks.sql against a real Postgres (PGlite) set up like a small Supabase project.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PGlite } from "@electric-sql/pglite";

const SQL = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "checks.sql"), "utf8");

test("checks.sql finds each problem and stays quiet on a correct table", async () => {
  const db = new PGlite();
  await db.exec(`
    create role anon; create role authenticated;
    create schema storage;
    create table storage.buckets (id text primary key, public boolean not null default false);
    insert into storage.buckets values ('avatars', true), ('invoices', false);

    -- correct: RLS on, owner-only policy
    create table public.notes (id int, user_id uuid);
    alter table public.notes enable row level security;
    create policy own_notes on public.notes for select to authenticated using (user_id = gen_random_uuid());

    -- RLS off
    create table public.profiles (id int);

    -- RLS on but policies always true
    create table public.orders (id int);
    alter table public.orders enable row level security;
    create policy read_all on public.orders for select to anon using (true);
    create policy write_all on public.orders for insert to authenticated with check (true);

    -- RLS on, no policy
    create table public.audit (id int);
    alter table public.audit enable row level security;

    -- definer function callable by anon, and a view that bypasses RLS
    create function public.admin_stats() returns int language sql security definer as 'select 1';
    grant execute on function public.admin_stats() to anon;
    create view public.order_view as select * from public.orders;
    create view public.safe_view with (security_invoker = true) as select * from public.notes;
  `);

  const { rows } = await db.query(SQL);
  const got = rows.map((r) => `${r.level} ${r.object}`).sort();
  assert.deepEqual(got, [
    "FAIL public.orders / write_all",
    "FAIL public.profiles",
    "INFO public.audit",
    "REVIEW public.admin_stats()",
    "REVIEW public.order_view",
    "REVIEW public.orders / read_all",
    "REVIEW storage.buckets / avatars",
  ]);
  await db.close();
});
