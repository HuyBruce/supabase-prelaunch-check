# supabase-prelaunch-check

Three checks to run before you launch an app built on Supabase, especially one made with Lovable, Bolt, v0 or Cursor:

1. **scan**: is there a secret key or a localhost URL inside the JavaScript your visitors download?
2. **probe**: which tables can someone with no account read through your live API?
3. **sql**: which tables have RLS off, which policies let everything through, which buckets are public?

Most Supabase scanners read your code or your migrations, which tells you what you meant to configure. This one looks at what is actually live: the files you shipped, what your API answers, and the policies sitting in the database right now. They drift apart more than you'd think, especially when tables and policies get edited by hand in the Dashboard or by an AI builder. Running a static scanner and this one together covers both sides.

No dependencies, Node 18+. Nothing is sent anywhere except the read-only requests `probe` makes to your own Supabase project. Secret values are never printed.

## Run it

```bash
git clone https://github.com/HuyBruce/supabase-prelaunch-check
cd your-app
npm run build
node ../supabase-prelaunch-check/bin/cli.mjs scan
```

### 1. scan

Point it at your build folder (it looks for `dist`, `build`, `out`, `.next/static` or `.output/public` by itself):

```
$ supabase-prelaunch-check scan dist/client
Scanned 31 files in dist/client

FAIL Build points to local Supabase (port 54321)  (assets/session-DYzyOLiB.js:5)
INFO Supabase publishable key  (assets/session-DYzyOLiB.js:5)

1 problem(s) must be fixed before launch.
```

That output is a real run on a local build of one of my own apps: it was built against local Supabase, so it must not be deployed.

It fails on Supabase `sb_secret_` and `service_role` keys, Postgres URLs with a password, private keys, Stripe live secret keys, OpenAI/Anthropic, AWS and GitHub keys, `.env` files inside the build, and a `localhost:54321` Supabase URL. It warns on Google API keys and shipped source maps. The anon/publishable key is expected in a frontend, so it is only listed as INFO.

Exit code is 1 when something fails, so you can add it to CI before deploy.

### 2. probe

Uses only the public key that is already in your frontend. The tool refuses a secret key.

```
$ supabase-prelaunch-check probe --url https://<ref>.supabase.co --key <anon or publishable key> --tables profiles,user_sync_state
Probing https://<ref>.supabase.co as an anonymous visitor (GET, limit=1)

OK   profiles: returns no rows to anonymous visitors (RLS blocks it, or the table is empty)
OK   user_sync_state: returns no rows to anonymous visitors (RLS blocks it, or the table is empty)
```

Without `--tables` it tries to list tables from the API schema; newer projects hide it, then pass the names yourself. A WARN means a visitor with no account got a row back. That is fine for products or blog posts and a leak for anything personal.

What it does not do: test writes, or what one signed-in user can see of another user's data. Those need a test account and are out of scope for a read-only tool.

### 3. sql

```bash
supabase-prelaunch-check sql
```

Prints a read-only query. Paste it into Supabase Dashboard > SQL Editor and run it. Every row is something to look at:

| level | what it means |
|---|---|
| FAIL | table in `public` with RLS off |
| FAIL | INSERT/UPDATE/DELETE policy that is just `true` |
| REVIEW | SELECT policy that is just `true` (fine for public content only) |
| REVIEW | public storage bucket |
| REVIEW | `SECURITY DEFINER` function that `anon` can call |
| REVIEW | view in `public` without `security_invoker` (it skips RLS) |
| INFO | RLS on but no policy, so the app can't read the table |

The query is tested against a real Postgres in `test/sql.test.mjs`.

## Tests

```bash
npm install
npm test
```

## Limits

This is a checklist, not a security audit or a penetration test. A clean result means these specific problems were not found.

## Author

Huy Bruce. If you'd rather have someone run these checks and fix what they find, I do that on Fiverr: [Supabase RLS, exposed keys and auth redirects before launch](https://www.fiverr.com/huybruce/set-up-supabase-rls-auth-and-pre-launch-checks-for-your-lovable-or-bolt-app).

MIT license.
