-- supabase-prelaunch-check: read-only checks. Paste into Supabase Dashboard > SQL Editor and run.
-- It only reads system catalogs. Every row it returns is something to look at before launch.

with
rls_off as (
  select 'FAIL' as level, 'RLS is OFF: anyone with your anon key can read and write this table' as issue,
         n.nspname || '.' || c.relname as object
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r', 'p') and n.nspname = 'public' and not c.relrowsecurity
),
always_true as (
  select case when p.cmd = 'SELECT' then 'REVIEW' else 'FAIL' end as level,
         'Policy is always true (' || p.cmd || ' for ' || array_to_string(p.roles, ',') || '): it filters nothing' as issue,
         p.schemaname || '.' || p.tablename || ' / ' || p.policyname as object
  from pg_policies p
  where p.schemaname in ('public', 'storage')
    and (p.roles && array['public', 'anon', 'authenticated']::name[])
    and (coalesce(trim(p.qual), '') = 'true' or coalesce(trim(p.with_check), '') = 'true')
),
no_policy as (
  select 'INFO' as level, 'RLS is on but there is no policy: the app cannot read this table at all' as issue,
         n.nspname || '.' || c.relname as object
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r', 'p') and n.nspname = 'public' and c.relrowsecurity
    and not exists (select 1 from pg_policies p where p.schemaname = n.nspname and p.tablename = c.relname)
),
public_buckets as (
  select 'REVIEW' as level, 'Public storage bucket: every file is downloadable by URL without login' as issue,
         'storage.buckets / ' || b.id as object
  from storage.buckets b
  where b.public
),
definer_funcs as (
  select 'REVIEW' as level, 'SECURITY DEFINER function callable by anon: it runs with owner rights and skips RLS' as issue,
         n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' as object
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef and has_function_privilege('anon', p.oid, 'EXECUTE')
),
definer_views as (
  select 'REVIEW' as level, 'View without security_invoker: it reads tables with owner rights and skips RLS' as issue,
         n.nspname || '.' || c.relname as object
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where c.relkind = 'v' and n.nspname = 'public'
    and not coalesce(c.reloptions::text[] && array['security_invoker=true', 'security_invoker=on'], false)
),
all_issues as (
  select * from rls_off
  union all select * from always_true
  union all select * from public_buckets
  union all select * from definer_funcs
  union all select * from definer_views
  union all select * from no_policy
)
select level, issue, object
from all_issues
order by case level when 'FAIL' then 0 when 'REVIEW' then 1 else 2 end, object;
