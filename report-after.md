# Security check: http://localhost:8000

## Project https://YOUR_PROJECT_REF.supabase.co
Tables checked: 1

| Table | Rows readable without login |
|---|---|
| customers | 2 |

If this data is not meant to be public, enable RLS and add per-user policies:
```sql
alter table public.customers enable row level security;
```
