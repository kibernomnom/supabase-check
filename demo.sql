-- Deliberately vulnerable demo. Use a throwaway Supabase project with fake data only.
create table public.customers (id bigint generated always as identity primary key, email text);
grant select on public.customers to anon;
alter table public.customers disable row level security;
insert into public.customers (email) values ('alice@example.com'), ('bob@example.com');
