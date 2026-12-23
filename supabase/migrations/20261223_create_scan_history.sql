create table if not exists public.scan_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  domain text not null,
  score integer not null check (score between 0 and 100),
  verdict text not null,
  created_at timestamptz not null default now()
);

create index if not exists scan_history_user_created_idx
  on public.scan_history (user_id, created_at desc);

alter table public.scan_history enable row level security;

revoke all on public.scan_history from anon;
grant select, insert on public.scan_history to authenticated;

drop policy if exists "Users can read their own scan history" on public.scan_history;
create policy "Users can read their own scan history"
  on public.scan_history
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "Users can insert their own scan history" on public.scan_history;
create policy "Users can insert their own scan history"
  on public.scan_history
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);
