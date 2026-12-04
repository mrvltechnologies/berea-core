-- Synthetic fixture for Berea Core. Not taken from any real application.
create table public.notes (
  id bigint generated always as identity primary key,
  owner_id uuid not null,
  body text not null
);

alter table public.notes enable row level security;

create policy notes_insert_own on public.notes
  for insert to authenticated
  with check (owner_id = auth.uid());

create policy notes_select_own on public.notes
  for select to authenticated
  using (owner_id = auth.uid());

create function public.purge_notes() returns void
  language sql security definer
  set search_path = ''
  as $$ delete from public.notes $$;

revoke execute on function public.purge_notes() from public, anon, authenticated;

create table public.audit_log (id bigint primary key, entry text);
alter table public.audit_log enable row level security;
create policy audit_log_select_own on public.audit_log
  for select to authenticated
  using (false);
