-- Synthetic fixture for Berea Core. Not taken from any real application.
create table public.notes (
  id bigint generated always as identity primary key,
  owner_id uuid not null,
  body text not null
);

alter table public.notes enable row level security;

-- Defect: anyone may insert any row.
create policy notes_insert_any on public.notes
  for insert to anon, authenticated
  with check (true);

-- Defect: privileged function without a pinned search_path.
create function public.purge_notes() returns void
  language sql security definer
  as $$ delete from public.notes $$;

-- Defect: a table with no row level security.
create table public.audit_log (id bigint primary key, entry text);
