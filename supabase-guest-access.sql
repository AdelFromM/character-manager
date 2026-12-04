begin;

create table if not exists public.manager_character_shares (
  owner_id uuid not null default auth.uid(),
  character_id text not null,
  token text not null unique check (token ~ '^[0-9a-f]{64}$'),
  primary key (owner_id, character_id),
  foreign key (owner_id, character_id)
    references public.manager_characters (owner_id, id) on delete cascade
);

alter table public.manager_character_shares enable row level security;
revoke all on table public.manager_character_shares from public, anon, authenticated;
grant select, insert, delete on table public.manager_character_shares to authenticated;

drop policy if exists manage_own_character_shares on public.manager_character_shares;
create policy manage_own_character_shares
  on public.manager_character_shares
  for all to authenticated
  using ((select auth.uid()) = owner_id)
  with check ((select auth.uid()) = owner_id);

-- This endpoint grants read access to one sheet by possession of its link.
-- The owner ID, account data and guest link record never leave this function.
create or replace function public.read_character_share(share_token text)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select c.sheet - 'player'
  from public.manager_character_shares as s
  join public.manager_characters as c on c.owner_id = s.owner_id and c.id = s.character_id
  where share_token ~ '^[0-9a-f]{64}$' and s.token = share_token;
$$;

revoke all on function public.read_character_share(text) from public, anon, authenticated;
grant execute on function public.read_character_share(text) to anon, authenticated;
notify pgrst, 'reload schema';

commit;
