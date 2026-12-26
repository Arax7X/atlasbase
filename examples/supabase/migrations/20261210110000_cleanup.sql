alter table public.profiles add column display_name text not null;

alter table public.orders alter column total_cents type numeric(12, 2);

create index orders_status_idx on public.orders (status);

delete from public.orders;

-- atlasbase: allow drop-table
drop table if exists public.legacy_carts;

create or replace function public.order_count(uid uuid) returns integer
language sql security definer as $$
  select count(*) from public.orders where user_id = uid;
$$;

grant select on public.orders to anon;
