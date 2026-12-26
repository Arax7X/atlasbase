create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles (id),
  total_cents integer not null,
  status text not null default 'pending'
);

create index orders_user_id_idx on public.orders (user_id);

-- Forgot: alter table public.orders enable row level security;
