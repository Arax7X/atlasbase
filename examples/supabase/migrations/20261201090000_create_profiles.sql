create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  username text unique not null,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "Profiles are readable by everyone"
  on public.profiles for select using (true);

create policy "Users update their own profile"
  on public.profiles for update using ((select auth.uid()) = id);
