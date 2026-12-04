-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.wallet_settings (id integer primary key default 1, default_expiry_days integer not null, max_redeem_percent integer not null);
alter table public.wallet_settings enable row level security;
create policy "Anyone view wallet settings" on public.wallet_settings for select using (true);
