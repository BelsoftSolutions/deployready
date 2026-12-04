-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
insert into storage.buckets (id, name, public) values ('email-assets', 'email-assets', true);
create policy "Email assets are public" on storage.objects for select using (bucket_id = 'email-assets');
