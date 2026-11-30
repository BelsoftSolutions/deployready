insert into storage.buckets (id, name, public) values ('lesson-files', 'lesson-files', true);
create policy "anon upload" on storage.objects for insert to anon with check (bucket_id = 'lesson-files');
