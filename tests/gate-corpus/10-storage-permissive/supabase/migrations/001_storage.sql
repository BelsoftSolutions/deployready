insert into storage.buckets (id, name, public) values ('uploads', 'uploads', true);
create policy "anyone can upload" on storage.objects for insert to public with check (bucket_id = 'uploads');
create policy "anyone can delete" on storage.objects for delete to public using (bucket_id = 'uploads');
