create table if not exists public.songs (id uuid primary key default gen_random_uuid(), title text not null, audio_url text not null);
alter table public.songs enable row level security;
create policy "songs readable" on public.songs for select using (true);

insert into public.songs (title, audio_url) values
  ('Song', 'https://abcdefghijklmnop.supabase.co/storage/v1/object/sign/audio-files/song.mp3?token=eyJraWQiOiJzdG9yYWdlLXVybC1zaWduaW5nLWtleV8xIiwiYWxnIjoiSFMyNTYiLCJ0eXAiOiJKV1QifQ.eyJ1cmwiOiJhdWRpby1maWxlcy9zb25nLm1wMyIsImlhdCI6MTc1MTUwNDkwNiwiZXhwIjoyMDY2ODY0OTA2fQ.QQQQQQQQQQQQQQQQQQQQx7777777777777777777777');
