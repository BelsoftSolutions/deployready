import { analyzeRls } from '../src/analysis/rls';
import { analyzeSupabaseObjects } from '../src/analysis/postgres/deep';
import { replayMigrations } from '../src/analysis/postgres/model';

const rls = (sql: string) => analyzeRls([{ relPath: 'supabase/migrations/001.sql', source: sql }], { supabase: true }).filter((i) => i.kind === 'permissive');
const sev = (sql: string) => rls(sql).map((i) => `${i.table}:${i.severity}`);
const buckets = (sql: string) =>
  analyzeSupabaseObjects(replayMigrations([{ relPath: 'supabase/migrations/001.sql', source: sql }]), { supabase: true })
    .filter((i) => i.rule === 'storage-bucket-public')
    .map((i) => `${i.severity}`);

describe('w1c: rls-permissive-policy read severity follows data sensitivity', () => {
  it('open read of a table with private data (by name or column) stays critical', () => {
    expect(sev('create table public.invoices (id int, amount int); alter table public.invoices enable row level security; create policy p on public.invoices for select using (true);')).toEqual(['invoices:critical']);
    expect(
      sev('create table public.trace_notes (id int, user_id uuid, email text); alter table public.trace_notes enable row level security; create policy p on public.trace_notes for select using (true);'),
    ).toEqual(['trace_notes:critical']);
  });

  it('open read of a table with no private-looking name or column is a warning, even with an owner column', () => {
    expect(
      sev('create table public.job_posting (id int, user_id uuid, title text); alter table public.job_posting enable row level security; create policy "x" on public.job_posting for select using (true);'),
    ).toEqual(['job_posting:warning']);
    expect(
      sev('create table public.trace_comments (id int, user_id uuid, body text); alter table public.trace_comments enable row level security; create policy "x" on public.trace_comments for select to authenticated using (auth.role() = \'authenticated\');'),
    ).toEqual(['trace_comments:warning']);
  });

  it('signed-in-only read says any signed-in user can read every row', () => {
    const i = rls('create table public.trace_comments (id int, user_id uuid, body text); alter table public.trace_comments enable row level security; create policy "x" on public.trace_comments for select to authenticated using (true);');
    expect(i[0]!.signedInOnly).toBe(true);
  });

  it('writes with true stay critical on a sensitive table', () => {
    expect(sev('create table public.invoices (id int); alter table public.invoices enable row level security; create policy p on public.invoices for all using (true) with check (true);')).toEqual(['invoices:critical']);
  });

  it('open insert into a contact / waitlist table is a warning', () => {
    expect(sev('create table public.waitlist_signups (id int, email text); alter table public.waitlist_signups enable row level security; create policy p on public.waitlist_signups for insert with check (true);')).toEqual(['waitlist_signups:warning']);
  });

  it('a broken tenant subquery (self-compare) read stays critical', () => {
    const sql = `create table public.memberships (org_id uuid not null, user_id uuid not null);
alter table public.memberships enable row level security;
create policy m on public.memberships for select to authenticated using (user_id = (select auth.uid()));
create table public.projects (id bigint primary key, org_id uuid not null, name text);
alter table public.projects enable row level security;
create policy r on public.projects for select to authenticated using (exists (select 1 from public.memberships m where m.user_id = (select auth.uid()) and m.org_id = org_id));`;
    expect(sev(sql)).toEqual(['projects:critical']);
  });
});

describe('w1c: storage-bucket-public', () => {
  const bucket = (id: string) => `insert into storage.buckets (id, name, public) values ('${id}', '${id}', true);`;
  it('public read-only bucket with a generic name is a warning, not critical', () => {
    expect(buckets(bucket('listening-files'))).toEqual(['warning']);
    expect(buckets(bucket('pronunciation-files'))).toEqual(['warning']);
  });
  it('public bucket named like private files stays critical', () => {
    expect(buckets(bucket('invoices'))).toEqual(['critical']);
    expect(buckets(bucket('user-uploads'))).toEqual(['critical']);
    expect(buckets(bucket('db-backups'))).toEqual(['critical']);
  });
  it('public bucket anyone can write into stays critical', () => {
    const sql = `${bucket('listening-files')} alter table storage.objects enable row level security; create policy w on storage.objects for insert to anon with check (bucket_id = 'listening-files');`;
    expect(buckets(sql)).toEqual(['critical']);
  });
  it('avatars stay quiet', () => {
    expect(buckets(bucket('avatars'))).toEqual([]);
  });
});
