import { serverActionJs } from '../src/analysis/web/serverAction';

const run = (src: string, p = 'app/actions.ts') => serverActionJs(p, src).map((f) => `${f.rule}:${f.severity}`);

describe('server-action-no-auth', () => {
  it.each([
    ['prisma create in a use-server file', `'use server'\nimport { prisma } from '@/lib/db'\nexport async function createPost(formData: FormData) { await prisma.post.create({ data: { title: formData.get('title') as string } }) }`],
    ['supabase update with a client-supplied id', `'use server'\nexport async function rename(id: string, name: string) { const supabase = createClient(); await supabase.from('projects').update({ name }).eq('id', id) }`],
    ['drizzle delete', `'use server'\nexport const removeItem = async (id: number) => { await db.delete(items).where(eq(items.id, id)) }`],
    ['function-level directive', `export default function Page() { async function save(fd: FormData) { 'use server'; await db.insert(notes).values({ t: fd.get('t') }) } return null }`],
    ['mongoose model create', `'use server'\nexport async function addTodo(text: string) { await Todo.create({ text }) }`],
  ])('warns: %s', (_n, src) => {
    expect(run(src)).toEqual(['server-action-no-auth:warning']);
  });

  it.each([
    ['auth() in the action', `'use server'\nexport async function createPost(fd: FormData) { const session = await auth(); if (!session) throw new Error('x'); await prisma.post.create({ data: { userId: session.user.id } }) }`],
    ['supabase.auth.getUser', `'use server'\nexport async function rename(id: string) { const { data: { user } } = await supabase.auth.getUser(); if (!user) return; await supabase.from('p').update({ n: 1 }).eq('id', id).eq('user_id', user.id) }`],
    ['getServerSession', `'use server'\nexport async function del(id: string) { const s = await getServerSession(authOptions); if (!s) redirect('/login'); await prisma.post.delete({ where: { id } }) }`],
    ['requireUser helper', `'use server'\nexport async function del(id: string) { const user = await requireUser(); await db.delete(posts).where(eq(posts.id, id)) }`],
    ['early redirect to login', `'use server'\nexport async function del(id: string) { const u = await getCookieUser(); if (!u) redirect('/login'); await db.delete(posts).where(eq(posts.id, id)) }`],
    ['no database write (cookie only)', `'use server'\nexport async function saveModel(m: string) { const c = await cookies(); c.set('model', m) }`],
    ['public signup action', `'use server'\nexport async function signUpAction(fd: FormData) { await db.insert(users).values({ email: fd.get('email') }) }`],
    ['non-exported helper in a use-server file', `'use server'\nasync function internal(id: string) { await prisma.post.delete({ where: { id } }) }\nexport async function ok() { const s = await auth(); await internal(s.user.id) }`],
    ['plain module with no use server', `export async function createPost(fd) { await prisma.post.create({ data: {} }) }`],
    ['Map.set and Object.create are not writes', `'use server'\nexport async function warm() { const m = new Map(); m.set('a', 1); return Object.create(null) }`],
  ])('no finding: %s', (_n, src) => {
    expect(run(src)).toEqual([]);
  });
});
