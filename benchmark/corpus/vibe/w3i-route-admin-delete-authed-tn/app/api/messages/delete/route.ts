import { createClient } from '@supabase/supabase-js';
import { getServerSession } from 'next-auth';

const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export async function DELETE(request: Request) {
  const session = await getServerSession();
  if (!session?.user) return new Response('unauthorized', { status: 401 });
  const { id } = await request.json();
  const { error } = await supabaseAdmin.from('contact_messages').delete().eq('id', id);
  return Response.json({ ok: !error });
}
