import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const TABLES = ['posts', 'tags'];
Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!);
  const { table } = await req.json();
  if (!TABLES.includes(table)) return new Response('bad table', { status: 400 });
  const { data } = await supabase.from(table).select('*');
  return new Response(JSON.stringify(data));
});
