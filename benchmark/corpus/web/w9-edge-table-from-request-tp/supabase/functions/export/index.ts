import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { table } = await req.json();
  const { data } = await supabase.from(table).select('*');
  return new Response(JSON.stringify(data));
});
