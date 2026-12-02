export async function load(supabase: any, user: { id: string }) {
  const { data } = await supabase.from('journeys').select('*').eq('user_id', user.id);
  console.log('lookup', { rows: data?.length, query: 'SELECT * FROM journeys WHERE user_id = ' + user.id });
  return data;
}
