import { listFonts } from '@/actions/fonts';

export default async function FontsPage() {
  const fonts = await listFonts();
  return <ul>{fonts.map((f) => <li key={f.id}>{f.name}</li>)}</ul>;
}
