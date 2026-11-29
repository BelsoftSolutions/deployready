export async function getRemote(url: string): Promise<string> {
  const res = await fetch(url);
  return res.text();
}
