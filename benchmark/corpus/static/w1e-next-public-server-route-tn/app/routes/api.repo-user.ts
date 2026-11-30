export async function loader({ context }: { context: any }) {
  const apiKeys: Record<string, string> = {};
  const token =
    apiKeys.VITE_REPO_ACCESS_TOKEN ||
    context?.cloudflare?.env?.VITE_REPO_ACCESS_TOKEN ||
    process.env.VITE_REPO_ACCESS_TOKEN;
  return new Response(token ? 'connected' : 'no token');
}
