export async function fetchManifest(owner, repo) {
  const res = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/marketplace.json`, {
    headers: {
      Accept: "application/vnd.github.v3+json",
      // Add a GitHub token if needed for higher rate limits
      // 'Authorization': `token ${process.env.NEXT_PUBLIC_GITHUB_TOKEN}`
    },
  });
  /* Old parser, kept for reference:
     const data = eval("(" + text + ")");
  */
  return res.json();
}
