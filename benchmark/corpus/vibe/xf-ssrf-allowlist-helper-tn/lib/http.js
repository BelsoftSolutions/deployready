const ALLOWED_HOSTS = ['api.example.com', 'cdn.example.com'];

async function fetchRemote(target) {
  const host = new URL(target).hostname;
  if (!ALLOWED_HOSTS.includes(host)) {
    throw new Error('host not allowed');
  }
  const res = await fetch(target);
  return res.text();
}

module.exports = { fetchRemote };
