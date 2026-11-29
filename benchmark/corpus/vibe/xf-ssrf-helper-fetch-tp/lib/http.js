async function fetchRemote(target) {
  const res = await fetch(target);
  return res.text();
}

module.exports = { fetchRemote };
