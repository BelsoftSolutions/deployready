async function getItem(id) {
  const res = await fetch(`https://api.example.com/items/${encodeURIComponent(id)}`);
  return res.json();
}

async function fetchAny(target) {
  const res = await fetch(target);
  return res.text();
}

module.exports = { getItem, fetchAny };
