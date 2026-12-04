const clientSecret = "__FAKE_STRIPE__";
export async function charge() {
  return fetch("https://api.example.com/charge", { headers: { Authorization: `Bearer ${clientSecret}` } });
}
