export const secret = import.meta.env.VITE_CLOUD_CLIENT_SECRET;
export async function login() {
  return fetch("https://login.example.com/token", { method: "POST", body: secret });
}
