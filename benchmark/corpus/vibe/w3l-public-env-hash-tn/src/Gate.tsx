// Client-side passcode gate: the bundle only carries a hash, plus public identifiers.
const siteHash = import.meta.env.VITE_SITE_PASSWORD_HASH;
const clientId = import.meta.env.VITE_GOOGLE_CLIENT_ID;
const turnstile = import.meta.env.VITE_TURNSTILE_SITE_KEY;
export const check = (digest: string) => digest === siteHash;
export const ids = { clientId, turnstile };
