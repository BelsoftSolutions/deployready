import { getServerSession } from 'next-auth';

// the rest of the app signs users in; this helper is used by the other routes
export async function currentUser() {
  const session = await getServerSession();
  return session?.user ?? null;
}
