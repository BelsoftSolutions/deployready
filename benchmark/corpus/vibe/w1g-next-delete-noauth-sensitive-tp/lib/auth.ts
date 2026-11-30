import { getServerSession } from 'next-auth';
export async function currentUser() {
  return (await getServerSession())?.user ?? null;
}
