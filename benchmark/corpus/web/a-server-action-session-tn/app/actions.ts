'use server';

import { auth } from '@/auth';
import { redirect } from 'next/navigation';
import { prisma } from '@/lib/prisma';

export async function deletePost(id: string) {
  const session = await auth();
  if (!session?.user) redirect('/login');
  await prisma.post.deleteMany({ where: { id, userId: session.user.id } });
}

export async function saveTheme(theme: string) {
  const { cookies } = await import('next/headers');
  (await cookies()).set('theme', theme);
}
