'use server';
import { auth } from '@/auth';
import { prisma } from '@/lib/db';
export async function cancelOrder(orderId: string) {
  const session = await auth();
  if (!session) throw new Error('unauthorized');
  await prisma.order.deleteMany({ where: { id: orderId, userId: session.user.id } });
}
