'use client';
import { portal } from '@/lib/actions';

export function Manage({ customerId }: { customerId: string }) {
  return <button onClick={async () => (window.location.href = await portal(customerId))}>Manage</button>;
}
