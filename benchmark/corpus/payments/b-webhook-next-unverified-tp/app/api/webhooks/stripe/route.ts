import { NextResponse } from 'next/server';
import { grantPlan } from '@/lib/billing';

export async function POST(req: Request) {
  const event = await req.json();
  switch (event.type) {
    case 'checkout.session.completed':
      await grantPlan(event.data.object.client_reference_id, 'pro');
      break;
    case 'invoice.paid':
      await grantPlan(event.data.object.customer, 'pro');
      break;
  }
  return NextResponse.json({ received: true });
}
