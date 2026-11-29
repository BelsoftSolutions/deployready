import { NextResponse } from 'next/server';
import { getRemote } from '@/lib/remote';

export async function GET(request: Request) {
  const target = new URL(request.url).searchParams.get('target') as string;
  const body = await getRemote(target);
  return NextResponse.json({ body });
}
