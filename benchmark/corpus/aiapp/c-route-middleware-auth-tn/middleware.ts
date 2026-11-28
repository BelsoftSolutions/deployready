import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { getToken } from 'next-auth/jwt';
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.fixedWindow(30, '1 m') });

export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  const { success } = await ratelimit.limit(token.sub ?? 'anon');
  if (!success) return NextResponse.json({ error: 'rate limited' }, { status: 429 });
  return NextResponse.next();
}

export const config = { matcher: ['/api/:path*'] };
