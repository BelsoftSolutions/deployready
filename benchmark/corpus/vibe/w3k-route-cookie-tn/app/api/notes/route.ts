import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { db } from '@/lib/db';

export async function POST(req: Request) {
  const sid = cookies().get('account')?.value;
  if (!sid) return NextResponse.json({ error: 'sign in' }, { status: 401 });
  const acct = await db.account.findUnique({ where: { sid } });
  if (!acct) return NextResponse.json({ error: 'sign in' }, { status: 401 });
  const body = await req.json();
  await db.note.create({ data: { text: body.text, owner: acct.id } });
  return NextResponse.json({ ok: true });
}
