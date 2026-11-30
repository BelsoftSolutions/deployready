'use client';
import { createClient } from '@supabase/supabase-js';
export const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export default function AdminPanel() { return <button onClick={() => admin.from('x').delete()}>go</button>; }
