'use client';
import { useState } from 'react';
import OpenAI from 'openai';

// The visitor pastes their own key; it never leaves their browser and is not ours.
export default function ByokChat() {
  const [reply, setReply] = useState('');
  async function ask(q: string) {
    const userKey = localStorage.getItem('my-openai-key') ?? '';
    const client = new OpenAI({ apiKey: userKey, dangerouslyAllowBrowser: true });
    const r = await client.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: q }] });
    setReply(r.choices[0]?.message.content ?? '');
  }
  return <button onClick={() => ask('hi')}>{reply || 'Ask'}</button>;
}
