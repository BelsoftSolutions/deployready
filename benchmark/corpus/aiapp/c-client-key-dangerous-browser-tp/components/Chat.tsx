'use client';
import { useState } from 'react';
import OpenAI from 'openai';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, dangerouslyAllowBrowser: true });

export default function Chat() {
  const [reply, setReply] = useState('');
  async function ask(q: string) {
    const r = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: q }], max_tokens: 200 });
    setReply(r.choices[0]?.message.content ?? '');
  }
  return <button onClick={() => ask('hi')}>{reply || 'Ask'}</button>;
}
