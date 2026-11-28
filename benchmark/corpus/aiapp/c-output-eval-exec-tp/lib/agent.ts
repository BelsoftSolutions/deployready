import OpenAI from 'openai';
import { exec } from 'child_process';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function runTask(task: string) {
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o',
    max_tokens: 300,
    messages: [{ role: 'user', content: `Write a shell one-liner for: ${task}` }],
  });
  const command = completion.choices[0].message.content ?? '';
  exec(command, (err, out) => console.log(out));
}

export async function calc(expression: string) {
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o',
    max_tokens: 100,
    messages: [{ role: 'user', content: `Write JS for: ${expression}` }],
  });
  return eval(completion.choices[0].message.content ?? '0');
}
