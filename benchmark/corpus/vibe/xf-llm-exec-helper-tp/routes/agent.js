const express = require('express');
const OpenAI = require('openai');
const { runCommand } = require('../lib/shell');

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const router = express.Router();

router.post('/agent', async (req, res) => {
  const completion = await client.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: String(req.body.task) }],
  });
  const command = completion.choices[0].message.content;
  res.send(await runCommand(command));
});

module.exports = router;
