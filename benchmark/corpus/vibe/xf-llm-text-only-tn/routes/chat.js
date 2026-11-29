const express = require('express');
const OpenAI = require('openai');
const { logReply } = require('../lib/render');
const { requireAuth, chatLimiter } = require('../lib/guards');

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const router = express.Router();

router.post('/chat', requireAuth, chatLimiter, async (req, res) => {
  const completion = await client.chat.completions.create({
    model: 'gpt-4o-mini',
    max_tokens: 300,
    messages: [{ role: 'user', content: String(req.body.message) }],
  });
  const reply = completion.choices[0].message.content;
  logReply(reply);
  res.json({ reply });
});

module.exports = router;
