const express = require('express');
const { PrismaClient } = require('@prisma/client');
const requireAuth = require('./auth');

const prisma = new PrismaClient();
const app = express();

app.get('/api/invoices', requireAuth, async (req, res) => {
  const invoices = await prisma.invoice.findMany();
  res.json(invoices);
});

app.listen(3000);
