const express = require('express');
const security = require('./lib/security');

const app = express();
app.use(security.updateAuthenticatedUsers());

app.get('/api/languages', (req, res) => res.json(['en']));
app.get('/api/ledger', security.requireAccountingRole(), (req, res) => res.json([]));
app.get('/api/me', security.requireAuthThrows, (req, res) => res.json({}));
app.get('/api/orders', security.isAuthorized(), (req, res) => res.json([]));
