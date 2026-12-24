const express = require('express');
const app = express();
const security = require('./lib/security');
app.put('/api/users/:id', security.denyAll(), (req, res) => db.user.update(req.params.id, req.body));
app.delete('/api/notes/:id', (req, res) => db.note.delete(req.params.id));
app.post('/api/items', security.denyAll());
app.route('/api/tags/:id').delete(security.denyAll());
