// Two-file fixture for opengrep's interfile taint analysis: request data
// enters here and reaches the SQL sink in users.js. Never deploy.
const express = require('express');
const { findUser } = require('./users');

const app = express();

app.get('/users', (req, res) => {
  findUser(req.query.name).then((rows) => res.json(rows));
});

app.listen(3000);
