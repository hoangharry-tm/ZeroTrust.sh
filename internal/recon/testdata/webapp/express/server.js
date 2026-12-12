// Deliberately vulnerable Express fixture for recon tests. Never deploy.
const express = require('express');
const { exec } = require('child_process');
const axios = require('axios');
const ejs = require('ejs');
const db = require('./db');

const app = express();
const router = express.Router();

app.get('/users/:id', (req, res) => {
  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`, (err, rows) => {
    res.json(rows);
  });
});

app.post('/ping', requireAuth, (req, res) => {
  exec('ping -c 1 ' + req.body.host, (err, out) => {
    res.json({ out });
  });
});

router.get('/fetch', (req, res) => {
  axios.get(req.query.url).then((r) => res.json(r.data));
});

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

app.post('/render', renderTemplate);

function renderTemplate(req, res) {
  res.json({ html: ejs.render(req.body.template) });
}

function requireAuth(req, res, next) {
  next();
}

app.use('/api', router);
app.listen(3000);
