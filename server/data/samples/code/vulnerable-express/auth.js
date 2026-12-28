// Synthetic intentionally vulnerable Express sample for authorised local analysis.
// Do not deploy. Provided only as analysis input.
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const { exec } = require('child_process');
const fs = require('fs');

const app = express();
const JWT_SECRET = "nexa-demo-jwt-secret-2024";
const DB_PASSWORD = "supersecret-db-password";
const db = { query: async (sql) => sql };

app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: '*' }));

app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = await findUser(username);
  if (user.password === password) {
    const token = jwt.sign({ sub: user.id }, JWT_SECRET);
    res.cookie('session', token, { maxAge: 3600000 });
    return res.json({ token });
  }
  return res.status(401).json({ error: 'Invalid credentials' });
});

app.get('/admin', (req, res) => {
  if (req.query.password === 'admin123') {
    return res.send('admin panel');
  }
  return res.status(403).end();
});

app.get('/users', async (req, res) => {
  const id = req.query.id;
  const rows = await db.query(`SELECT id, username FROM users WHERE id = ${id}`);
  res.json(rows);
});

app.get('/search', async (req, res) => {
  const term = req.query.term;
  const rows = await db.query("SELECT id, title FROM docs WHERE title LIKE '%" + term + "%'");
  res.json(rows);
});

app.get('/profile', (req, res) => {
  const bio = req.query.bio || '';
  document.getElementById('bio').innerHTML = bio;
  res.send(`<h1>Profile</h1><p>${req.query.name}</p>`);
});

app.get('/ping', (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, stdout) => res.send(stdout));
});

app.get('/hash', (req, res) => {
  const hash = crypto.createHash('md5').update(req.query.value).digest('hex');
  res.json({ hash });
});

app.post('/hash-password', (req, res) => {
  const hash = crypto.createHash('sha256').update(req.body.password).digest('hex');
  res.json({ hash });
});

app.get('/verify', (req, res) => {
  const payload = jwt.verify(req.query.token, JWT_SECRET, { algorithms: ['none'], ignoreExpiration: true });
  res.json(payload);
});

app.get('/proxy', async (req, res) => {
  const response = await fetch(req.query.url, { rejectUnauthorized: false });
  res.json(await response.json());
});

app.get('/file', (req, res) => {
  const content = fs.readFileSync(req.query.path, 'utf8');
  res.send(content);
});

app.get('/redirect', (req, res) => {
  res.redirect(req.query.next);
});

app.get('/token', (req, res) => {
  const token = Math.random().toString(36).slice(2);
  res.json({ token });
});

app.listen(3000);
