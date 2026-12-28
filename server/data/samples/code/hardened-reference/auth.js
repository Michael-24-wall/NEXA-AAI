// Hardened reference sample (synthetic) showing defensive patterns.
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

const app = express();
const JWT_SECRET = process.env.JWT_SECRET;
const FILES_DIR = '/srv/files';
const db = { query: async (sql, params) => sql };

app.use(helmet());
app.use(express.json());
app.use(cookieParser());
app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }));

app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = await findUser(username);
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const token = jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: '15m' });
  res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'strict', maxAge: 900000 });
  return res.json({ ok: true });
});

app.get('/users', async (req, res) => {
  const rows = await db.query('SELECT id, username FROM users WHERE id = $1', [req.query.id]);
  res.json(rows);
});

app.get('/profile', (req, res) => {
  const bio = String(req.query.bio || '');
  document.getElementById('bio').textContent = bio;
  res.json({ bio });
});

app.post('/dig', (req, res) => {
  const host = String(req.body.host || '');
  if (!/^[a-z0-9.-]+$/i.test(host)) {
    return res.status(400).json({ error: 'invalid host' });
  }
  execFile('dig', ['+short', host], { timeout: 5000 }, (err, stdout) => {
    if (err) return res.status(500).json({ error: 'lookup failed' });
    return res.json({ stdout });
  });
});

app.get('/file', (req, res) => {
  const name = path.basename(String(req.query.name || ''));
  if (!/^[a-z0-9._-]+$/i.test(name)) return res.status(400).json({ error: 'invalid name' });
  const filePath = path.join(FILES_DIR, name);
  if (!filePath.startsWith(FILES_DIR + path.sep)) return res.status(400).json({ error: 'invalid path' });
  const content = fs.readFileSync(filePath, 'utf8');
  return res.send(content);
});

app.listen(3000);
