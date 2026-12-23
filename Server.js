const express = require('express');
const session = require('cookie-session');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const path = require('path');
const fs = require('fs');

const { DATABASE_URL, SESSION_SECRET, NODE_ENV, PORT = 3000 } = process.env;
if (!DATABASE_URL || !SESSION_SECRET) throw new Error('Set DATABASE_URL and SESSION_SECRET');

const db = new Pool({ connectionString: DATABASE_URL });
db.on('error', err => console.error(err));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(session({
  name: 'session', keys: [SESSION_SECRET], maxAge: 24 * 60 * 60 * 1000,
  httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production'
}));
app.use(express.static(path.join(__dirname, 'public')));

// Pass async errors to the error handler
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
const fail = (res, code, error) => res.status(code).json({ error });
const auth = (req, res, next) => req.session.userId ? next() : fail(res, 401, 'Please log in');

function credentials(body) {
  const { email, password } = body || {};
  if (typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email.trim()) || email.length > 254) return null;
  if (typeof password !== 'string' || password.length < 8 || Buffer.byteLength(password) > 72) return null;
  return { email: email.trim().toLowerCase(), password };
}

app.post('/api/register', wrap(async (req, res) => {
  const c = credentials(req.body);
  if (!c) return fail(res, 400, 'Enter a valid email and a password of 8 to 72 characters');
  const hash = await bcrypt.hash(c.password, 12);
  const { rows } = await db.query(
    'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id',
    [c.email, hash]);
  if (!rows.length) return fail(res, 409, 'Email already registered');
  req.session.userId = rows[0].id;
  res.status(201).json({ ok: true });
}));

app.post('/api/login', wrap(async (req, res) => {
  const c = credentials(req.body);
  const user = c && (await db.query('SELECT * FROM users WHERE email = $1', [c.email])).rows[0];
  if (!user || !(await bcrypt.compare(c.password, user.password_hash)))
    return fail(res, 401, 'Wrong email or password');
  req.session.userId = user.id;
  res.json({ ok: true });
}));

app.post('/api/logout', (req, res) => { req.session = null; res.status(204).end(); });

// Real-time: open connections for each user (Server-Sent Events)
const clients = new Map();
const notify = userId => clients.get(userId)?.forEach(r => r.write('data: changed\n\n'));

app.get('/api/events', auth, (req, res) => {
  const id = req.session.userId;
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
  res.write(': connected\n\n');
  if (!clients.has(id)) clients.set(id, new Set());
  clients.get(id).add(res);
  const ping = setInterval(() => res.write(': ping\n\n'), 25000);
  req.on('close', () => { clearInterval(ping); clients.get(id).delete(res); });
});

const STATUSES = ['todo', 'doing', 'done'];
function taskInput(body) {
  const title = typeof body?.title === 'string' ? body.title.trim() : '';
  const status = body?.status ?? 'todo';
  return title && title.length <= 100 && STATUSES.includes(status) ? [title, status] : null;
}
const validId = v => /^[1-9]\d{0,8}$/.test(v);
const invalid = res => fail(res, 400, 'Title (1 to 100 characters) and a valid status are required');

// Every task query filters by the signed-in user
app.get('/api/tasks', auth, wrap(async (req, res) => {
  const { rows } = await db.query(
    'SELECT id, title, status FROM tasks WHERE user_id = $1 ORDER BY id DESC', [req.session.userId]);
  res.json(rows);
}));

app.post('/api/tasks', auth, wrap(async (req, res) => {
  const input = taskInput(req.body);
  if (!input) return invalid(res);
  const { rows } = await db.query(
    'INSERT INTO tasks (title, status, user_id) VALUES ($1, $2, $3) RETURNING id, title, status',
    [...input, req.session.userId]);
  notify(req.session.userId);
  res.status(201).json(rows[0]);
}));

app.put('/api/tasks/:id', auth, wrap(async (req, res) => {
  if (!validId(req.params.id)) return fail(res, 404, 'Task not found');
  const input = taskInput(req.body);
  if (!input) return invalid(res);
  const { rows } = await db.query(
    'UPDATE tasks SET title = $1, status = $2 WHERE id = $3 AND user_id = $4 RETURNING id, title, status',
    [...input, req.params.id, req.session.userId]);
  if (!rows.length) return fail(res, 404, 'Task not found');
  notify(req.session.userId);
  res.json(rows[0]);
}));

app.delete('/api/tasks/:id', auth, wrap(async (req, res) => {
  if (!validId(req.params.id)) return fail(res, 404, 'Task not found');
  const r = await db.query('DELETE FROM tasks WHERE id = $1 AND user_id = $2', [req.params.id, req.session.userId]);
  if (!r.rowCount) return fail(res, 404, 'Task not found');
  notify(req.session.userId);
  res.status(204).end();
}));

app.use((err, req, res, next) => {
  console.error(err);
  fail(res, err.status || 500, err.status ? 'Bad request' : 'Server error');
});

db.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'))
  .then(() => app.listen(PORT, () => console.log(`Running on port ${PORT}`)))
  .catch(err => { console.error(err); process.exit(1); });
