/* GenderCool Event Planner — server
   · Serves the app from /public
   · Login + team invite code (stored in DB, never in flat files)
   · Events persisted in PostgreSQL — multi-event, per-user
   · Floor plan canvas state synced via WebSocket
   · View-only share links (/share/<id>) — no login required
   · Rate limiting: 5 failed logins per IP → 15-minute lockout */

const express = require('express');
const http    = require('http');
const { WebSocketServer } = require('ws');
const fs      = require('fs');
const path    = require('path');
const crypto  = require('crypto');

process.on('unhandledRejection', (e) => console.error('Unhandled rejection:', (e && e.stack) || e));
process.on('uncaughtException',  (e) => console.error('Uncaught exception:',  (e && e.stack) || e));

/* ─── Database connection ─────────────────────────────────────── */
const HAS_PG = !!(process.env.DATABASE_URL || process.env.PGHOST || process.env.PGDATABASE);
const dbUrl = process.env.DATABASE_URL || '';
const needsSsl = HAS_PG && !dbUrl.includes('sslmode=disable');
let pool, localdb;
if (HAS_PG) {
  const { Pool } = require('pg');
  pool = new Pool(needsSsl ? { ssl: { rejectUnauthorized: false } } : {});
} else {
  localdb = require('./localdb');
}
console.log(HAS_PG ? 'Storage: PostgreSQL' : 'Storage: local file (data/local-db.json)');

async function dbQuery(sql, params) {
  if (!pool) return localdb.query(sql, params);
  const client = await pool.connect();
  try   { return await client.query(sql, params); }
  finally { client.release(); }
}

/* ─── Schema ──────────────────────────────────────────────────── */
async function initSchema() {
  await dbQuery(`
    CREATE TABLE IF NOT EXISTS gc_users (
      username_lower TEXT PRIMARY KEY,
      username       TEXT NOT NULL,
      salt           TEXT NOT NULL,
      hash           TEXT NOT NULL,
      is_admin       BOOLEAN NOT NULL DEFAULT false,
      email          TEXT,
      must_set_pw    BOOLEAN NOT NULL DEFAULT false,
      signin_hash    TEXT,
      signin_expires BIGINT,
      created_at     TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS gc_sessions (
      token       TEXT PRIMARY KEY,
      username    TEXT NOT NULL,
      created_at  BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS gc_state (
      key   TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS gc_events (
      id          TEXT PRIMARY KEY,
      owner       TEXT NOT NULL,
      label       TEXT NOT NULL,
      type        TEXT NOT NULL DEFAULT 'gala',
      data        TEXT NOT NULL,
      created_at  BIGINT NOT NULL,
      updated_at  BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS gc_profiles (
      username   TEXT PRIMARY KEY,
      data       TEXT NOT NULL,
      updated_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS gc_files (
      id          TEXT PRIMARY KEY,
      owner       TEXT NOT NULL,
      event_id    TEXT,
      name        TEXT NOT NULL,
      mime        TEXT,
      size        BIGINT,
      data        TEXT NOT NULL,
      created_at  BIGINT NOT NULL
    );
  `);
  await dbQuery(`ALTER TABLE gc_users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT false`);
  await dbQuery(`ALTER TABLE gc_users ADD COLUMN IF NOT EXISTS email TEXT`);
  await dbQuery(`ALTER TABLE gc_users ADD COLUMN IF NOT EXISTS must_set_pw BOOLEAN NOT NULL DEFAULT false`);
  await dbQuery(`ALTER TABLE gc_users ADD COLUMN IF NOT EXISTS signin_hash TEXT`);
  await dbQuery(`ALTER TABLE gc_users ADD COLUMN IF NOT EXISTS signin_expires BIGINT`);
  await dbQuery(`ALTER TABLE gc_events ADD COLUMN IF NOT EXISTS type TEXT`);
  await dbQuery(`
    UPDATE gc_users SET is_admin = true
    WHERE username_lower = (SELECT username_lower FROM gc_users ORDER BY created_at ASC LIMIT 1)
      AND NOT EXISTS (SELECT 1 FROM gc_users WHERE is_admin = true)
  `);
}

/* ─── Invite code ─────────────────────────────────────────────── */
let invite = null;

async function loadInvite() {
  const res = await dbQuery("SELECT value FROM gc_state WHERE key = 'invite'");
  if (res.rows.length) return res.rows[0].value;
  const code = process.env.INVITE_CODE || crypto.randomBytes(4).toString('hex');
  await dbQuery(`INSERT INTO gc_state (key, value) VALUES ('invite', $1) ON CONFLICT (key) DO NOTHING`, [code]);
  const res2 = await dbQuery("SELECT value FROM gc_state WHERE key = 'invite'");
  return res2.rows[0].value;
}

/* ─── Canvas state (floor plan layout per event) ─────────────── */
async function loadCanvas(eventId) {
  const res = await dbQuery("SELECT value FROM gc_state WHERE key = $1", [`canvas_${eventId}`]);
  if (res.rows.length) return JSON.parse(res.rows[0].value);
  return { items: [], floorPlanUrl: null };
}

function persistCanvas(eventId, data) {
  dbQuery(
    `INSERT INTO gc_state (key, value) VALUES ($1, $2)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
    [`canvas_${eventId}`, JSON.stringify(data)]
  ).catch(e => console.error('canvas persist failed:', e.message));
}

/* ─── User helpers ────────────────────────────────────────────── */
async function dbGetUser(username) {
  const res = await dbQuery('SELECT * FROM gc_users WHERE username_lower = $1', [username.toLowerCase()]);
  return res.rows[0] || null;
}

async function dbCreateUser(name, salt, hash) {
  const countRes = await dbQuery('SELECT COUNT(*) FROM gc_users');
  const isFirst = parseInt(countRes.rows[0].count, 10) === 0;
  await dbQuery(
    'INSERT INTO gc_users (username_lower, username, salt, hash, is_admin) VALUES ($1,$2,$3,$4,$5)',
    [name.toLowerCase(), name, salt, hash, isFirst]
  );
}

/* ─── Session helpers ─────────────────────────────────────────── */
const SESSION_TTL = 60 * 864e5;

async function dbGetSession(token) {
  if (!token) return null;
  const res = await dbQuery(
    'SELECT username FROM gc_sessions WHERE token = $1 AND created_at > $2',
    [token, Date.now() - SESSION_TTL]
  );
  return res.rows[0]?.username || null;
}

async function dbCreateSession(token, username) {
  await dbQuery('INSERT INTO gc_sessions (token, username, created_at) VALUES ($1,$2,$3)', [token, username, Date.now()]);
  dbQuery('DELETE FROM gc_sessions WHERE created_at < $1', [Date.now() - SESSION_TTL]).catch(() => {});
}

async function dbDeleteSession(token) {
  if (token) await dbQuery('DELETE FROM gc_sessions WHERE token = $1', [token]);
}

/* ─── Auth helpers ────────────────────────────────────────────── */
function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString('hex'); }

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1));
  });
  return out;
}

async function getUserFromReq(req) {
  return dbGetSession(parseCookies(req).gc_session);
}

async function setSessionCookie(req, res, username) {
  const token = crypto.randomBytes(24).toString('hex');
  await dbCreateSession(token, username);
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `gc_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${60 * 86400}${secure}`);
}

/* ─── One-time sign-in tokens ─────────────────────────────────── */
const SIGNIN_TTL_MS = 14 * 86400 * 1000;
function makeSigninToken() { return crypto.randomBytes(32).toString('hex'); }
function hashToken(t) { return crypto.createHash('sha256').update(String(t)).digest('hex'); }

/* ─── Rate limiting ───────────────────────────────────────────── */
const loginAttempts = new Map();
const RATE_LIMIT = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

function clientIP(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket?.remoteAddress || 'unknown';
}
function isRateLimited(ip) {
  const e = loginAttempts.get(ip);
  if (!e) return false;
  if (e.resetAt <= Date.now()) { loginAttempts.delete(ip); return false; }
  return e.count >= RATE_LIMIT;
}
function recordFailure(ip) {
  const now = Date.now();
  let e = loginAttempts.get(ip);
  if (!e || e.resetAt <= now) e = { count: 0, resetAt: now + LOCKOUT_MS };
  e.count++;
  loginAttempts.set(ip, e);
}
function clearAttempts(ip) { loginAttempts.delete(ip); }

/* ─── HTTP ────────────────────────────────────────────────────── */
const app = express();
app.use(express.json({ limit: '20mb' }));

/* ─── Auth guard helpers ──────────────────────────────────────── */
function requireAuth(fn) {
  return async (req, res, next) => {
    const username = await getUserFromReq(req);
    if (!username) return res.status(401).json({ error: 'Not signed in.' });
    req.username = username;
    return fn(req, res, next);
  };
}

function requireAdmin(fn) {
  return async (req, res, next) => {
    const username = await getUserFromReq(req);
    if (!username) return res.status(401).json({ error: 'Not signed in.' });
    const row = (await dbQuery('SELECT is_admin FROM gc_users WHERE username_lower = $1', [username.toLowerCase()])).rows[0];
    if (!row?.is_admin) return res.status(403).json({ error: 'Admin only.' });
    req.username = username;
    return fn(req, res, next);
  };
}

/* ─── Static files ────────────────────────────────────────────── */
app.use(express.static(path.join(__dirname, 'public')));

/* ─── Auth routes ─────────────────────────────────────────────── */
app.post('/api/register', async (req, res) => {
  const { username, password, invite: code } = req.body || {};
  const name = (username || '').trim();
  if (!name || !password || password.length < 6)
    return res.status(400).json({ error: 'Username and a password of 6+ characters required.' });
  if ((code || '').trim().toLowerCase() !== invite.toLowerCase())
    return res.status(403).json({ error: 'Invalid invite code — ask a teammate for it.' });
  try {
    if (await dbGetUser(name)) return res.status(409).json({ error: 'That username is taken.' });
    const salt = crypto.randomBytes(16).toString('hex');
    await dbCreateUser(name, salt, hashPw(password, salt));
    await setSessionCookie(req, res, name);
    res.json({ username: name });
  } catch (e) {
    console.error('Register error:', e.message);
    res.status(500).json({ error: 'Server error during registration.' });
  }
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body || {};
  const ip = clientIP(req);
  if (isRateLimited(ip)) return res.status(429).json({ error: 'Too many failed attempts — try again in 15 minutes.' });
  const user = await dbGetUser((username || '').trim());
  if (!user || hashPw(password || '', user.salt) !== user.hash) {
    recordFailure(ip);
    return res.status(401).json({ error: 'Invalid username or password.' });
  }
  clearAttempts(ip);
  if (user.must_set_pw) return res.status(403).json({ error: 'must_set_pw' });
  await setSessionCookie(req, res, user.username);
  res.json({ username: user.username });
});

app.post('/api/logout', async (req, res) => {
  await dbDeleteSession(parseCookies(req).gc_session);
  res.clearCookie('gc_session');
  res.json({ ok: true });
});

app.get('/api/me', requireAuth(async (req, res) => {
  const row = (await dbQuery('SELECT username, is_admin, email FROM gc_users WHERE username_lower = $1', [req.username.toLowerCase()])).rows[0];
  res.json({ username: row.username, isAdmin: row.is_admin, email: row.email });
}));

app.get('/api/invite', requireAdmin(async (req, res) => {
  res.json({ invite });
}));

app.post('/api/set-password', requireAuth(async (req, res) => {
  const { password } = req.body || {};
  if (!password || password.length < 6) return res.status(400).json({ error: 'Password must be 6+ characters.' });
  const salt = crypto.randomBytes(16).toString('hex');
  await dbQuery(
    'UPDATE gc_users SET salt=$1, hash=$2, must_set_pw=false WHERE username_lower=$3',
    [salt, hashPw(password, salt), req.username.toLowerCase()]
  );
  res.json({ ok: true });
}));

app.get('/signin/:token', async (req, res) => {
  const hash = hashToken(req.params.token);
  const row = (await dbQuery('SELECT username, signin_expires FROM gc_users WHERE signin_hash=$1', [hash])).rows[0];
  if (!row || (row.signin_expires && row.signin_expires < Date.now()))
    return res.redirect('/signin-invalid.html');
  await setSessionCookie(req, res, row.username);
  await dbQuery('UPDATE gc_users SET signin_hash=NULL, signin_expires=NULL WHERE username_lower=$1', [row.username.toLowerCase()]);
  res.redirect('/set-password.html');
});

/* ─── Admin routes ────────────────────────────────────────────── */
app.get('/api/admin/check', requireAdmin(async (req, res) => res.json({ ok: true })));

app.get('/api/admin/users', requireAdmin(async (req, res) => {
  const rows = (await dbQuery('SELECT username, is_admin, email, must_set_pw, created_at FROM gc_users ORDER BY created_at')).rows;
  res.json(rows);
}));

app.delete('/api/admin/users/:target', requireAdmin(async (req, res) => {
  const t = req.params.target.toLowerCase();
  if (t === req.username.toLowerCase()) return res.status(400).json({ error: 'Cannot delete your own account.' });
  await dbQuery('DELETE FROM gc_sessions WHERE username = $1', [t]);
  await dbQuery('DELETE FROM gc_users WHERE username_lower = $1', [t]);
  res.json({ ok: true });
}));

app.post('/api/admin/revoke-sessions/:target', requireAdmin(async (req, res) => {
  await dbQuery('DELETE FROM gc_sessions WHERE username = $1', [req.params.target.toLowerCase()]);
  res.json({ ok: true });
}));

app.post('/api/admin/invite', requireAdmin(async (req, res) => {
  const { invite: newCode } = req.body || {};
  if (!newCode || newCode.trim().length < 6) return res.status(400).json({ error: 'Invite code must be 6+ characters.' });
  const code = newCode.trim();
  await dbQuery(`INSERT INTO gc_state (key, value) VALUES ('invite', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [code]);
  invite = code;
  res.json({ ok: true });
}));

app.post('/api/admin/users', requireAdmin(async (req, res) => {
  const { username, email } = req.body || {};
  const name = (username || '').trim();
  if (!name) return res.status(400).json({ error: 'Username required.' });
  if (await dbGetUser(name)) return res.status(409).json({ error: 'Username taken.' });
  const salt = crypto.randomBytes(16).toString('hex');
  const tmpPw = crypto.randomBytes(8).toString('hex');
  await dbQuery(
    'INSERT INTO gc_users (username_lower, username, salt, hash, is_admin, email, must_set_pw) VALUES ($1,$2,$3,$4,false,$5,true)',
    [name.toLowerCase(), name, salt, hashPw(tmpPw, salt), email || null]
  );
  const token = makeSigninToken();
  const expires = Date.now() + SIGNIN_TTL_MS;
  await dbQuery('UPDATE gc_users SET signin_hash=$1, signin_expires=$2 WHERE username_lower=$3',
    [hashToken(token), expires, name.toLowerCase()]);
  const base = `${req.headers['x-forwarded-proto'] || req.protocol}://${req.headers.host}`;
  res.json({ username: name, signinLink: `${base}/signin/${token}` });
}));

app.post('/api/admin/users/:user/reissue', requireAdmin(async (req, res) => {
  const name = req.params.user.toLowerCase();
  const user = await dbGetUser(name);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  const token = makeSigninToken();
  const expires = Date.now() + SIGNIN_TTL_MS;
  await dbQuery('UPDATE gc_users SET signin_hash=$1, signin_expires=$2, must_set_pw=true WHERE username_lower=$3',
    [hashToken(token), expires, name]);
  const base = `${req.headers['x-forwarded-proto'] || req.protocol}://${req.headers.host}`;
  res.json({ signinLink: `${base}/signin/${token}` });
}));

/* ─── Events CRUD ─────────────────────────────────────────────── */
app.get('/api/events', requireAuth(async (req, res) => {
  const rows = (await dbQuery(
    'SELECT id, label, type, created_at, updated_at FROM gc_events WHERE owner=$1 ORDER BY updated_at DESC',
    [req.username.toLowerCase()]
  )).rows;
  res.json(rows);
}));

app.get('/api/events/:id', requireAuth(async (req, res) => {
  const row = (await dbQuery(
    'SELECT * FROM gc_events WHERE id=$1 AND owner=$2',
    [req.params.id, req.username.toLowerCase()]
  )).rows[0];
  if (!row) return res.status(404).json({ error: 'Not found.' });
  res.json({ ...row, data: JSON.parse(row.data) });
}));

app.post('/api/events', requireAuth(async (req, res) => {
  const { label, type, data } = req.body || {};
  if (!label) return res.status(400).json({ error: 'label required.' });
  const id = 'ev_' + crypto.randomBytes(8).toString('hex');
  const now = Date.now();
  await dbQuery(
    'INSERT INTO gc_events (id, owner, label, type, data, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7)',
    [id, req.username.toLowerCase(), label, type || 'gala', JSON.stringify(data || {}), now, now]
  );
  res.json({ id, label, type: type || 'gala', created_at: now, updated_at: now });
}));

app.put('/api/events/:id', requireAuth(async (req, res) => {
  const { label, type, data } = req.body || {};
  const now = Date.now();
  const result = await dbQuery(
    'UPDATE gc_events SET label=COALESCE($1,label), type=COALESCE($2,type), data=$3, updated_at=$4 WHERE id=$5 AND owner=$6 RETURNING id',
    [label || null, type || null, JSON.stringify(data || {}), now, req.params.id, req.username.toLowerCase()]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Not found.' });
  res.json({ ok: true, updated_at: now });
}));

app.delete('/api/events/:id', requireAuth(async (req, res) => {
  await dbQuery('DELETE FROM gc_events WHERE id=$1 AND owner=$2', [req.params.id, req.username.toLowerCase()]);
  await dbQuery("DELETE FROM gc_state WHERE key=$1", [`canvas_${req.params.id}`]);
  res.json({ ok: true });
}));

/* ─── Canvas state (floor plan layout per event) ─────────────── */
app.get('/api/events/:id/canvas', requireAuth(async (req, res) => {
  const owned = (await dbQuery('SELECT id FROM gc_events WHERE id=$1 AND owner=$2',
    [req.params.id, req.username.toLowerCase()])).rows.length;
  if (!owned) return res.status(404).json({ error: 'Not found.' });
  res.json(await loadCanvas(req.params.id));
}));

app.put('/api/events/:id/canvas', requireAuth(async (req, res) => {
  const owned = (await dbQuery('SELECT id FROM gc_events WHERE id=$1 AND owner=$2',
    [req.params.id, req.username.toLowerCase()])).rows.length;
  if (!owned) return res.status(404).json({ error: 'Not found.' });
  persistCanvas(req.params.id, req.body);
  res.json({ ok: true });
}));

/* ─── View-only share links ───────────────────────────────────── */
app.get('/api/share/:token', async (req, res) => {
  const row = (await dbQuery("SELECT value FROM gc_state WHERE key=$1", [`share_${req.params.token}`])).rows[0];
  if (!row) return res.status(404).json({ error: 'Share link not found.' });
  const { eventId } = JSON.parse(row.value);
  const event = (await dbQuery('SELECT label, type, data FROM gc_events WHERE id=$1', [eventId])).rows[0];
  const canvas = await loadCanvas(eventId);
  res.json({ event: event ? { label: event.label, type: event.type, ...JSON.parse(event.data) } : {}, canvas });
});

app.get('/share/:token', (req, res) => res.sendFile(path.join(__dirname, 'public', 'view.html')));

app.post('/api/events/:id/share', requireAuth(async (req, res) => {
  const owned = (await dbQuery('SELECT id FROM gc_events WHERE id=$1 AND owner=$2',
    [req.params.id, req.username.toLowerCase()])).rows.length;
  if (!owned) return res.status(404).json({ error: 'Not found.' });
  const existingKey = `share_owner_${req.params.id}`;
  const existing = (await dbQuery("SELECT value FROM gc_state WHERE key=$1", [existingKey])).rows[0];
  if (existing) {
    const { token } = JSON.parse(existing.value);
    const base = `${req.headers['x-forwarded-proto'] || req.protocol}://${req.headers.host}`;
    return res.json({ url: `${base}/share/${token}` });
  }
  const token = crypto.randomBytes(12).toString('hex');
  await dbQuery(`INSERT INTO gc_state (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`,
    [`share_${token}`, JSON.stringify({ eventId: req.params.id })]);
  await dbQuery(`INSERT INTO gc_state (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`,
    [existingKey, JSON.stringify({ token })]);
  const base = `${req.headers['x-forwarded-proto'] || req.protocol}://${req.headers.host}`;
  res.json({ url: `${base}/share/${token}` });
}));

/* ─── File uploads (floor plan images) ───────────────────────── */
app.post('/api/files', requireAuth(async (req, res) => {
  const { name, mime, data, eventId } = req.body || {};
  if (!name || !data) return res.status(400).json({ error: 'name and data required.' });
  const sizeBytes = Buffer.byteLength(data, 'utf8');
  if (sizeBytes > 10 * 1024 * 1024) return res.status(413).json({ error: 'File too large (10MB max).' });
  const id = 'f_' + crypto.randomBytes(8).toString('hex');
  await dbQuery(
    'INSERT INTO gc_files (id, owner, event_id, name, mime, size, data, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
    [id, req.username.toLowerCase(), eventId || null, name, mime || null, sizeBytes, data, Date.now()]
  );
  res.json({ id, url: `/api/files/${id}` });
}));

app.get('/api/files/:id', async (req, res) => {
  const row = (await dbQuery('SELECT name, mime, data FROM gc_files WHERE id=$1', [req.params.id])).rows[0];
  if (!row) return res.status(404).end();
  if (row.data.startsWith('data:')) {
    const [header, b64] = row.data.split(',');
    const mime = header.match(/:(.*?);/)?.[1] || 'application/octet-stream';
    res.setHeader('Content-Type', mime);
    res.send(Buffer.from(b64, 'base64'));
  } else {
    res.setHeader('Content-Type', row.mime || 'application/octet-stream');
    res.send(row.data);
  }
});

app.delete('/api/files/:id', requireAuth(async (req, res) => {
  await dbQuery('DELETE FROM gc_files WHERE id=$1 AND owner=$2', [req.params.id, req.username.toLowerCase()]);
  res.json({ ok: true });
}));

/* ─── Profile ─────────────────────────────────────────────────── */
app.get('/api/profile', requireAuth(async (req, res) => {
  const row = (await dbQuery('SELECT data FROM gc_profiles WHERE username=$1', [req.username.toLowerCase()])).rows[0];
  res.json(row ? JSON.parse(row.data) : {});
}));

app.put('/api/profile', requireAuth(async (req, res) => {
  const now = Date.now();
  await dbQuery(
    `INSERT INTO gc_profiles (username, data, updated_at) VALUES ($1,$2,$3)
     ON CONFLICT (username) DO UPDATE SET data=EXCLUDED.data, updated_at=EXCLUDED.updated_at`,
    [req.username.toLowerCase(), JSON.stringify(req.body), now]
  );
  res.json({ ok: true });
}));

/* ─── Root → home or login ────────────────────────────────────── */
app.get('/', (req, res) =>
  res.redirect(parseCookies(req).gc_session ? '/home.html' : '/login.html')
);

/* ─── WebSocket — live canvas sync per event ──────────────────── */
const server = http.createServer(app);
const wss = new WebSocketServer({ server });
const rooms = new Map();  // Map<eventId, Set<ws>>

wss.on('connection', (ws) => {
  let eventId = null;

  ws.on('message', async (raw) => {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }

    if (msg.type === 'join') {
      const user = await dbGetSession(msg.token);
      if (!user) { ws.send(JSON.stringify({ type: 'error', error: 'Not authenticated.' })); ws.close(); return; }
      const ev = (await dbQuery('SELECT id FROM gc_events WHERE id=$1 AND owner=$2', [msg.eventId, user.toLowerCase()])).rows[0];
      if (!ev) { ws.send(JSON.stringify({ type: 'error', error: 'Event not found.' })); ws.close(); return; }
      eventId = msg.eventId;
      if (!rooms.has(eventId)) rooms.set(eventId, new Set());
      rooms.get(eventId).add(ws);
      const canvas = await loadCanvas(eventId);
      ws.send(JSON.stringify({ type: 'init', canvas }));
      return;
    }

    if (msg.type === 'canvas_update' && eventId) {
      persistCanvas(eventId, msg.canvas);
      const room = rooms.get(eventId);
      if (room) {
        for (const peer of room) {
          if (peer !== ws && peer.readyState === 1)
            peer.send(JSON.stringify({ type: 'canvas_update', canvas: msg.canvas }));
        }
      }
    }
  });

  ws.on('close', () => {
    if (eventId && rooms.has(eventId)) {
      rooms.get(eventId).delete(ws);
      if (rooms.get(eventId).size === 0) rooms.delete(eventId);
    }
  });
});

/* ─── Boot ────────────────────────────────────────────────────── */
const PORT = parseInt(process.env.PORT || '3000', 10);
(async () => {
  await initSchema();
  invite = await loadInvite();
  console.log(`Invite code: ${invite}`);
  server.listen(PORT, () => console.log(`GenderCool Event Planner on :${PORT}`));
})();
