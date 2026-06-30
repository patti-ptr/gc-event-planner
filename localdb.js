/* localdb.js — file-backed fallback for running WITHOUT PostgreSQL.
   Used automatically when no DATABASE_URL / PG* env vars are set (local dev).
   Implements the SQL statements server.js issues, backed by data/local-db.json.
   If server.js gains a new query, add a matcher here or run with PostgreSQL. */
const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'local-db.json');
fs.mkdirSync(DATA_DIR, { recursive: true });

let db = { users: [], sessions: [], state: {}, events: [], profiles: {}, files: [] };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))); } catch (e) {}

let saveTimer = null;
function persist() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.writeFile(DB_FILE, JSON.stringify(db), err => {
      if (err) console.error('local-db save failed:', err.message);
    });
  }, 200);
}

function rowsOf(arr) { return { rows: arr, rowCount: arr.length }; }
const norm = sql => sql.replace(/\s+/g, ' ').trim().toLowerCase();

async function query(sql, params = []) {
  const q = norm(sql);

  /* ── schema / no-ops ─────────────────────────────────────────── */
  if (q.startsWith('create table') || q.startsWith('alter table')) return rowsOf([]);

  /* ── gc_users ────────────────────────────────────────────────── */
  if (q.startsWith('update gc_users set is_admin = true')) {
    if (!db.users.some(u => u.is_admin)) {
      const oldest = [...db.users].sort((a, b) => (a.created_at < b.created_at ? -1 : 1))[0];
      if (oldest) { oldest.is_admin = true; persist(); }
    }
    return rowsOf([]);
  }
  if (q.startsWith('insert into gc_users')) {
    const [lower, username, salt, hash, isAdmin] = params;
    if (db.users.some(u => u.username_lower === lower)) {
      if (q.includes('on conflict')) return rowsOf([]);
      throw new Error('Duplicate username');
    }
    db.users.push({ username_lower: lower, username, salt, hash, is_admin: isAdmin || false,
      email: null, must_set_pw: false, signin_hash: null, signin_expires: null, created_at: new Date().toISOString() });
    persist();
    return rowsOf([]);
  }
  if (q === 'select count(*) from gc_users') {
    return rowsOf([{ count: String(db.users.length) }]);
  }
  if (q.startsWith('select * from gc_users where username_lower')) {
    const u = db.users.find(u => u.username_lower === params[0]);
    return rowsOf(u ? [u] : []);
  }
  if (q.startsWith('select is_admin from gc_users')) {
    const u = db.users.find(u => u.username_lower === params[0]);
    return rowsOf(u ? [{ is_admin: u.is_admin }] : []);
  }
  if (q.startsWith('select username, is_admin, email from gc_users')) {
    const u = db.users.find(u => u.username_lower === params[0]);
    return rowsOf(u ? [{ username: u.username, is_admin: u.is_admin, email: u.email }] : []);
  }
  if (q.startsWith('select username, is_admin, email, must_set_pw, created_at from gc_users')) {
    const rows = [...db.users].sort((a,b) => a.created_at < b.created_at ? -1 : 1)
      .map(u => ({ username: u.username, is_admin: u.is_admin, email: u.email, must_set_pw: u.must_set_pw, created_at: u.created_at }));
    return rowsOf(rows);
  }
  if (q.startsWith('select username, signin_expires from gc_users where signin_hash')) {
    const u = db.users.find(u => u.signin_hash === params[0]);
    return rowsOf(u ? [{ username: u.username, signin_expires: u.signin_expires }] : []);
  }
  if (q.startsWith('update gc_users set salt')) {
    const [salt, hash, lower] = params;
    const u = db.users.find(u => u.username_lower === lower);
    if (u) { u.salt = salt; u.hash = hash; u.must_set_pw = false; persist(); }
    return rowsOf([]);
  }
  if (q.startsWith('update gc_users set signin_hash') && q.includes('must_set_pw=true')) {
    const [hash, expires, lower] = params;
    const u = db.users.find(u => u.username_lower === lower);
    if (u) { u.signin_hash = hash; u.signin_expires = expires; u.must_set_pw = true; persist(); }
    return rowsOf([]);
  }
  if (q.startsWith('update gc_users set signin_hash') && !q.includes('must_set_pw')) {
    const [hash, expires, lower] = params;
    const u = db.users.find(u => u.username_lower === lower);
    if (u) { u.signin_hash = hash; u.signin_expires = expires; persist(); }
    return rowsOf([]);
  }
  if (q.startsWith('update gc_users set signin_hash=null')) {
    const u = db.users.find(u => u.username_lower === params[0]);
    if (u) { u.signin_hash = null; u.signin_expires = null; persist(); }
    return rowsOf([]);
  }
  if (q.startsWith('delete from gc_users')) {
    db.users = db.users.filter(u => u.username_lower !== params[0]);
    persist(); return rowsOf([]);
  }

  /* ── gc_sessions ─────────────────────────────────────────────── */
  if (q.startsWith('insert into gc_sessions')) {
    const [token, username, created_at] = params;
    db.sessions.push({ token, username, created_at });
    persist(); return rowsOf([]);
  }
  if (q.startsWith('select username from gc_sessions')) {
    const [token, minTime] = params;
    const s = db.sessions.find(s => s.token === token && s.created_at > minTime);
    return rowsOf(s ? [{ username: s.username }] : []);
  }
  if (q.startsWith('delete from gc_sessions where token')) {
    db.sessions = db.sessions.filter(s => s.token !== params[0]);
    persist(); return rowsOf([]);
  }
  if (q.startsWith('delete from gc_sessions where username')) {
    db.sessions = db.sessions.filter(s => s.username !== params[0]);
    persist(); return rowsOf([]);
  }
  if (q.startsWith('delete from gc_sessions where created_at')) {
    db.sessions = db.sessions.filter(s => s.created_at >= params[0]);
    persist(); return rowsOf([]);
  }

  /* ── gc_state ─────────────────────────────────────────────────── */
  if (q.startsWith("select value from gc_state where key")) {
    const val = db.state[params[0]];
    return rowsOf(val !== undefined ? [{ value: val }] : []);
  }
  if (q.startsWith('insert into gc_state') && q.includes('on conflict (key) do update')) {
    db.state[params[0]] = params[1]; persist(); return rowsOf([]);
  }
  if (q.startsWith('insert into gc_state') && q.includes('on conflict (key) do nothing')) {
    if (db.state[params[0]] === undefined) { db.state[params[0]] = params[1]; persist(); }
    return rowsOf([]);
  }
  if (q.startsWith('delete from gc_state where key')) {
    delete db.state[params[0]]; persist(); return rowsOf([]);
  }

  /* ── gc_events ───────────────────────────────────────────────── */
  if (q.startsWith('insert into gc_events')) {
    const [id, owner, label, type, data, created_at, updated_at] = params;
    db.events.push({ id, owner, label, type, data, created_at, updated_at });
    persist(); return rowsOf([]);
  }
  if (q.startsWith('select id, label, type, created_at, updated_at from gc_events where owner')) {
    const rows = db.events.filter(e => e.owner === params[0])
      .sort((a, b) => b.updated_at - a.updated_at)
      .map(e => ({ id: e.id, label: e.label, type: e.type, created_at: e.created_at, updated_at: e.updated_at }));
    return rowsOf(rows);
  }
  if (q.startsWith('select * from gc_events where id')) {
    const e = db.events.find(e => e.id === params[0] && e.owner === params[1]);
    return rowsOf(e ? [e] : []);
  }
  if (q.startsWith('select id from gc_events where id')) {
    const e = db.events.find(e => e.id === params[0] && e.owner === params[1]);
    return rowsOf(e ? [{ id: e.id }] : []);
  }
  if (q.startsWith('select label, type, data from gc_events')) {
    const e = db.events.find(e => e.id === params[0]);
    return rowsOf(e ? [{ label: e.label, type: e.type, data: e.data }] : []);
  }
  if (q.startsWith('update gc_events set label')) {
    const [label, type, data, updated_at, id, owner] = params;
    const e = db.events.find(e => e.id === id && e.owner === owner);
    if (!e) return rowsOf([]);
    if (label) e.label = label;
    if (type) e.type = type;
    e.data = data; e.updated_at = updated_at;
    persist(); return rowsOf([{ id: e.id }]);
  }
  if (q.startsWith('delete from gc_events')) {
    db.events = db.events.filter(e => !(e.id === params[0] && e.owner === params[1]));
    persist(); return rowsOf([]);
  }

  /* ── gc_profiles ─────────────────────────────────────────────── */
  if (q.startsWith('select data from gc_profiles')) {
    const p = db.profiles[params[0]];
    return rowsOf(p ? [{ data: p.data }] : []);
  }
  if (q.startsWith('insert into gc_profiles')) {
    const [username, data, updated_at] = params;
    db.profiles[username] = { data, updated_at };
    persist(); return rowsOf([]);
  }

  /* ── gc_files ────────────────────────────────────────────────── */
  if (q.startsWith('insert into gc_files')) {
    const [id, owner, event_id, name, mime, size, data, created_at] = params;
    db.files.push({ id, owner, event_id, name, mime, size, data, created_at });
    persist(); return rowsOf([]);
  }
  if (q.startsWith('select name, mime, data from gc_files')) {
    const f = db.files.find(f => f.id === params[0]);
    return rowsOf(f ? [{ name: f.name, mime: f.mime, data: f.data }] : []);
  }
  if (q.startsWith('delete from gc_files')) {
    db.files = db.files.filter(f => !(f.id === params[0] && f.owner === params[1]));
    persist(); return rowsOf([]);
  }

  console.warn('localdb: unhandled query:', q.slice(0, 120));
  return rowsOf([]);
}

module.exports = { query };
