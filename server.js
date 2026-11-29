const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');

const db = new Database(process.env.DB || 'data.db');
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY, post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS likes (post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY (post_id, user_id));
CREATE TABLE IF NOT EXISTS going (post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY (post_id, user_id));
CREATE TABLE IF NOT EXISTS friendships (a INTEGER NOT NULL, b INTEGER NOT NULL, status TEXT NOT NULL, PRIMARY KEY (a, b));
CREATE INDEX IF NOT EXISTS posts_user ON posts(user_id, created);
`);
// Adds columns to databases created by earlier versions; errors mean the column already exists.
const addCol = (t, c, d) => { try { db.exec(`ALTER TABLE ${t} ADD COLUMN ${c} ${d}`); } catch {} };
['avatar', 'cover', 'bio', 'birthday', 'status', 'gender', 'work_title', 'work_place'].forEach((c) => addCol('users', c, "TEXT NOT NULL DEFAULT ''"));
addCol('posts', 'images', "TEXT NOT NULL DEFAULT '[]'");
addCol('posts', 'event', 'TEXT');

const SECRET = process.env.SECRET || crypto.randomBytes(32).toString('hex');
const sign = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const makeToken = (id) => { const p = `${id}.${Date.now() + 7 * 864e5}`; return `${p}.${sign(p)}`; };
function readToken(t = '') {
  const [id, exp, sig] = t.split('.');
  if (!sig || sign(`${id}.${exp}`) !== sig || Date.now() > +exp) return null;
  return +id;
}
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) => `${salt}:${crypto.scryptSync(pw, salt, 64).toString('hex')}`;
const verify = (pw, stored) => { const [salt, h] = stored.split(':'); return crypto.timingSafeEqual(Buffer.from(h, 'hex'), crypto.scryptSync(pw, salt, 64)); };

const app = express();
app.use(express.json({ limit: '6mb' }));
app.use(express.static('public'));

const auth = (req, res, next) => {
  const id = readToken((req.headers.authorization || '').replace('Bearer ', ''));
  const u = id && db.prepare('SELECT id, name, email FROM users WHERE id=?').get(id);
  if (!u) return res.status(401).json({ error: 'Please sign in.' });
  req.user = u; next();
};
const clean = (s, max) => String(s || '').trim().slice(0, max);
// Photos arrive as JPEG data URLs the browser has already shrunk; anything else is dropped.
const JPEG = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/;
const jpeg = (s, max) => (typeof s === 'string' && s.length <= max && JPEG.test(s) ? s : '');

const profile = (id) => {
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(id);
  return { id: u.id, name: u.name, bio: u.bio, avatar: u.avatar, cover: u.cover, birthday: u.birthday, status: u.status, gender: u.gender, workTitle: u.work_title, workPlace: u.work_place };
};

app.post('/api/register', (req, res) => {
  const name = clean(req.body.name, 60), email = clean(req.body.email, 120).toLowerCase(), pw = String(req.body.password || '');
  if (!name || !/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) return res.status(400).json({ error: 'Enter a name, a valid email, and a password of 8+ characters.' });
  try {
    const r = db.prepare('INSERT INTO users (name,email,pass,created) VALUES (?,?,?,?)').run(name, email, hash(pw), Date.now());
    res.json({ token: makeToken(r.lastInsertRowid), user: { id: r.lastInsertRowid, name, email } });
  } catch { res.status(409).json({ error: 'That email is already registered.' }); }
});

app.post('/api/login', (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(clean(req.body.email, 120).toLowerCase());
  if (!u || !verify(String(req.body.password || ''), u.pass)) return res.status(401).json({ error: 'Wrong email or password.' });
  res.json({ token: makeToken(u.id), user: { id: u.id, name: u.name, email: u.email } });
});

app.get('/api/me', auth, (req, res) => res.json(profile(req.user.id)));

app.put('/api/me', auth, (req, res) => {
  const b = req.body, name = clean(b.name, 60);
  if (!name) return res.status(400).json({ error: 'Enter a name.' });
  const set = { name, bio: clean(b.bio, 300), birthday: clean(b.birthday, 10), status: clean(b.status, 40), gender: clean(b.gender, 40), work_title: clean(b.workTitle, 60), work_place: clean(b.workPlace, 60) };
  if ('avatar' in b) set.avatar = jpeg(b.avatar, 60000);
  if ('cover' in b) set.cover = jpeg(b.cover, 300000);
  db.prepare(`UPDATE users SET ${Object.keys(set).map((k) => `${k}=@${k}`).join(',')} WHERE id=@id`).run({ ...set, id: req.user.id });
  res.json(profile(req.user.id));
});

// Feed = my posts + accepted friends' posts, newest first (a "fan-out on read" feed).
app.get('/api/feed', auth, (req, res) => {
  const rows = db.prepare(`
    SELECT p.id, p.body, p.created, p.images, p.event, u.id AS author_id, u.name AS author, u.avatar AS author_avatar,
      (SELECT COUNT(*) FROM likes WHERE post_id=p.id) AS likes,
      (SELECT COUNT(*) FROM likes WHERE post_id=p.id AND user_id=@me) AS liked,
      (SELECT COUNT(*) FROM comments WHERE post_id=p.id) AS comments,
      (SELECT COUNT(*) FROM going WHERE post_id=p.id) AS going,
      (SELECT COUNT(*) FROM going WHERE post_id=p.id AND user_id=@me) AS going_me
    FROM posts p JOIN users u ON u.id=p.user_id
    WHERE p.user_id=@me OR p.user_id IN (
      SELECT CASE WHEN a=@me THEN b ELSE a END FROM friendships WHERE status='accepted' AND (a=@me OR b=@me))
    ORDER BY p.created DESC LIMIT 50`).all({ me: req.user.id });
  res.json(rows.map(({ images, event, liked, going_me, ...r }) => ({ ...r, images: JSON.parse(images), event: event ? JSON.parse(event) : null, liked: !!liked, goingMe: !!going_me })));
});

app.post('/api/posts', auth, (req, res) => {
  const b = req.body, body = clean(b.body, 2000);
  const images = (Array.isArray(b.images) ? b.images : []).map((s) => jpeg(s, 150000)).filter(Boolean).slice(0, 4);
  let event = null;
  if (b.event) {
    const title = clean(b.event.title, 100), when = Number(b.event.when), where = clean(b.event.where, 100);
    if (!title || !when) return res.status(400).json({ error: 'Add an event name and a date.' });
    event = JSON.stringify({ title, when, where });
  }
  if (!body && !event && !images.length) return res.status(400).json({ error: 'Write something first.' });
  db.prepare('INSERT INTO posts (user_id,body,created,images,event) VALUES (?,?,?,?,?)').run(req.user.id, body, Date.now(), JSON.stringify(images), event);
  res.json({ ok: true });
});

const toggle = (table) => (req, res) => {
  const args = [req.params.id, req.user.id];
  const del = db.prepare(`DELETE FROM ${table} WHERE post_id=? AND user_id=?`).run(...args);
  if (!del.changes) db.prepare(`INSERT OR IGNORE INTO ${table} (post_id,user_id) VALUES (?,?)`).run(...args);
  res.json({ on: !del.changes });
};
app.post('/api/posts/:id/like', auth, toggle('likes'));
app.post('/api/posts/:id/going', auth, toggle('going'));

app.get('/api/posts/:id/comments', auth, (req, res) => {
  res.json(db.prepare('SELECT c.id, c.body, c.created, u.name AS author, u.avatar AS avatar FROM comments c JOIN users u ON u.id=c.user_id WHERE post_id=? ORDER BY c.created').all(req.params.id));
});
app.post('/api/posts/:id/comments', auth, (req, res) => {
  const body = clean(req.body.body, 1000);
  if (!body) return res.status(400).json({ error: 'Write a comment first.' });
  db.prepare('INSERT INTO comments (post_id,user_id,body,created) VALUES (?,?,?,?)').run(req.params.id, req.user.id, body, Date.now());
  res.json({ ok: true });
});

// People + relationship state: none | sent | received | friends
app.get('/api/people', auth, (req, res) => {
  const me = req.user.id, q = `%${clean(req.query.q, 40)}%`;
  const users = db.prepare('SELECT id, name, avatar FROM users WHERE id!=? AND name LIKE ? ORDER BY name LIMIT 30').all(me, q);
  const fs = db.prepare('SELECT * FROM friendships WHERE a=? OR b=?').all(me, me);
  res.json(users.map((u) => {
    const f = fs.find((x) => x.a === u.id || x.b === u.id);
    const status = !f ? 'none' : f.status === 'accepted' ? 'friends' : f.a === me ? 'sent' : 'received';
    return { ...u, status };
  }));
});
app.post('/api/friends/:id', auth, (req, res) => {
  const me = req.user.id, other = +req.params.id;
  if (other === me) return res.status(400).json({ error: "You can't friend yourself." });
  const incoming = db.prepare("UPDATE friendships SET status='accepted' WHERE a=? AND b=? AND status='pending'").run(other, me);
  if (!incoming.changes) db.prepare("INSERT OR IGNORE INTO friendships (a,b,status) VALUES (?,?,'pending')").run(me, other);
  res.json({ ok: true });
});
app.delete('/api/friends/:id', auth, (req, res) => {
  db.prepare('DELETE FROM friendships WHERE (a=? AND b=?) OR (a=? AND b=?)').run(req.user.id, req.params.id, req.params.id, req.user.id);
  res.json({ ok: true });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Neighborly running at http://localhost:${port}`));
