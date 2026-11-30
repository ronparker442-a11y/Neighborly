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
addCol('posts', 'group_id', 'INTEGER');
addCol('users', 'recovery', "TEXT NOT NULL DEFAULT ''");
db.exec(`
CREATE TABLE IF NOT EXISTS grps (id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', owner_id INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS grp_members (group_id INTEGER NOT NULL, user_id INTEGER NOT NULL, joined INTEGER NOT NULL, PRIMARY KEY (group_id, user_id));
CREATE INDEX IF NOT EXISTS posts_group ON posts(group_id, created);
`);

addCol('grps', 'cover', "TEXT NOT NULL DEFAULT ''");
addCol('grps', 'rules', "TEXT NOT NULL DEFAULT ''");
db.exec('CREATE TABLE IF NOT EXISTS grp_invites (group_id INTEGER NOT NULL, user_id INTEGER NOT NULL, invited_by INTEGER NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (group_id, user_id))');
db.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)');
// Use the SECRET env var if set; otherwise create one once and keep it in the database so logins survive restarts.
function getSecret() {
  if (process.env.SECRET) return process.env.SECRET;
  const row = db.prepare("SELECT v FROM meta WHERE k='secret'").get();
  if (row) return row.v;
  const v = crypto.randomBytes(32).toString('hex');
  db.prepare("INSERT INTO meta (k,v) VALUES ('secret',?)").run(v);
  return v;
}
const SECRET = getSecret();
const sign = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const makeToken = (id, days = 1) => { const p = `${id}.${Date.now() + days * 864e5}`; return `${p}.${sign(p)}`; };
function readToken(t = '') {
  const [id, exp, sig] = t.split('.');
  if (!sig || sign(`${id}.${exp}`) !== sig || Date.now() > +exp) return null;
  return +id;
}
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) => `${salt}:${crypto.scryptSync(pw, salt, 64).toString('hex')}`;
const verify = (pw, stored) => { const [salt, h] = stored.split(':'); return crypto.timingSafeEqual(Buffer.from(h, 'hex'), crypto.scryptSync(pw, salt, 64)); };

const app = express();
app.set('trust proxy', 1);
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

// Simple in-memory limiter: 8 failed attempts per 15 minutes per key.
const tries = new Map();
const blocked = (key) => { const now = Date.now(), t = (tries.get(key) || []).filter((x) => now - x < 15 * 60e3); tries.set(key, t); return t.length >= 8; };
const strike = (key) => tries.set(key, [...(tries.get(key) || []), Date.now()]);
// Recovery codes replace "email me a reset link": shown once at signup, stored only as a hash.
const norm = (c) => String(c || '').toLowerCase().replace(/[^0-9a-f]/g, '');
const newCode = () => crypto.randomBytes(8).toString('hex').match(/.{4}/g).join('-');
const days = (b) => (b.remember ? 30 : 1);

app.post('/api/register', (req, res) => {
  const name = clean(req.body.name, 60), email = clean(req.body.email, 120).toLowerCase(), pw = String(req.body.password || '');
  if (!name || !/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) return res.status(400).json({ error: 'Enter a name, a valid email, and a password of 8+ characters.' });
  const code = newCode();
  try {
    const r = db.prepare('INSERT INTO users (name,email,pass,created,recovery) VALUES (?,?,?,?,?)').run(name, email, hash(pw), Date.now(), hash(norm(code)));
    res.json({ token: makeToken(r.lastInsertRowid, days(req.body)), recoveryCode: code, user: { id: r.lastInsertRowid, name, email } });
  } catch { res.status(409).json({ error: 'That email is already registered.' }); }
});

app.post('/api/login', (req, res) => {
  const email = clean(req.body.email, 120).toLowerCase(), key = `login:${req.ip}:${email}`;
  if (blocked(key)) return res.status(429).json({ error: 'Too many tries. Please wait 15 minutes.' });
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !verify(String(req.body.password || ''), u.pass)) { strike(key); return res.status(401).json({ error: 'Wrong email or password.' }); }
  res.json({ token: makeToken(u.id, days(req.body)), user: { id: u.id, name: u.name, email: u.email } });
});

app.post('/api/reset', (req, res) => {
  const email = clean(req.body.email, 120).toLowerCase(), key = `reset:${req.ip}:${email}`;
  if (blocked(key)) return res.status(429).json({ error: 'Too many tries. Please wait 15 minutes.' });
  const pw = String(req.body.password || '');
  if (pw.length < 8) return res.status(400).json({ error: 'Choose a new password of 8+ characters.' });
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !u.recovery || !verify(norm(req.body.code), u.recovery)) { strike(key); return res.status(400).json({ error: "That email and recovery code don't match." }); }
  const code = newCode();
  db.prepare('UPDATE users SET pass=?, recovery=? WHERE id=?').run(hash(pw), hash(norm(code)), u.id);
  res.json({ ok: true, recoveryCode: code });
});

app.post('/api/me/recovery', auth, (req, res) => {
  const code = newCode();
  db.prepare('UPDATE users SET recovery=? WHERE id=?').run(hash(norm(code)), req.user.id);
  res.json({ recoveryCode: code });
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

const isMember = (gid, uid) => !!db.prepare('SELECT 1 FROM grp_members WHERE group_id=? AND user_id=?').get(gid, uid);
const postRows = (where, params) => db.prepare(`
  SELECT p.id, p.body, p.created, p.images, p.event, u.id AS author_id, u.name AS author, u.avatar AS author_avatar,
    (SELECT COUNT(*) FROM likes WHERE post_id=p.id) AS likes,
    (SELECT COUNT(*) FROM likes WHERE post_id=p.id AND user_id=@me) AS liked,
    (SELECT COUNT(*) FROM comments WHERE post_id=p.id) AS comments,
    (SELECT COUNT(*) FROM going WHERE post_id=p.id) AS going,
    (SELECT COUNT(*) FROM going WHERE post_id=p.id AND user_id=@me) AS going_me
  FROM posts p JOIN users u ON u.id=p.user_id
  WHERE ${where} ORDER BY p.created DESC LIMIT 50`).all(params)
  .map(({ images, event, liked, going_me, ...r }) => ({ ...r, images: JSON.parse(images), event: event ? JSON.parse(event) : null, liked: !!liked, goingMe: !!going_me }));

// Feed = my posts + accepted friends' posts (group posts stay inside their groups), newest first.
app.get('/api/feed', auth, (req, res) => {
  res.json(postRows(`p.group_id IS NULL AND (p.user_id=@me OR p.user_id IN (
    SELECT CASE WHEN a=@me THEN b ELSE a END FROM friendships WHERE status='accepted' AND (a=@me OR b=@me)))`, { me: req.user.id }));
});

app.get('/api/groups/:id/feed', auth, (req, res) => {
  if (!isMember(req.params.id, req.user.id)) return res.status(403).json({ error: 'Join this group to see its posts.' });
  res.json(postRows('p.group_id=@g', { me: req.user.id, g: +req.params.id }));
});

app.post('/api/posts', auth, (req, res) => {
  const b = req.body, body = clean(b.body, 2000);
  const images = (Array.isArray(b.images) ? b.images : []).map((s) => jpeg(s, 150000)).filter(Boolean).slice(0, 4);
  let event = null, gid = null;
  if (b.groupId) {
    gid = +b.groupId;
    if (!isMember(gid, req.user.id)) return res.status(403).json({ error: 'Join this group to post in it.' });
  }
  if (b.event) {
    const title = clean(b.event.title, 100), when = Number(b.event.when), where = clean(b.event.where, 100);
    if (!title || !when) return res.status(400).json({ error: 'Add an event name and a date.' });
    event = JSON.stringify({ title, when, where });
  }
  if (!body && !event && !images.length) return res.status(400).json({ error: 'Write something first.' });
  db.prepare('INSERT INTO posts (user_id,body,created,images,event,group_id) VALUES (?,?,?,?,?,?)').run(req.user.id, body, Date.now(), JSON.stringify(images), event, gid);
  res.json({ ok: true });
});

// Likes, RSVPs and comments on a group post are only for members of that group.
app.use('/api/posts/:id', auth, (req, res, next) => {
  const p = db.prepare('SELECT group_id FROM posts WHERE id=?').get(req.params.id);
  if (!p) return res.status(404).json({ error: 'Not found.' });
  if (p.group_id && !isMember(p.group_id, req.user.id)) return res.status(403).json({ error: 'Join this group first.' });
  next();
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

// Groups: anyone can create one; names and descriptions are public, posts are for members only.
const groupInfo = (id, me) => {
  const g = db.prepare(`SELECT g.id, g.name, g.description, g.rules, g.cover, g.created, g.owner_id,
    (SELECT name FROM users WHERE id=g.owner_id) AS ownerName,
    (SELECT COUNT(*) FROM grp_members WHERE group_id=g.id) AS memberCount,
    (SELECT COUNT(*) FROM grp_members WHERE group_id=g.id AND user_id=?) AS member FROM grps g WHERE g.id=?`).get(me, id);
  return g && { id: g.id, name: g.name, description: g.description, rules: g.rules, cover: g.cover, created: g.created, ownerId: g.owner_id, ownerName: g.ownerName, memberCount: g.memberCount, member: !!g.member, owner: g.owner_id === me };
};
app.post('/api/groups', auth, (req, res) => {
  const name = clean(req.body.name, 60), description = clean(req.body.description, 300);
  if (!name) return res.status(400).json({ error: 'Give your group a name.' });
  const r = db.prepare('INSERT INTO grps (name,description,owner_id,created) VALUES (?,?,?,?)').run(name, description, req.user.id, Date.now());
  db.prepare('INSERT INTO grp_members (group_id,user_id,joined) VALUES (?,?,?)').run(r.lastInsertRowid, req.user.id, Date.now());
  res.json(groupInfo(r.lastInsertRowid, req.user.id));
});
app.get('/api/groups', auth, (req, res) => {
  res.json(db.prepare('SELECT id FROM grps ORDER BY created DESC LIMIT 100').all().map((r) => groupInfo(r.id, req.user.id)));
});
app.get('/api/groups/:id', auth, (req, res) => {
  const g = groupInfo(+req.params.id, req.user.id);
  if (!g) return res.status(404).json({ error: 'Group not found.' });
  const members = db.prepare('SELECT u.id, u.name, u.avatar FROM grp_members m JOIN users u ON u.id=m.user_id WHERE m.group_id=? ORDER BY m.joined LIMIT 100').all(g.id);
  res.json({ ...g, members: members.map((m) => ({ ...m, admin: m.id === g.ownerId })) });
});
// Invitations: members can invite their own friends; the invited person accepts (joins) or declines from the Groups page.
const areFriends = (a, b) => !!db.prepare("SELECT 1 FROM friendships WHERE status='accepted' AND ((a=? AND b=?) OR (a=? AND b=?))").get(a, b, b, a);
app.get('/api/invites', auth, (req, res) => {
  res.json(db.prepare('SELECT g.id, g.name, g.description, u.name AS invitedBy FROM grp_invites i JOIN grps g ON g.id=i.group_id JOIN users u ON u.id=i.invited_by WHERE i.user_id=? ORDER BY i.created DESC').all(req.user.id));
});
app.get('/api/groups/:id/invitable', auth, (req, res) => {
  const me = req.user.id, gid = +req.params.id;
  if (!isMember(gid, me)) return res.status(403).json({ error: 'Join this group to invite friends.' });
  res.json(db.prepare(`SELECT u.id, u.name, u.avatar, (SELECT COUNT(*) FROM grp_invites WHERE group_id=@g AND user_id=u.id) AS invited
    FROM users u WHERE u.id IN (SELECT CASE WHEN a=@me THEN b ELSE a END FROM friendships WHERE status='accepted' AND (a=@me OR b=@me))
    AND u.id NOT IN (SELECT user_id FROM grp_members WHERE group_id=@g) ORDER BY u.name`).all({ me, g: gid }).map((u) => ({ ...u, invited: !!u.invited })));
});
app.post('/api/groups/:id/invite', auth, (req, res) => {
  const me = req.user.id, gid = +req.params.id, uid = +req.body.userId;
  if (!isMember(gid, me)) return res.status(403).json({ error: 'Join this group to invite friends.' });
  if (!uid || !areFriends(me, uid)) return res.status(400).json({ error: 'You can only invite your friends.' });
  if (isMember(gid, uid)) return res.status(400).json({ error: 'They are already in this group.' });
  db.prepare('INSERT OR IGNORE INTO grp_invites (group_id,user_id,invited_by,created) VALUES (?,?,?,?)').run(gid, uid, me, Date.now());
  res.json({ ok: true });
});
app.post('/api/groups/:id/invite/decline', auth, (req, res) => {
  db.prepare('DELETE FROM grp_invites WHERE group_id=? AND user_id=?').run(req.params.id, req.user.id);
  res.json({ ok: true });
});
app.put('/api/groups/:id', auth, (req, res) => {
  const g = groupInfo(+req.params.id, req.user.id), b = req.body;
  if (!g) return res.status(404).json({ error: 'Group not found.' });
  if (!g.owner) return res.status(403).json({ error: 'Only the group owner can edit it.' });
  const name = clean(b.name, 60);
  if (!name) return res.status(400).json({ error: 'Give your group a name.' });
  const set = { name, description: clean(b.description, 300), rules: clean(b.rules, 1000) };
  if ('cover' in b) set.cover = jpeg(b.cover, 300000);
  db.prepare(`UPDATE grps SET ${Object.keys(set).map((k) => `${k}=@${k}`).join(',')} WHERE id=@id`).run({ ...set, id: g.id });
  res.json(groupInfo(g.id, req.user.id));
});
app.post('/api/groups/:id/join', auth, (req, res) => {
  if (!groupInfo(+req.params.id, req.user.id)) return res.status(404).json({ error: 'Group not found.' });
  db.prepare('INSERT OR IGNORE INTO grp_members (group_id,user_id,joined) VALUES (?,?,?)').run(req.params.id, req.user.id, Date.now());
  db.prepare('DELETE FROM grp_invites WHERE group_id=? AND user_id=?').run(req.params.id, req.user.id);
  res.json({ ok: true });
});
app.delete('/api/groups/:id/join', auth, (req, res) => {
  const g = groupInfo(+req.params.id, req.user.id);
  if (!g) return res.status(404).json({ error: 'Group not found.' });
  if (g.owner) return res.status(400).json({ error: "Owners can't leave. Delete the group instead." });
  db.prepare('DELETE FROM grp_members WHERE group_id=? AND user_id=?').run(req.params.id, req.user.id);
  res.json({ ok: true });
});
app.delete('/api/groups/:id', auth, (req, res) => {
  const g = groupInfo(+req.params.id, req.user.id);
  if (!g) return res.status(404).json({ error: 'Group not found.' });
  if (!g.owner) return res.status(403).json({ error: 'Only the group owner can delete it.' });
  db.transaction(() => {
    const ids = 'SELECT id FROM posts WHERE group_id=?';
    for (const t of ['likes', 'going', 'comments']) db.prepare(`DELETE FROM ${t} WHERE post_id IN (${ids})`).run(g.id);
    db.prepare('DELETE FROM posts WHERE group_id=?').run(g.id);
    db.prepare('DELETE FROM grp_members WHERE group_id=?').run(g.id);
    db.prepare('DELETE FROM grp_invites WHERE group_id=?').run(g.id);
    db.prepare('DELETE FROM grps WHERE id=?').run(g.id);
  })();
  res.json({ ok: true });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Neighborly running at http://localhost:${port}`));
