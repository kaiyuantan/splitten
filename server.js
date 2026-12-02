'use strict';
// Ugh, the server. Auth, validation, money math... all of it falls on me. Honestly, so unfair!
const express = require('express');
const crypto = require('node:crypto');
const path = require('node:path');
const { promisify } = require('node:util');
const { db, tx } = require('./db');

const scrypt = promisify(crypto.scrypt);

const MAX_USERS = 10;
const MAX_MEMBERS = 10;
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_AMOUNT_CENTS = 1_000_000_000; // 10 million SGD. If you need more, go see an accountant, baka.
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const AUDIT_KEEP = 1000; // newest audit rows kept per group. Older ones get pruned, baka log.

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '20kb' }));

// Express 5 leaves req.body undefined when there's no body. Hmph. Normalise it.
app.use((req, res, next) => {
  if (req.body === undefined) req.body = {};
  next();
});

// Host allowlist: stops DNS-rebinding, where some evil website points its own domain at
// 127.0.0.1 so the victim's browser talks to this local server. Ugh, the internet is awful.
// Set ALLOWED_HOSTS=example.com,other.com if you ever serve this from a real hostname.
const ALLOWED_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '[::1]',
  ...(process.env.ALLOWED_HOSTS || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean),
]);

function hostnameOf(hostHeader) {
  const m = String(hostHeader || '').toLowerCase().match(/^(\[[^\]]+\]|[^:]+)(?::\d+)?$/);
  return m ? m[1] : '';
}

app.use((req, res, next) => {
  if (!ALLOWED_HOSTS.has(hostnameOf(req.headers.host))) {
    return res.status(400).json({ error: 'Unexpected Host header.' });
  }
  next();
});

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
      "font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  );
  if (res.req.secure || process.env.COOKIE_SECURE === '1') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
});

// CSRF defence in depth, on top of SameSite=Strict cookies: any state-changing request
// must come from this very site (Origin / Sec-Fetch-Site) and, if it has a body, be JSON.
app.use((req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const origin = req.headers.origin;
  if (origin) {
    let sameHost = false;
    try {
      sameHost = new URL(origin).host === req.headers.host;
    } catch {
      /* malformed Origin counts as cross-origin */
    }
    if (!sameHost) return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }
  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }
  if (Number(req.headers['content-length'] || 0) > 0 && !req.is('application/json')) {
    return res.status(415).json({ error: 'Send JSON.' });
  }
  next();
});

/* ---------------------------------------------------------------- helpers */

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

// Used to burn the same CPU time when the username doesn't exist, so response
// timing doesn't leak which usernames are real. Yes, I thought of that. You're welcome. Not that I care.
const DUMMY_HASH = `scrypt$${'00'.repeat(16)}$${'00'.repeat(64)}`;

async function verifyPassword(stored, password) {
  const [scheme, saltHex, hashHex] = String(stored).split('$');
  if (scheme !== 'scrypt' || !saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, 'hex');
  const actual = await scrypt(password, Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

// Tiny in-memory brute-force guard. Failures only, so normal people aren't punished.
const failures = new Map();
const WINDOW_MS = 15 * 60 * 1000;

function recent(key) {
  const now = Date.now();
  const list = (failures.get(key) || []).filter((t) => now - t < WINDOW_MS);
  if (list.length) failures.set(key, list);
  else failures.delete(key);
  return list;
}
function checkLimit(key, max = 10) {
  if (recent(key).length >= max) {
    throw new HttpError(429, 'Too many failed attempts. Try again in a few minutes.');
  }
}
function recordFailure(key) {
  const list = recent(key);
  list.push(Date.now());
  failures.set(key, list);
  // Bound memory: if someone floods us with unique keys, drop the oldest one (Map keeps insertion order).
  if (failures.size > 10000) failures.delete(failures.keys().next().value);
}
setInterval(() => {
  for (const key of [...failures.keys()]) recent(key);
}, WINDOW_MS).unref();

function startSession(res, userId) {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').run(
    sha256(token),
    userId,
    Date.now() + SESSION_MS
  );
  res.setHeader('Set-Cookie', `sid=${token}; ${cookieFlags(res)}; Max-Age=${SESSION_MS / 1000}`);
}

// HttpOnly (no JS access), SameSite=Strict (never sent cross-site), Secure when served over HTTPS.
function cookieFlags(res) {
  const secure = res.req.secure || process.env.COOKIE_SECURE === '1';
  return `HttpOnly; SameSite=Strict; Path=/${secure ? '; Secure' : ''}`;
}

// Expired sessions get swept hourly, not only when somebody logs in.
setInterval(() => {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
}, 60 * 60 * 1000).unref();

function requireObject(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Expected a JSON object.');
  }
  return body;
}

function validDate(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

function parseId(value) {
  const n = Number(value);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function randomCode() {
  let code = '';
  for (let i = 0; i < 8; i++) code += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
  return code;
}

// A code no group is using right now. Collisions are practically impossible, but the column is UNIQUE, so check anyway.
function freshInviteCode() {
  let code = randomCode();
  while (db.prepare('SELECT 1 FROM expense_groups WHERE invite_code = ?').get(code)) code = randomCode();
  return code;
}

/* ------------------------------------------------------------- middleware */

app.use('/api', (req, res, next) => {
  req.user = null;
  const token = parseCookies(req.headers.cookie).sid;
  if (token) {
    const row = db
      .prepare(
        `SELECT u.id, u.username, s.expires_at
           FROM sessions s JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ?`
      )
      .get(sha256(token));
    if (row && row.expires_at > Date.now()) req.user = { id: row.id, username: row.username };
  }
  next();
});

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Please log in.' });
  next();
}

// The privacy rule lives here: no login -> 401, logged in but not in the group -> 403.
function requireMember(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Please log in.' });
  const group = db
    .prepare(
      `SELECT g.id, g.name, g.invite_code, g.invite_expires_at, g.created_by
         FROM members m JOIN expense_groups g ON g.id = m.group_id
        WHERE m.user_id = ?`
    )
    .get(req.user.id);
  if (!group) return res.status(403).json({ error: 'Join the group first.' });
  req.group = group;
  next();
}

// The owner is whoever created the group (expense_groups.created_by), or whoever they handed it to.
function requireOwner(req, res, next) {
  if (req.group.created_by !== req.user.id) return res.status(403).json({ error: 'Only the group owner can do that.' });
  next();
}

// Writes one audit row. Call it INSIDE tx(), so the row commits or rolls back with the change.
// Never put invite codes, passwords or tokens in a summary.
function audit(groupId, actorId, action, expenseId, summary) {
  db.prepare(
    'INSERT INTO audit_log (group_id, actor_user_id, action, expense_id, summary) VALUES (?, ?, ?, ?, ?)'
  ).run(groupId, actorId, action, expenseId ?? null, summary);
  // Prune this group's rows to the newest AUDIT_KEEP. OFFSET finds the oldest row we keep; anything at or below it goes.
  db.prepare(
    `DELETE FROM audit_log WHERE group_id = ? AND id <= (
       SELECT id FROM audit_log WHERE group_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`
  ).run(groupId, groupId, AUDIT_KEEP);
}

function centsText(cents) {
  return `S$${(cents / 100).toFixed(2)}`;
}

// Someone who has ever been in this group's money history (paid, or owed a share), even if they've left.
function hasHistory(groupId, userId) {
  return !!db
    .prepare(
      `SELECT 1 FROM expense_shares s JOIN expenses e ON e.id = s.expense_id
        WHERE e.group_id = ? AND (s.user_id = ? OR e.paid_by = ?) LIMIT 1`
    )
    .get(groupId, userId, userId);
}

// A user in this group right now, or null.
function memberOf(groupId, userId) {
  return db
    .prepare(
      `SELECT u.id, u.username FROM members m JOIN users u ON u.id = m.user_id
        WHERE m.group_id = ? AND m.user_id = ?`
    )
    .get(groupId, userId);
}

function memberList(groupId) {
  return db
    .prepare(
      `SELECT u.id, u.username FROM members m JOIN users u ON u.id = m.user_id
        WHERE m.group_id = ? ORDER BY u.username COLLATE NOCASE`
    )
    .all(groupId);
}

/* ------------------------------------------------------------------- auth */

app.post('/api/register', async (req, res) => {
  const { username, password } = requireObject(req.body);
  if (typeof username !== 'string' || !/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    throw new HttpError(400, 'Username must be 3-20 letters, numbers or underscores.');
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw new HttpError(400, 'Password must be 8-128 characters.');
  }
  if (password.toLowerCase().includes(username.toLowerCase())) {
    throw new HttpError(400, 'Password must not contain your username.');
  }
  // Every sign-up attempt counts, so one address can't hammer scrypt or burn all 10 slots.
  const regKey = `register:${req.ip}`;
  checkLimit(regKey, 30);
  recordFailure(regKey);
  const passwordHash = await hashPassword(password);
  let userId;
  try {
    userId = tx(() => {
      const { n } = db.prepare('SELECT COUNT(*) AS n FROM users').get();
      if (n >= MAX_USERS) throw new HttpError(403, `Sorry, all ${MAX_USERS} spots are taken.`);
      return Number(
        db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(username, passwordHash)
          .lastInsertRowid
      );
    });
  } catch (err) {
    if (/UNIQUE/i.test(String(err.message))) throw new HttpError(409, 'That username is taken.');
    throw err;
  }
  startSession(res, userId);
  res.status(201).json({ user: { id: userId, username } });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = requireObject(req.body);
  if (typeof username !== 'string' || typeof password !== 'string') {
    throw new HttpError(400, 'Username and password are required.');
  }
  // Two buckets: per address+username (stops guessing one account) and per address
  // (stops one attacker rotating through usernames).
  const key = `login:${req.ip}:${username.toLowerCase()}`;
  const ipKey = `login-ip:${req.ip}`;
  checkLimit(key);
  checkLimit(ipKey, 40);
  const fail = () => {
    recordFailure(key);
    recordFailure(ipKey);
    throw new HttpError(401, 'Wrong username or password.');
  };
  // No real password is longer than 128 characters; don't spend scrypt time on a huge one.
  if (password.length > 128) fail();
  const row = db.prepare('SELECT id, username, password_hash FROM users WHERE username = ?').get(username);
  const ok = await verifyPassword(row ? row.password_hash : DUMMY_HASH, password);
  if (!row || !ok) fail();
  failures.delete(key);
  startSession(res, row.id);
  res.json({ user: { id: row.id, username: row.username } });
});

app.post('/api/logout', (req, res) => {
  const token = parseCookies(req.headers.cookie).sid;
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
  res.setHeader('Set-Cookie', `sid=; ${cookieFlags(res)}; Max-Age=0`);
  res.json({ ok: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  const group = db
    .prepare(
      `SELECT g.id, g.name, g.invite_code, g.invite_expires_at, g.created_by
         FROM members m JOIN expense_groups g ON g.id = m.group_id
        WHERE m.user_id = ?`
    )
    .get(req.user.id);
  const groupExists = !!db.prepare('SELECT 1 FROM expense_groups LIMIT 1').get();
  res.json({
    user: req.user,
    group: group ? groupView(group) : null,
    group_exists: groupExists,
  });
});

// Shape a group row for the browser. Expiry goes out as ISO text, or null for "never".
function groupView(g) {
  return {
    id: g.id,
    name: g.name,
    invite_code: g.invite_code,
    invite_expires_at: g.invite_expires_at ? new Date(g.invite_expires_at).toISOString() : null,
    owner_id: g.created_by,
  };
}

/* ---------------------------------------------------------------- account */

app.post('/api/me/password', requireAuth, async (req, res) => {
  const { current_password, new_password } = requireObject(req.body);
  if (typeof current_password !== 'string' || typeof new_password !== 'string') {
    throw new HttpError(400, 'Current and new password are required.');
  }
  // Same rules as registration.
  if (new_password.length < 8 || new_password.length > 128) throw new HttpError(400, 'Password must be 8-128 characters.');
  if (new_password.toLowerCase().includes(req.user.username.toLowerCase())) {
    throw new HttpError(400, 'Password must not contain your username.');
  }
  const key = `password:${req.user.id}`;
  checkLimit(key, 5);
  const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
  const ok = current_password.length <= 128 && (await verifyPassword(row.password_hash, current_password));
  if (!ok) {
    recordFailure(key);
    throw new HttpError(403, 'Your current password is wrong.');
  }
  const passwordHash = await hashPassword(new_password);
  // Every OTHER session dies. The one making this request stays logged in.
  const keepHash = sha256(parseCookies(req.headers.cookie).sid);
  tx(() => {
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(passwordHash, req.user.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(req.user.id, keepHash);
  });
  res.json({ ok: true });
});

// "Log out everywhere": all of this user's sessions, including the current one, plus the cookie.
app.post('/api/me/sessions/revoke-all', requireAuth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(req.user.id);
  res.setHeader('Set-Cookie', `sid=; ${cookieFlags(res)}; Max-Age=0`);
  res.json({ ok: true });
});

/* ------------------------------------------------------------------ group */

app.post('/api/group', requireAuth, (req, res) => {
  const { name } = requireObject(req.body);
  const trimmed = typeof name === 'string' ? name.trim() : '';
  if (trimmed.length < 1 || trimmed.length > 50) throw new HttpError(400, 'Group name must be 1-50 characters.');
  const group = tx(() => {
    if (db.prepare('SELECT 1 FROM members WHERE user_id = ?').get(req.user.id)) {
      throw new HttpError(409, 'You are already in the group.');
    }
    if (db.prepare('SELECT 1 FROM expense_groups LIMIT 1').get()) {
      throw new HttpError(409, 'The group already exists. Ask a member for the invite code.');
    }
    const code = randomCode();
    const id = Number(
      db.prepare('INSERT INTO expense_groups (name, invite_code, created_by) VALUES (?, ?, ?)').run(
        trimmed,
        code,
        req.user.id
      ).lastInsertRowid
    );
    db.prepare('INSERT INTO members (user_id, group_id) VALUES (?, ?)').run(req.user.id, id);
    audit(id, req.user.id, 'group.create', null, `${trimmed} created the group`);
    return { id, name: trimmed, invite_code: code };
  });
  res.status(201).json({ group });
});

app.post('/api/group/join', requireAuth, (req, res) => {
  const { invite_code } = requireObject(req.body);
  const key = `join:${req.user.id}`;
  checkLimit(key, 5);
  const code = typeof invite_code === 'string' ? invite_code.trim().toUpperCase() : '';
  const group = db
    .prepare('SELECT id, name, invite_code, invite_expires_at, created_by FROM expense_groups WHERE invite_code = ?')
    .get(code);
  // An expired code gets the same answer as a wrong one, so nothing leaks about old codes.
  if (!group || (group.invite_expires_at && group.invite_expires_at < Date.now())) {
    recordFailure(key);
    throw new HttpError(404, 'That invite code is not valid.');
  }
  tx(() => {
    if (db.prepare('SELECT 1 FROM members WHERE user_id = ?').get(req.user.id)) {
      throw new HttpError(409, 'You are already in the group.');
    }
    const { n } = db.prepare('SELECT COUNT(*) AS n FROM members WHERE group_id = ?').get(group.id);
    if (n >= MAX_MEMBERS) throw new HttpError(403, `The group is full (${MAX_MEMBERS} members).`);
    db.prepare('INSERT INTO members (user_id, group_id) VALUES (?, ?)').run(req.user.id, group.id);
    audit(group.id, req.user.id, 'member.join', null, `${req.user.username} joined the group`);
  });
  res.json({ group: groupView(group) });
});

app.get('/api/members', requireMember, (req, res) => {
  res.json({ members: memberList(req.group.id) });
});

// Owner only. Generates a new code, so the old one stops working at once.
// Optional expires_in_hours (1-720) makes the new code stop working after that long.
app.post('/api/group/invite/rotate', requireMember, requireOwner, (req, res) => {
  const body = requireObject(req.body);
  let hours = null;
  if (body.expires_in_hours !== undefined && body.expires_in_hours !== null) {
    if (!Number.isSafeInteger(body.expires_in_hours) || body.expires_in_hours < 1 || body.expires_in_hours > 720) {
      throw new HttpError(400, 'Expiry must be a whole number of hours, 1 to 720.');
    }
    hours = body.expires_in_hours;
  }
  const expiresAt = hours ? Date.now() + hours * 60 * 60 * 1000 : null;
  const code = tx(() => {
    const fresh = freshInviteCode();
    db.prepare('UPDATE expense_groups SET invite_code = ?, invite_expires_at = ? WHERE id = ?').run(fresh, expiresAt, req.group.id);
    audit(
      req.group.id,
      req.user.id,
      'invite.rotate',
      null,
      hours ? `Rotated the invite code, expires in ${hours} hours` : 'Rotated the invite code, no expiry'
    );
    return fresh;
  });
  res.json({ invite_code: code, invite_expires_at: expiresAt ? new Date(expiresAt).toISOString() : null });
});

// Any member except the owner. The owner must hand the group to someone else first.
// Expense history stays, and balances of the people who remain don't change.
app.post('/api/group/leave', requireMember, (req, res) => {
  if (req.group.created_by === req.user.id) {
    throw new HttpError(409, 'The owner cannot leave. Make another member the owner first.');
  }
  tx(() => {
    db.prepare('DELETE FROM members WHERE user_id = ? AND group_id = ?').run(req.user.id, req.group.id);
    audit(req.group.id, req.user.id, 'member.leave', null, `${req.user.username} left the group`);
  });
  res.json({ ok: true });
});

// Owner only. Removes the membership, kills that person's sessions everywhere, and changes the
// invite code. Without the new code, the removed person could just rejoin with the old one. Ugh, sneaky!
// Their past expenses and payments stay, so nobody else's balance changes.
app.delete('/api/group/members/:id', requireMember, requireOwner, (req, res) => {
  const userId = parseId(req.params.id);
  if (userId === req.user.id) throw new HttpError(400, 'You cannot remove yourself.');
  const code = tx(() => {
    const target = userId && memberOf(req.group.id, userId);
    if (!target) throw new HttpError(404, 'Member not found.');
    db.prepare('DELETE FROM members WHERE user_id = ? AND group_id = ?').run(userId, req.group.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
    const fresh = freshInviteCode();
    db.prepare('UPDATE expense_groups SET invite_code = ?, invite_expires_at = NULL WHERE id = ?').run(fresh, req.group.id);
    // The summary says the code changed, but never shows the code itself.
    audit(
      req.group.id,
      req.user.id,
      'member.remove',
      null,
      `Removed ${target.username} from the group and changed the invite code`
    );
    return fresh;
  });
  res.json({ ok: true, invite_code: code, invite_expires_at: null });
});

// Owner only. Hands ownership to another current member.
app.post('/api/group/owner', requireMember, requireOwner, (req, res) => {
  const body = requireObject(req.body);
  const userId = parseId(body.user_id);
  if (!userId) throw new HttpError(400, 'Pick a member to hand the group to.');
  if (userId === req.user.id) throw new HttpError(400, 'You already own the group.');
  tx(() => {
    const target = memberOf(req.group.id, userId);
    if (!target) throw new HttpError(400, 'The new owner must be a group member.');
    db.prepare('UPDATE expense_groups SET created_by = ? WHERE id = ?').run(userId, req.group.id);
    audit(req.group.id, req.user.id, 'owner.transfer', null, `Made ${target.username} the group owner`);
  });
  res.json({ ok: true });
});

// Most recent 100 group actions. Members only (the middleware does the 401/403 part).
app.get('/api/audit', requireMember, (req, res) => {
  const entries = db
    .prepare(
      `SELECT a.id, a.action, a.expense_id, a.summary, a.created_at, u.username AS actor_name
         FROM audit_log a JOIN users u ON u.id = a.actor_user_id
        WHERE a.group_id = ?
        ORDER BY a.id DESC
        LIMIT 100`
    )
    .all(req.group.id);
  res.json({ entries });
});

/* --------------------------------------------------------------- expenses */

// Split `total` cents by integer weights using the largest-remainder method, so the shares
// always add up to the total. Ties go to the earlier person (which is what makes equal
// splits hand the spare cents to the first people). Math. Gross.
function allocate(total, weights, weightSum) {
  const shares = weights.map((w) => Math.floor((total * w) / weightSum));
  const remainders = weights.map((w, i) => total * w - shares[i] * weightSum);
  const leftover = total - shares.reduce((a, b) => a + b, 0);
  const order = remainders.map((r, i) => i).sort((a, b) => remainders[b] - remainders[a] || a - b);
  for (let k = 0; k < leftover; k++) shares[order[k]] += 1;
  return shares;
}

function parseExpense(raw, memberIds) {
  const body = requireObject(raw);
  const description = typeof body.description === 'string' ? body.description.trim() : '';
  if (description.length < 1 || description.length > 100) {
    throw new HttpError(400, 'Description must be 1-100 characters.');
  }
  const amount = body.amount_cents;
  if (!Number.isSafeInteger(amount) || amount < 1 || amount > MAX_AMOUNT_CENTS) {
    throw new HttpError(400, 'Amount must be between 0.01 and 10,000,000.00.');
  }
  if (!validDate(body.date)) throw new HttpError(400, 'Date must look like YYYY-MM-DD.');
  const paidBy = parseId(body.paid_by);
  if (!paidBy || !memberIds.has(paidBy)) throw new HttpError(400, 'Payer must be a group member.');
  const type = body.split_type;
  if (!['equal', 'exact', 'percent'].includes(type)) throw new HttpError(400, 'Unknown split type.');

  if (!Array.isArray(body.splits) || body.splits.length < 1 || body.splits.length > MAX_MEMBERS) {
    throw new HttpError(400, 'Pick at least one person to split with.');
  }
  const seen = new Set();
  const people = body.splits.map((s) => {
    const entry = requireObject(s);
    const userId = parseId(entry.user_id);
    if (!userId || !memberIds.has(userId)) throw new HttpError(400, 'Everyone in the split must be a group member.');
    if (seen.has(userId)) throw new HttpError(400, 'Someone is listed twice in the split.');
    seen.add(userId);
    return { userId, value: entry.value };
  });

  let shares;
  let inputs;
  if (type === 'equal') {
    shares = allocate(amount, people.map(() => 1), people.length);
    inputs = people.map(() => null);
  } else if (type === 'exact') {
    inputs = people.map((p) => {
      if (!Number.isSafeInteger(p.value) || p.value < 0) throw new HttpError(400, 'Each exact amount must be a non-negative number of cents.');
      return p.value;
    });
    if (inputs.reduce((a, b) => a + b, 0) !== amount) {
      throw new HttpError(400, 'The exact amounts must add up to the total.');
    }
    shares = inputs.slice();
  } else {
    inputs = people.map((p) => {
      if (typeof p.value !== 'number' || !Number.isFinite(p.value) || p.value < 0 || p.value > 100) {
        throw new HttpError(400, 'Each percentage must be between 0 and 100.');
      }
      const bp = Math.round(p.value * 100);
      if (Math.abs(p.value * 100 - bp) > 1e-6) throw new HttpError(400, 'Percentages can have at most 2 decimals.');
      return bp;
    });
    if (inputs.reduce((a, b) => a + b, 0) !== 10000) throw new HttpError(400, 'Percentages must add up to 100%.');
    shares = allocate(amount, inputs, 10000);
  }

  return {
    description,
    amount,
    date: body.date,
    paidBy,
    type,
    shares: people.map((p, i) => ({ userId: p.userId, cents: shares[i], input: inputs[i] })),
  };
}

function writeShares(expenseId, shares) {
  const insert = db.prepare(
    'INSERT INTO expense_shares (expense_id, user_id, share_cents, input_value) VALUES (?, ?, ?, ?)'
  );
  for (const s of shares) insert.run(expenseId, s.userId, s.cents, s.input);
}

app.get('/api/expenses', requireMember, (req, res) => {
  const rows = db
    .prepare(
      `SELECT e.id, e.description, e.amount_cents, e.expense_date, e.paid_by, e.split_type,
              e.created_by, p.username AS paid_by_name, c.username AS created_by_name
         FROM expenses e
         JOIN users p ON p.id = e.paid_by
         JOIN users c ON c.id = e.created_by
        WHERE e.group_id = ?
        ORDER BY e.expense_date DESC, e.id DESC`
    )
    .all(req.group.id);
  const shareRows = db
    .prepare(
      `SELECT s.expense_id, s.user_id, u.username, s.share_cents, s.input_value
         FROM expense_shares s
         JOIN users u ON u.id = s.user_id
         JOIN expenses e ON e.id = s.expense_id
        WHERE e.group_id = ?
        ORDER BY u.username COLLATE NOCASE`
    )
    .all(req.group.id);
  const byExpense = new Map();
  for (const s of shareRows) {
    if (!byExpense.has(s.expense_id)) byExpense.set(s.expense_id, []);
    byExpense.get(s.expense_id).push({
      user_id: s.user_id,
      username: s.username,
      share_cents: s.share_cents,
      input_value: s.input_value,
    });
  }
  res.json({ expenses: rows.map((r) => ({ ...r, shares: byExpense.get(r.id) || [] })) });
});

app.post('/api/expenses', requireMember, (req, res) => {
  const memberIds = new Set(memberList(req.group.id).map((m) => m.id));
  const e = parseExpense(req.body, memberIds);
  const id = tx(() => {
    const newId = Number(
      db
        .prepare(
          `INSERT INTO expenses (group_id, description, amount_cents, expense_date, paid_by, split_type, created_by)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(req.group.id, e.description, e.amount, e.date, e.paidBy, e.type, req.user.id).lastInsertRowid
    );
    writeShares(newId, e.shares);
    audit(req.group.id, req.user.id, 'expense.create', newId, `Added an expense of ${centsText(e.amount)}`);
    return newId;
  });
  res.status(201).json({ id });
});

app.put('/api/expenses/:id', requireMember, (req, res) => {
  const id = parseId(req.params.id);
  const memberIds = new Set(memberList(req.group.id).map((m) => m.id));
  const e = parseExpense(req.body, memberIds);
  tx(() => {
    const existing = id && db.prepare('SELECT split_type FROM expenses WHERE id = ? AND group_id = ?').get(id, req.group.id);
    if (!existing) throw new HttpError(404, 'Expense not found.');
    if (existing.split_type === 'settlement') {
      throw new HttpError(400, 'Payments cannot be edited. Delete it and add a new one.');
    }
    db.prepare(
      `UPDATE expenses SET description = ?, amount_cents = ?, expense_date = ?, paid_by = ?,
              split_type = ?, updated_at = datetime('now')
        WHERE id = ?`
    ).run(e.description, e.amount, e.date, e.paidBy, e.type, id);
    db.prepare('DELETE FROM expense_shares WHERE expense_id = ?').run(id);
    writeShares(id, e.shares);
    audit(req.group.id, req.user.id, 'expense.update', id, `Edited an expense, now ${centsText(e.amount)}`);
  });
  res.json({ ok: true });
});

app.delete('/api/expenses/:id', requireMember, (req, res) => {
  const id = parseId(req.params.id);
  tx(() => {
    const existing = id && db.prepare('SELECT amount_cents, split_type FROM expenses WHERE id = ? AND group_id = ?').get(id, req.group.id);
    if (!existing) throw new HttpError(404, 'Expense not found.');
    db.prepare('DELETE FROM expenses WHERE id = ? AND group_id = ?').run(id, req.group.id);
    const kind = existing.split_type === 'settlement' ? 'payment' : 'expense';
    audit(req.group.id, req.user.id, 'expense.delete', id, `Deleted a ${kind} of ${centsText(existing.amount_cents)}`);
  });
  res.json({ ok: true });
});

/* ------------------------------------------------------------ settle up */

app.post('/api/settlements', requireMember, (req, res) => {
  const body = requireObject(req.body);
  const memberIds = new Set(memberList(req.group.id).map((m) => m.id));
  const from = parseId(body.from_user);
  const to = parseId(body.to_user);
  // Former members can still be settled with, so the debts they left behind can be paid off.
  const known = (id) => memberIds.has(id) || hasHistory(req.group.id, id);
  if (!from || !to || !known(from) || !known(to)) throw new HttpError(400, 'Both people must be group members.');
  if (from === to) throw new HttpError(400, 'You cannot pay yourself.');
  if (!Number.isSafeInteger(body.amount_cents) || body.amount_cents < 1 || body.amount_cents > MAX_AMOUNT_CENTS) {
    throw new HttpError(400, 'Amount must be between 0.01 and 10,000,000.00.');
  }
  if (!validDate(body.date)) throw new HttpError(400, 'Date must look like YYYY-MM-DD.');
  const id = tx(() => {
    const newId = Number(
      db
        .prepare(
          `INSERT INTO expenses (group_id, description, amount_cents, expense_date, paid_by, split_type, created_by)
           VALUES (?, 'Settle up', ?, ?, ?, 'settlement', ?)`
        )
        .run(req.group.id, body.amount_cents, body.date, from, req.user.id).lastInsertRowid
    );
    writeShares(newId, [{ userId: to, cents: body.amount_cents, input: null }]);
    audit(req.group.id, req.user.id, 'payment.create', newId, `Recorded a payment of ${centsText(body.amount_cents)}`);
    return newId;
  });
  res.status(201).json({ id });
});

/* --------------------------------------------------------------- balance */

// Only YOUR balance. Positive cents = that person owes you; negative = you owe them.
// Nobody else's pairwise debts are ever sent to the browser. I'm doing this on purpose. Mostly.
app.get('/api/balance', requireMember, (req, res) => {
  const me = req.user.id;
  const rows = db
    .prepare(
      `SELECT e.paid_by, s.user_id, s.share_cents
         FROM expense_shares s JOIN expenses e ON e.id = s.expense_id
        WHERE e.group_id = ?`
    )
    .all(req.group.id);
  const owedToMe = new Map();
  for (const r of rows) {
    if (r.paid_by === r.user_id) continue;
    if (r.paid_by === me) owedToMe.set(r.user_id, (owedToMe.get(r.user_id) || 0) + r.share_cents);
    else if (r.user_id === me) owedToMe.set(r.paid_by, (owedToMe.get(r.paid_by) || 0) - r.share_cents);
  }
  const people = memberList(req.group.id)
    .filter((m) => m.id !== me)
    .map((m) => ({ user_id: m.id, username: m.username, cents: owedToMe.get(m.id) || 0 }));
  // Former members with money still owed either way stay in the total, so leaving never changes it.
  for (const [id, cents] of owedToMe) {
    if (cents === 0 || id === me || people.some((p) => p.user_id === id)) continue;
    const former = db.prepare('SELECT username FROM users WHERE id = ?').get(id);
    people.push({ user_id: id, username: former.username, cents });
  }
  const net = people.reduce((sum, p) => sum + p.cents, 0);
  res.json({ net_cents: net, people });
});

/* ----------------------------------------------------------- static + errors */

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));
app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'deny', index: 'index.html' }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON.' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request too large.' });
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: 'Something went wrong on the server.' });
});

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  // Local only. 127.0.0.1, because exposing this to the whole network would be... annoying. For ME to fix.
  app.listen(port, '127.0.0.1', () => {
    console.log(`SplitTen is running at http://localhost:${port}  (fine, go ahead, use it)`);
  });
}

module.exports = { app };
