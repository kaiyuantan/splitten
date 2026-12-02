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

// Reclaims the 10 slots: deletes accounts that never joined the group and have been sitting
// there longer than REGISTRATION_EXPIRY_DAYS, along with their sessions. Members are never
// deleted, and neither is anyone who created or paid for an expense or appears in a share.
// The whole thing runs inside one transaction, so nobody can join in the middle of it.
// Deletes expired never-joined accounts and returns their ids. Callers must already be inside a
// transaction, and should log the result with logRemoved only after that transaction has committed.
// The clock starts at the later of the account's sign-up and the group's creation, so someone who
// signed up before the group existed still gets the full window to join it.
// Before any group exists, only a full list may sweep (whenFull), and even then the earliest
// account (the likely founder) is kept. Later sign-ups that are past their window can still be
// removed in that case. That is the price of not letting a full list lock everyone out.
function deleteStaleRegistrations({ whenFull = false } = {}) {
  if (registrationExpiryDays() === 0) return [];
  const groupExists = !!db.prepare('SELECT 1 FROM expense_groups LIMIT 1').get();
  if (!groupExists && !whenFull) return [];
  const founderGuard = groupExists ? '' : 'AND id <> (SELECT MIN(id) FROM users)';
  const stale = db
    .prepare(
      `SELECT id FROM users
        WHERE max(created_at, COALESCE((SELECT created_at FROM expense_groups ORDER BY id LIMIT 1), created_at))
              < datetime('now', ?)
          ${founderGuard}
          AND id NOT IN (SELECT user_id FROM members)
          AND id NOT IN (SELECT created_by FROM expense_groups)
          AND id NOT IN (SELECT created_by FROM expenses)
          AND id NOT IN (SELECT paid_by FROM expenses)
          AND id NOT IN (SELECT user_id FROM expense_shares)`
    )
    .all(`-${registrationExpiryDays()} days`);
  for (const { id } of stale) {
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
    db.prepare('DELETE FROM users WHERE id = ?').run(id);
  }
  return stale.map((r) => r.id);
}

// Logged by id rather than username, so names don't end up in log files.
function logRemoved(ids) {
  for (const id of ids) {
    console.log(
      `Removed never-joined account #${id} (no join within ${registrationExpiryDays()} day(s) of sign-up or group creation).`
    );
  }
}

function purgeStaleRegistrations() {
  const ids = tx(deleteStaleRegistrations);
  logRemoved(ids);
  return ids.length;
}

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

// Optional operator-set registration secret. Read on every call (not cached) so tests can flip it.
// Surrounding whitespace is ignored on both sides, so a pasted trailing space doesn't lock anyone out.
function registrationSecret() {
  return (process.env.REGISTRATION_SECRET || '').trim();
}

// Constant-time comparison. Both sides get hashed first so they're the same length, which
// timingSafeEqual insists on. Yes, it's fussy. Yes, it's on purpose. Hmph.
function secretMatches(provided) {
  if (typeof provided !== 'string') return false;
  const digest = (s) => crypto.createHash('sha256').update(s).digest();
  return crypto.timingSafeEqual(digest(provided.trim()), digest(registrationSecret()));
}

// Never-joined accounts get deleted once this many days have passed since sign-up or group creation,
// whichever is later. 0 turns the cleanup off.
const DEFAULT_EXPIRY_DAYS = 7;
// Returns the parsed setting, or null when it isn't a plain whole number of days from 0 to 99999.
// (Strict digits only, so things like "0x7" or "1e1" can't sneak through Number().)
function expiryDaysSetting() {
  if (process.env.REGISTRATION_EXPIRY_DAYS === undefined) return DEFAULT_EXPIRY_DAYS;
  const raw = String(process.env.REGISTRATION_EXPIRY_DAYS).trim();
  return /^\d{1,5}$/.test(raw) ? Number(raw) : null; // blank counts as garbled: off, not 7
}
// A garbled value fails safe: nothing gets deleted (the startup log says so).
function registrationExpiryDays() {
  const days = expiryDaysSetting();
  return days === null ? 0 : days;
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
      `SELECT g.id, g.name, g.invite_code
         FROM members m JOIN expense_groups g ON g.id = m.group_id
        WHERE m.user_id = ?`
    )
    .get(req.user.id);
  if (!group) return res.status(403).json({ error: 'Join the group first.' });
  req.group = group;
  next();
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

// Public and deliberately tiny: it only tells the UI whether to show the registration secret box.
app.get('/api/config', (req, res) => {
  res.json({ registration_secret_required: !!registrationSecret() });
});

app.post('/api/register', async (req, res) => {
  const { username, password, registration_secret: providedSecret } = requireObject(req.body);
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
  // If the operator set REGISTRATION_SECRET, guesses at it go through the same throttle above.
  if (registrationSecret() && !secretMatches(providedSecret)) {
    throw new HttpError(403, 'Registration needs the correct registration secret.');
  }
  const passwordHash = await hashPassword(password);
  let userId;
  let reclaimed = [];
  try {
    userId = tx(() => {
      // A name held by an expired never-joined account can be reclaimed once a group exists, and a
      // full list gives up its expired slots. Sweep when either applies, before deciding. (Before
      // the group exists, a taken name stays taken unless the list is full.)
      const nameIsTaken = () => db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
      let { n } = db.prepare('SELECT COUNT(*) AS n FROM users').get();
      if (nameIsTaken() || n >= MAX_USERS) reclaimed = deleteStaleRegistrations({ whenFull: n >= MAX_USERS });
      if (reclaimed.length) {
        ({ n } = db.prepare('SELECT COUNT(*) AS n FROM users').get());
      }
      // Name first, so a taken name is reported as taken even when the list is also full.
      if (nameIsTaken()) throw new HttpError(409, 'That username is taken.');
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
  logRemoved(reclaimed); // only once the transaction has committed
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
  // The expiry sweep can delete a never-joined account while scrypt is running. Re-check before
  // the session insert, which is synchronous from here on. Match the hash too, not just the id:
  // SQLite can hand a deleted row's id to a new sign-up, and that must not log the old password in.
  if (!db.prepare('SELECT 1 FROM users WHERE id = ? AND password_hash = ?').get(row.id, row.password_hash)) fail();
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
      `SELECT g.id, g.name, g.invite_code
         FROM members m JOIN expense_groups g ON g.id = m.group_id
        WHERE m.user_id = ?`
    )
    .get(req.user.id);
  const groupExists = !!db.prepare('SELECT 1 FROM expense_groups LIMIT 1').get();
  res.json({
    user: req.user,
    group: group ? { id: group.id, name: group.name, invite_code: group.invite_code } : null,
    group_exists: groupExists,
  });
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
    return { id, name: trimmed, invite_code: code };
  });
  res.status(201).json({ group });
});

app.post('/api/group/join', requireAuth, (req, res) => {
  const { invite_code } = requireObject(req.body);
  const key = `join:${req.user.id}`;
  checkLimit(key, 5);
  const code = typeof invite_code === 'string' ? invite_code.trim().toUpperCase() : '';
  const group = db.prepare('SELECT id, name, invite_code FROM expense_groups WHERE invite_code = ?').get(code);
  if (!group) {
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
  });
  res.json({ group: { id: group.id, name: group.name, invite_code: group.invite_code } });
});

app.get('/api/members', requireMember, (req, res) => {
  res.json({ members: memberList(req.group.id) });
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
  });
  res.json({ ok: true });
});

app.delete('/api/expenses/:id', requireMember, (req, res) => {
  const id = parseId(req.params.id);
  const result = id ? db.prepare('DELETE FROM expenses WHERE id = ? AND group_id = ?').run(id, req.group.id) : { changes: 0 };
  if (!result.changes) throw new HttpError(404, 'Expense not found.');
  res.json({ ok: true });
});

/* ------------------------------------------------------------ settle up */

app.post('/api/settlements', requireMember, (req, res) => {
  const body = requireObject(req.body);
  const memberIds = new Set(memberList(req.group.id).map((m) => m.id));
  const from = parseId(body.from_user);
  const to = parseId(body.to_user);
  if (!from || !to || !memberIds.has(from) || !memberIds.has(to)) throw new HttpError(400, 'Both people must be group members.');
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
  if (expiryDaysSetting() === null) {
    console.warn('REGISTRATION_EXPIRY_DAYS must be a whole number of days from 0 to 99999, so the cleanup is turned off.');
  }
  if (process.env.REGISTRATION_SECRET !== undefined && registrationSecret() === '') {
    console.warn('REGISTRATION_SECRET is set but blank, so it is ignored and sign-up is OPEN (capped at 10 accounts).');
  } else if (registrationSecret() && registrationSecret().length < 16) {
    console.warn('REGISTRATION_SECRET is shorter than 16 characters. Use a long random string.');
  }
  try {
    purgeStaleRegistrations();
  } catch (err) {
    console.error('Startup registration cleanup failed:', err);
  }
  // Hourly sweep, same cadence as the session sweep. Only started with the server, so merely
  // requiring this module (as the tests do) never touches the database on a timer.
  setInterval(() => {
    try {
      purgeStaleRegistrations();
    } catch (err) {
      console.error('Registration cleanup failed:', err);
    }
  }, 60 * 60 * 1000).unref();
  // Local only. 127.0.0.1, because exposing this to the whole network would be... annoying. For ME to fix.
  app.listen(port, '127.0.0.1', () => {
    console.log(`SplitTen is running at http://localhost:${port}  (fine, go ahead, use it)`);
  });
}

module.exports = { app, purgeStaleRegistrations };
