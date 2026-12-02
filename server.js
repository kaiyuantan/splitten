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
// Deleted accounts are renamed to former_member_<id>. Nobody may register that prefix, so the
// placeholder names can never collide with a real account. Ugh, edge cases, always the edge cases.
const PLACEHOLDER_PREFIX = 'former_member_';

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

/* ------------------------------------------------------------- middleware */

app.use('/api', (req, res, next) => {
  req.user = null;
  const token = parseCookies(req.headers.cookie).sid;
  if (token) {
    const row = db
      .prepare(
        `SELECT u.id, u.username, s.expires_at
           FROM sessions s JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ? AND u.deleted_at IS NULL`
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

// Former members still owe or are owed money, so they can be settled with. "History" means they
// share in, or paid for, some expense in this group.
function hasHistory(groupId, userId) {
  return !!db.prepare(`SELECT 1 FROM expense_shares s JOIN expenses e ON e.id = s.expense_id WHERE e.group_id = ? AND (s.user_id = ? OR e.paid_by = ?) LIMIT 1`).get(groupId, userId, userId);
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
  if (username.toLowerCase().startsWith(PLACEHOLDER_PREFIX)) {
    throw new HttpError(400, 'That username is reserved.');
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
      // Deleted accounts free their slot, so only active accounts count toward the cap.
      const { n } = db.prepare('SELECT COUNT(*) AS n FROM users WHERE deleted_at IS NULL').get();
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
  const row = db
    .prepare('SELECT id, username, password_hash FROM users WHERE username = ? AND deleted_at IS NULL')
    .get(username);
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

/* ------------------------------------------------------------ account data */

// Everything tied to YOUR account, as a file. Other people's share amounts are left out: you get
// the expenses you paid or share in, your own share of each, and who paid (and who was paid,
// for a settlement). Ugh, I keep thinking about everybody else's privacy. Exhausting, honestly.
app.get('/api/me/export', requireAuth, (req, res) => {
  const me = req.user.id;
  const account = db.prepare('SELECT id, username, created_at FROM users WHERE id = ?').get(me);
  const membership = db
    .prepare(
      `SELECT g.id, g.name, m.joined_at
         FROM members m JOIN expense_groups g ON g.id = m.group_id
        WHERE m.user_id = ?`
    )
    .get(me);
  const expenses = db
    .prepare(
      `SELECT e.id, e.description, e.amount_cents, e.expense_date, e.split_type, e.created_at, e.updated_at,
              p.username AS paid_by,
              (SELECT s.share_cents FROM expense_shares s WHERE s.expense_id = e.id AND s.user_id = ?) AS my_share_cents,
              CASE WHEN e.split_type = 'settlement'
                   THEN (SELECT u.username FROM expense_shares s JOIN users u ON u.id = s.user_id
                          WHERE s.expense_id = e.id LIMIT 1)
              END AS paid_to
         FROM expenses e JOIN users p ON p.id = e.paid_by
        WHERE e.paid_by = ?
           OR EXISTS (SELECT 1 FROM expense_shares s WHERE s.expense_id = e.id AND s.user_id = ?)
        ORDER BY e.expense_date, e.id`
    )
    .all(me, me, me);
  res.attachment('splitten-export.json');
  res.json({
    exported_at: new Date().toISOString(),
    account: { id: account.id, username: account.username, created_at: account.created_at },
    group: membership ? { id: membership.id, name: membership.name, joined_at: membership.joined_at } : null,
    expenses: expenses.map((e) => ({
      id: e.id,
      description: e.description,
      amount_cents: e.amount_cents,
      expense_date: e.expense_date,
      split_type: e.split_type,
      paid_by: e.paid_by,
      paid_to: e.paid_to ?? undefined,
      my_share_cents: e.my_share_cents ?? 0,
      created_at: e.created_at,
      updated_at: e.updated_at,
    })),
  });
});

// Deleting an account ANONYMISES it instead of erasing it. Expenses and shares keep pointing at the
// same user id, so every other member's balance stays exactly the same. The name, the password and
// the group membership go; the ledger stays. Hmph, the ledger is the one thing other people depend on.
app.delete('/api/me', requireAuth, async (req, res) => {
  const { password } = requireObject(req.body);
  if (typeof password !== 'string' || password.length < 1) {
    throw new HttpError(400, 'Enter your password to confirm.');
  }
  const key = `delete-account:${req.user.id}`;
  checkLimit(key, 5);
  const row = db.prepare('SELECT password_hash FROM users WHERE id = ? AND deleted_at IS NULL').get(req.user.id);
  // Check the password before the transaction: scrypt is async and transactions are not.
  const ok = !!row && password.length <= 128 && (await verifyPassword(row.password_hash, password));
  if (!ok) {
    recordFailure(key);
    throw new HttpError(403, 'Wrong password.');
  }
  const membership = db.prepare('SELECT group_id FROM members WHERE user_id = ?').get(req.user.id);
  tx(() => {
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(req.user.id);
    db.prepare('DELETE FROM members WHERE user_id = ?').run(req.user.id);
    // If that was the last member, nobody living is left to own the group. Its ledger is only
    // anonymised people now, so remove the group and its history. Otherwise its invite code would
    // stay valid and nobody could ever create a new group.
    if (membership) {
      const { n } = db.prepare('SELECT COUNT(*) AS n FROM members WHERE group_id = ?').get(membership.group_id);
      if (n === 0) {
        db.prepare('DELETE FROM expense_shares WHERE expense_id IN (SELECT id FROM expenses WHERE group_id = ?)').run(membership.group_id);
        db.prepare('DELETE FROM expenses WHERE group_id = ?').run(membership.group_id);
        db.prepare('DELETE FROM expense_groups WHERE id = ?').run(membership.group_id);
      }
    }
    // The random hash is not a valid scrypt string, so verifyPassword() always returns false for it.
    db.prepare(`UPDATE users SET username = ?, password_hash = ?, deleted_at = datetime('now') WHERE id = ?`).run(
      `${PLACEHOLDER_PREFIX}${req.user.id}`,
      `deleted$${crypto.randomBytes(32).toString('hex')}`,
      req.user.id
    );
  });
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
  const existing = id ? db.prepare('SELECT split_type, paid_by FROM expenses WHERE id = ? AND group_id = ?').get(id, req.group.id) : null;
  if (!existing) throw new HttpError(404, 'Expense not found.');
  if (existing.split_type === 'settlement') {
    throw new HttpError(400, 'Payments cannot be edited. Delete it and add a new one.');
  }
  // Current members, plus people already on THIS expense (a former payer or former share holder).
  // A former member can never be added to a different expense.
  const allowed = new Set(memberList(req.group.id).map((m) => m.id));
  allowed.add(existing.paid_by);
  for (const s of db.prepare('SELECT user_id FROM expense_shares WHERE expense_id = ?').all(id)) allowed.add(s.user_id);
  const e = parseExpense(req.body, allowed);
  tx(() => {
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
  const known = (id) => memberIds.has(id) || hasHistory(req.group.id, id);
  if (!from || !to || !known(from) || !known(to)) throw new HttpError(400, 'Both people must be group members or former members with history here.');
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
  const members = memberList(req.group.id).filter((m) => m.id !== me);
  const memberIds = new Set(members.map((m) => m.id));
  const people = members.map((m) => ({ user_id: m.id, username: m.username, cents: owedToMe.get(m.id) || 0 }));
  // A member who deleted their account can still owe or be owed money. Their balance stays on the
  // ledger, so it stays in this list too, under their placeholder name.
  const formerIds = [...owedToMe.keys()].filter((userId) => !memberIds.has(userId) && userId !== me && owedToMe.get(userId) !== 0);
  if (formerIds.length) {
    const names = db
      .prepare(`SELECT id, username FROM users WHERE id IN (${formerIds.map(() => '?').join(', ')})`)
      .all(...formerIds);
    const nameById = new Map(names.map((u) => [u.id, u.username]));
    for (const userId of formerIds) people.push({ user_id: userId, username: nameById.get(userId), cents: owedToMe.get(userId) });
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
