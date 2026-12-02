'use strict';
// Registration secret, the public config endpoint, and the expiry cleanup. Ugh, so many moving
// parts. This file gets its own process (node --test runs each file separately), so its env
// vars can't leak into api.test.js, and the 10-user cap there stays exactly as it was.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

const SECRET = 'a-long-test-secret-value';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'splitten-reg-'));
process.env.DB_PATH = path.join(tmp, 'test.db');
process.env.REGISTRATION_SECRET = SECRET;
delete process.env.REGISTRATION_EXPIRY_DAYS;

const { app, purgeStaleRegistrations } = require('../server');
const { db } = require('../db');

let server;
let base;
test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', resolve);
  });
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => {
  server.close();
  db.close(); // Windows won't delete an open file. Surprise, surprise.
  fs.rmSync(tmp, { recursive: true, force: true });
});

// Same cookie-remembering client as api.test.js.
function client() {
  let cookie = '';
  return async (method, url, body) => {
    const res = await fetch(base + url, {
      method,
      headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0] !== 'sid=' ? set.split(';')[0] : '';
    return { status: res.status, body: await res.json().catch(() => ({})) };
  };
}

// Runs fn with an env var temporarily set (or unset when value is undefined).
async function withEnv(name, value, fn) {
  const before = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
  try {
    return await fn();
  } finally {
    if (before === undefined) delete process.env[name];
    else process.env[name] = before;
  }
}

const userByName = (username) => db.prepare('SELECT id FROM users WHERE username = ?').get(username);

test('config endpoint reveals only whether the secret is required', async () => {
  const res = await fetch(`${base}/api/config`);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body, { registration_secret_required: true });
  assert.ok(!JSON.stringify(body).includes(SECRET));
});

test('config reports false when no secret is set', async () => {
  await withEnv('REGISTRATION_SECRET', undefined, async () => {
    const res = await fetch(`${base}/api/config`);
    assert.deepEqual(await res.json(), { registration_secret_required: false });
  });
  await withEnv('REGISTRATION_SECRET', '', async () => {
    const res = await fetch(`${base}/api/config`);
    assert.deepEqual(await res.json(), { registration_secret_required: false });
  });
});

test('sign-up without the right secret is refused with 403, the right one works', async () => {
  const anon = client();
  const body = { username: 'olivia', password: 'correct horse' };
  assert.equal((await anon('POST', '/api/register', body)).status, 403, 'missing');
  assert.equal((await anon('POST', '/api/register', { ...body, registration_secret: 'nope' })).status, 403, 'wrong');
  assert.equal((await anon('POST', '/api/register', { ...body, registration_secret: 123 })).status, 403, 'not a string');
  assert.equal((await anon('POST', '/api/register', { ...body, registration_secret: SECRET.toUpperCase() })).status, 403, 'case');
  // Surrounding whitespace (say, from a paste) is ignored.
  const ok = await anon('POST', '/api/register', { ...body, registration_secret: `  ${SECRET}\n` });
  assert.equal(ok.status, 201);
});

test('the secret check uses crypto.timingSafeEqual', async () => {
  const real = crypto.timingSafeEqual;
  const calls = [];
  crypto.timingSafeEqual = (a, b) => {
    calls.push([a.length, b.length]);
    return real(a, b);
  };
  try {
    const r = await client()('POST', '/api/register', {
      username: 'pat',
      password: 'correct horse',
      registration_secret: 'wrong',
    });
    assert.equal(r.status, 403);
  } finally {
    crypto.timingSafeEqual = real;
  }
  // Both sides are hashed first, so the lengths always match, even for a short guess.
  assert.deepEqual(calls, [[32, 32]]);
});

test('with no secret set, sign-up behaves as before', async () => {
  await withEnv('REGISTRATION_SECRET', undefined, async () => {
    const r = await client()('POST', '/api/register', { username: 'quinn', password: 'correct horse' });
    assert.equal(r.status, 201);
    assert.equal((await client()('POST', '/api/register', { username: 'quinn', password: 'correct horse' })).status, 409);
  });
});

test('before any group exists, the timer leaves sign-ups alone but a full list still frees slots', async () => {
  const early = await client()('POST', '/api/register', {
    username: 'early',
    password: 'correct horse',
    registration_secret: SECRET,
  });
  assert.equal(early.status, 201);
  db.prepare("UPDATE users SET created_at = datetime('now', '-30 days') WHERE username = 'early'").run();
  // The timer must not touch it: the founder may still be about to create the group.
  assert.equal(purgeStaleRegistrations(), 0);
  assert.ok(userByName('early'));
  // Before the group exists, a taken name stays taken while the list has room.
  const again = await client()('POST', '/api/register', {
    username: 'early',
    password: 'correct horse',
    registration_secret: SECRET,
  });
  assert.equal(again.status, 409);
  // Fill the list with expired accounts. A full list may then reclaim them, so a stranger can't lock
  // everyone out before the group exists.
  const count = () => db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  for (let i = count(); i < 10; i++) {
    db.prepare("INSERT INTO users (username, password_hash, created_at) VALUES (?, 'unused', datetime('now', '-30 days'))").run(`early${i}`);
  }
  // The earliest account is the likely founder. Even expired, a full list must not take it while no group exists.
  db.prepare("UPDATE users SET created_at = datetime('now', '-30 days') WHERE username = 'olivia'").run();
  try {
    const r = await client()('POST', '/api/register', {
      username: 'latecomer',
      password: 'correct horse',
      registration_secret: SECRET,
    });
    assert.equal(r.status, 201);
    assert.equal(userByName('early'), undefined, 'expired sign-ups are reclaimed from a full list');
    assert.ok(userByName('olivia'), 'the earliest account, the likely founder, is kept');
  } finally {
    db.prepare("UPDATE users SET created_at = datetime('now') WHERE username = 'olivia'").run();
  }
});

test('expired never-joined accounts are removed; members and expense creators survive', async () => {
  const owner = client();
  const milo = client();
  const ghost = client();
  const legacy = client();
  const fresh = client();
  const reg = (c, username) =>
    c('POST', '/api/register', { username, password: 'correct horse', registration_secret: SECRET });

  assert.equal((await reg(owner, 'olivia_')).status, 201);
  assert.equal((await owner('POST', '/api/group', { name: 'Flat 12B' })).status, 201);
  const invite = db.prepare('SELECT invite_code FROM expense_groups').get().invite_code;

  assert.equal((await reg(milo, 'milo')).status, 201);
  assert.equal((await milo('POST', '/api/group/join', { invite_code: invite })).status, 200);
  assert.equal((await reg(ghost, 'ghost')).status, 201);
  assert.equal((await reg(legacy, 'legacy')).status, 201);
  assert.equal((await reg(fresh, 'fresh')).status, 201);
  // A second never-joined account, old enough to go, that never created anything.
  const stale = client();
  assert.equal((await reg(stale, 'stale')).status, 201);

  // Make everything except "fresh" look a month old. Members are old too, so age alone can't save them.
  db.prepare(
    "UPDATE users SET created_at = datetime('now', '-30 days') WHERE username IN ('olivia_', 'milo', 'ghost', 'legacy', 'stale')"
  ).run();

  // "legacy" never joined, but is recorded as the creator of an expense. The app normally only lets
  // members create expenses, so this checks the guard as defence in depth, in case that ever changes.
  const groupId = db.prepare('SELECT id FROM expense_groups').get().id;
  const legacyId = userByName('legacy').id;
  db.prepare(
    `INSERT INTO expenses (group_id, description, amount_cents, expense_date, paid_by, split_type, created_by)
     VALUES (?, 'Old tab', 500, '2026-01-01', ?, 'equal', ?)`
  ).run(groupId, legacyId, legacyId);

  const ghostId = userByName('ghost').id;
  assert.equal((await ghost('GET', '/api/me')).status, 200); // ghost is logged in before the purge
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(ghostId).n > 0, true);

  // The group is old too, so the 7-day window has run out for the never-joined accounts.
  db.prepare("UPDATE expense_groups SET created_at = datetime('now', '-30 days')").run();
  const removed = purgeStaleRegistrations();
  assert.equal(removed, 2, 'only ghost and stale should go');

  assert.equal(userByName('ghost'), undefined, 'expired never-joined account is gone');
  assert.equal(userByName('stale'), undefined, 'second expired account is gone');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(ghostId).n, 0, 'their sessions too');
  assert.ok(userByName('legacy'), 'expense creator survives');
  assert.ok(userByName('fresh'), 'too new to expire');
  assert.ok(userByName('olivia_'), 'group owner survives');
  assert.ok(userByName('milo'), 'member survives');
  assert.equal((await milo('GET', '/api/me')).status, 200, 'member is still logged in');
  assert.equal((await milo('GET', '/api/balance')).status, 200, 'member still sees the group');
});

test('a sign-up from before the group was created gets its 7 days from the group', async () => {
  // quinn signed up long before this group existed. The group was only just created.
  db.prepare("UPDATE users SET created_at = datetime('now', '-30 days') WHERE username = 'quinn'").run();
  db.prepare("UPDATE expense_groups SET created_at = datetime('now')").run();
  try {
    purgeStaleRegistrations();
    assert.ok(userByName('quinn'), 'the window runs from group creation, not from the early sign-up');
  } finally {
    db.prepare("UPDATE expense_groups SET created_at = datetime('now', '-30 days')").run();
    db.prepare("UPDATE users SET created_at = datetime('now') WHERE username = 'quinn'").run();
  }
});

test('REGISTRATION_EXPIRY_DAYS=0 turns the cleanup off; a garbled value deletes nothing', async () => {
  const keep = client();
  assert.equal(
    (await keep('POST', '/api/register', { username: 'waits', password: 'correct horse', registration_secret: SECRET })).status,
    201
  );
  db.prepare("UPDATE users SET created_at = datetime('now', '-365 days') WHERE username = 'waits'").run();
  await withEnv('REGISTRATION_EXPIRY_DAYS', '0', () => {
    assert.equal(purgeStaleRegistrations(), 0);
  });
  for (const garbled of ['never', '1e1', '0x7', '-3', '1000000', '']) {
    await withEnv('REGISTRATION_EXPIRY_DAYS', garbled, () => {
      assert.equal(purgeStaleRegistrations(), 0, garbled);
    });
  }
  assert.ok(userByName('waits'), 'nothing is deleted when the window is 0 or unreadable');
});

test('a full sign-up list frees expired never-joined slots before refusing', async () => {
  const count = () => db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  // Top the table up to exactly the cap with backdated, never-joined accounts.
  for (let i = count(); i < 10; i++) {
    db.prepare("INSERT INTO users (username, password_hash, created_at) VALUES (?, 'unused', datetime('now', '-30 days'))").run(`pad${i}`);
  }
  assert.equal(count(), 10);
  const r = await client()('POST', '/api/register', {
    username: 'newcomer',
    password: 'correct horse',
    registration_secret: SECRET,
  });
  assert.equal(r.status, 201);
  assert.ok(userByName('newcomer'));
  assert.ok(db.prepare('SELECT 1 FROM users WHERE username LIKE ?').get('pad%') === undefined, 'expired slots were reclaimed');
  assert.ok(userByName('milo'), 'members are never reclaimed');
});

test('an expired never-joined account does not hold its username', async () => {
  db.prepare(
    "INSERT INTO users (username, password_hash, created_at) VALUES ('ghostname', 'unused', datetime('now', '-30 days'))"
  ).run();
  const r = await client()('POST', '/api/register', {
    username: 'ghostname',
    password: 'correct horse',
    registration_secret: SECRET,
  });
  assert.equal(r.status, 201);
});

test('wrong secrets count against the per-address sign-up throttle', async () => {
  const attacker = client();
  const body = { username: 'mallory', password: 'correct horse', registration_secret: 'guess' };
  const statuses = [];
  // The throttle is 30 attempts per 15 minutes per address, and every test above has used some.
  for (let i = 0; i < 40; i++) {
    const { status } = await attacker('POST', '/api/register', body);
    statuses.push(status);
    if (status === 429) break;
  }
  // Whatever earlier tests already spent, every answer is a refusal, and the last one is the throttle.
  assert.ok(statuses.every((s) => s === 403 || s === 429), statuses.join(','));
  assert.equal(statuses.at(-1), 429, 'and then throttled');
  // Even the correct secret is throttled now, so the throttle can't be bypassed by guessing right.
  assert.equal((await attacker('POST', '/api/register', { ...body, registration_secret: SECRET })).status, 429);
});
