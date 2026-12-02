'use strict';
// Ugh, tests. Fine. At least they prove the privacy rule actually works, baka.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'splitten-'));
process.env.DB_PATH = path.join(tmp, 'test.db');
// Keep a developer's shell settings from changing these tests (the secret lives in registration.test.js).
delete process.env.REGISTRATION_SECRET;
delete process.env.REGISTRATION_EXPIRY_DAYS;

const { app } = require('../server');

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
  require('../db').db.close(); // Windows refuses to delete a file that's still open. Of course it does.
  fs.rmSync(tmp, { recursive: true, force: true });
});

// A tiny client that remembers its own cookie, like a browser would.
function client() {
  let cookie = '';
  return async (method, url, body) => {
    const res = await fetch(base + url, {
      method,
      headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0].startsWith('sid=') && set.split(';')[0] !== 'sid=' ? set.split(';')[0] : '';
    return { status: res.status, body: await res.json().catch(() => ({})) };
  };
}

const anon = client();
const alice = client();
const bob = client();
const carol = client(); // registered but never joins the group
let aliceId, bobId, carolId, code;

test('logged-out visitors get 401 on everything private', async () => {
  for (const url of ['/api/me', '/api/balance', '/api/expenses', '/api/members']) {
    assert.equal((await anon('GET', url)).status, 401, url);
  }
  assert.equal((await anon('POST', '/api/expenses', {})).status, 401);
});

test('register validates input and logs you in', async () => {
  assert.equal((await anon('POST', '/api/register', { username: 'x', password: 'longenough1' })).status, 400);
  assert.equal((await anon('POST', '/api/register', { username: 'alice', password: 'short' })).status, 400);
  const a = await alice('POST', '/api/register', { username: 'alice', password: 'correct horse' });
  assert.equal(a.status, 201);
  aliceId = a.body.user.id;
  assert.equal((await alice('GET', '/api/me')).status, 200);
  assert.equal((await anon('POST', '/api/register', { username: 'ALICE', password: 'correct horse' })).status, 409);
});

test('an account that is not in the group cannot see group data (403)', async () => {
  const c = await carol('POST', '/api/register', { username: 'carol', password: 'correct horse' });
  carolId = c.body.user.id;
  assert.equal((await carol('GET', '/api/balance')).status, 403);
  assert.equal((await carol('GET', '/api/expenses')).status, 403);
  assert.equal((await carol('POST', '/api/expenses', {})).status, 403);
});

test('first user creates the group, others must use the invite code', async () => {
  const g = await alice('POST', '/api/group', { name: 'Flat 12B' });
  assert.equal(g.status, 201);
  code = g.body.group.invite_code;
  assert.match(code, /^[A-Z2-9]{8}$/);
  assert.equal((await carol('POST', '/api/group', { name: 'Second group' })).status, 409);
  assert.equal((await carol('POST', '/api/group/join', { invite_code: 'WRONGCOD' })).status, 404);

  const b = await bob('POST', '/api/register', { username: 'bob', password: 'correct horse' });
  bobId = b.body.user.id;
  assert.equal((await bob('POST', '/api/group/join', { invite_code: code.toLowerCase() })).status, 200);
  assert.equal((await bob('POST', '/api/group/join', { invite_code: code })).status, 409);
});

test('login works and bad passwords are rejected', async () => {
  const fresh = client();
  assert.equal((await fresh('POST', '/api/login', { username: 'bob', password: 'nope nope nope' })).status, 401);
  assert.equal((await fresh('POST', '/api/login', { username: 'nobody', password: 'nope nope nope' })).status, 401);
  assert.equal((await fresh('POST', '/api/login', { username: 'bob', password: 'correct horse' })).status, 200);
  assert.equal((await fresh('GET', '/api/me')).status, 200);
  await fresh('POST', '/api/logout');
  assert.equal((await fresh('GET', '/api/me')).status, 401);
});

test('equal split, edit, balance privacy and settle up', async () => {
  const create = await alice('POST', '/api/expenses', {
    description: 'Dinner',
    amount_cents: 1001,
    date: '2026-12-01',
    paid_by: aliceId,
    split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }],
  });
  assert.equal(create.status, 201);
  const expenseId = create.body.id;

  // 1001 split two ways: first person gets the extra cent -> alice 501, bob 500
  let bal = await alice('GET', '/api/balance');
  assert.equal(bal.body.net_cents, 500);
  assert.deepEqual(bal.body.people, [{ user_id: bobId, username: 'bob', cents: 500 }]);
  bal = await bob('GET', '/api/balance');
  assert.equal(bal.body.net_cents, -500);
  // Bob's response must not mention carol or leak anybody else's pairs.
  assert.equal(bal.body.people.length, 1);

  // Anyone in the group may edit anything: bob changes it to exact amounts.
  const edit = await bob('PUT', `/api/expenses/${expenseId}`, {
    description: 'Dinner (fixed)',
    amount_cents: 1000,
    date: '2026-12-01',
    paid_by: aliceId,
    split_type: 'exact',
    splits: [
      { user_id: aliceId, value: 400 },
      { user_id: bobId, value: 600 },
    ],
  });
  assert.equal(edit.status, 200);
  assert.equal((await alice('GET', '/api/balance')).body.net_cents, 600);

  // Settle up: bob pays alice 6.00
  const pay = await bob('POST', '/api/settlements', { from_user: bobId, to_user: aliceId, amount_cents: 600, date: '2026-12-02' });
  assert.equal(pay.status, 201);
  assert.equal((await alice('GET', '/api/balance')).body.net_cents, 0);
  assert.equal((await bob('PUT', `/api/expenses/${pay.body.id}`, {})).status, 400);

  // Anyone in the group can delete.
  assert.equal((await bob('DELETE', `/api/expenses/${expenseId}`)).status, 200);
  assert.equal((await bob('DELETE', `/api/expenses/${expenseId}`)).status, 404);
});

test('percent split uses basis points and gives remainder cents to the first people', async () => {
  const res = await alice('POST', '/api/expenses', {
    description: 'Taxi',
    amount_cents: 1000,
    date: '2026-12-02',
    paid_by: aliceId,
    split_type: 'percent',
    splits: [
      { user_id: aliceId, value: 33.33 },
      { user_id: bobId, value: 66.67 },
    ],
  });
  assert.equal(res.status, 201);
  const list = await alice('GET', '/api/expenses');
  const taxi = list.body.expenses.find((e) => e.description === 'Taxi');
  assert.deepEqual(taxi.shares.map((s) => s.share_cents).sort(), [333, 667]);
  assert.equal(taxi.shares.reduce((a, s) => a + s.share_cents, 0), 1000);
});

test('bad splits are rejected', async () => {
  const payload = { description: 'x', amount_cents: 1000, date: '2026-12-02', paid_by: aliceId };
  const post = (extra) => alice('POST', '/api/expenses', { ...payload, ...extra });
  assert.equal((await post({ split_type: 'exact', splits: [{ user_id: aliceId, value: 999 }] })).status, 400);
  assert.equal((await post({ split_type: 'percent', splits: [{ user_id: aliceId, value: 99 }] })).status, 400);
  assert.equal((await post({ split_type: 'equal', splits: [{ user_id: carolId }] })).status, 400); // carol not in group
  assert.equal((await post({ split_type: 'equal', splits: [{ user_id: aliceId }, { user_id: aliceId }] })).status, 400);
  assert.equal((await post({ split_type: 'equal', splits: [] })).status, 400);
  assert.equal((await post({ split_type: 'equal', splits: [{ user_id: aliceId }], amount_cents: 10.5 })).status, 400);
  assert.equal((await post({ split_type: 'equal', splits: [{ user_id: aliceId }], date: '2026-02-30' })).status, 400);
  assert.equal((await post({ split_type: 'equal', splits: [{ user_id: aliceId }], paid_by: carolId })).status, 400);
});

test('non-members cannot edit or delete expenses (403)', async () => {
  assert.equal((await carol('PUT', '/api/expenses/1', {})).status, 403);
  assert.equal((await carol('DELETE', '/api/expenses/1')).status, 403);
  assert.equal((await carol('POST', '/api/settlements', {})).status, 403);
});

test('invite code guesses are rate limited per account', async () => {
  const dave = client();
  await dave('POST', '/api/register', { username: 'dave', password: 'correct horse' });
  for (let i = 0; i < 5; i++) {
    assert.equal((await dave('POST', '/api/group/join', { invite_code: `BADCODE${i}` })).status, 404);
  }
  // Locked out now, even with the right code.
  assert.equal((await dave('POST', '/api/group/join', { invite_code: code })).status, 429);
});

test('repeated failed logins get locked out (429)', async () => {
  const attacker = client();
  for (let i = 0; i < 10; i++) {
    assert.equal((await attacker('POST', '/api/login', { username: 'alice', password: 'wrong password' })).status, 401);
  }
  assert.equal((await attacker('POST', '/api/login', { username: 'alice', password: 'correct horse' })).status, 429);
});

// ---- security hardening ----

test('security headers are set and the session cookie is locked down', async () => {
  const res = await fetch(base + '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'bob', password: 'correct horse' }),
  });
  assert.equal(res.status, 200);
  const cookie = res.headers.get('set-cookie');
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Strict/);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const csp = res.headers.get('content-security-policy');
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
});

test('cross-origin state-changing requests are rejected', async () => {
  const send = (headers) =>
    fetch(base + '/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: '{}' });
  assert.equal((await send({ Origin: 'https://evil.example' })).status, 403);
  assert.equal((await send({ Origin: 'null' })).status, 403);
  assert.equal((await send({ Origin: base })).status, 200); // same origin is fine
});

test('non-JSON bodies are refused (415)', async () => {
  const res = await fetch(base + '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain' },
    body: 'username=alice&password=x',
  });
  assert.equal(res.status, 415);
});

test('unexpected Host headers are rejected (DNS rebinding)', async () => {
  const http = require('node:http');
  const status = await new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: server.address().port, path: '/api/me', headers: { Host: 'evil.example' } },
      (r) => {
        r.resume();
        resolve(r.statusCode);
      }
    );
    req.on('error', reject);
    req.end();
  });
  assert.equal(status, 400);
});

test('passwords containing the username or exceeding 128 chars are handled', async () => {
  const r = await client()('POST', '/api/register', { username: 'frank', password: 'my-FRANK-secret' });
  assert.equal(r.status, 400);
  const long = await client()('POST', '/api/login', { username: 'bob', password: 'x'.repeat(5000) });
  assert.equal(long.status, 401);
});

test('user-supplied text is stored verbatim and never interpreted (SQL / HTML)', async () => {
  const evil = `x'); DROP TABLE users;-- <img src=x onerror=alert(1)>`;
  const res = await alice('POST', '/api/expenses', {
    description: evil,
    amount_cents: 100,
    date: '2026-12-02',
    paid_by: aliceId,
    split_type: 'equal',
    splits: [{ user_id: aliceId }],
  });
  assert.equal(res.status, 201);
  const list = await alice('GET', '/api/expenses');
  assert.ok(list.body.expenses.some((e) => e.description === evil));
  assert.equal((await alice('GET', '/api/me')).status, 200); // users table still alive
});

test('registration is capped at 10 users', async () => {
  // alice, bob, carol and dave exist already; add six more, the 11th must fail.
  for (let i = 0; i < 6; i++) {
    const r = await client()('POST', '/api/register', { username: `user${i}`, password: 'correct horse' });
    assert.equal(r.status, 201, `user${i}`);
  }
  const extra = await client()('POST', '/api/register', { username: 'toomany', password: 'correct horse' });
  assert.equal(extra.status, 403);
});
