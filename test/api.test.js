'use strict';
// Ugh, tests. Fine. At least they prove the privacy rule actually works, baka.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const net = require('node:net');
const { spawn } = require('node:child_process');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'splitten-'));
process.env.DB_PATH = path.join(tmp, 'test.db');
// The in-process server reads these at require time, so don't let the developer's shell change it.
for (const key of ['NODE_ENV', 'ALLOWED_HOSTS', 'TRUST_PROXY', 'COOKIE_SECURE']) delete process.env[key];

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

// ---- reverse proxy (TRUST_PROXY) and Secure cookies ----
// These settings are read once at startup, so each case runs server.js as its own process.
// Ugh, spawning whole servers just to test one env var. Nobody said testing would be fun, nya.

function spawnServer(env) {
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {
      ...process.env,
      // Blank out anything inherited from the shell so each case controls its own settings.
      NODE_ENV: '',
      ALLOWED_HOSTS: '',
      TRUST_PROXY: '',
      COOKIE_SECURE: '',
      DB_PATH: path.join(tmp, `child-${Math.random().toString(36).slice(2)}.db`),
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.output = '';
  child.stdout.on('data', (d) => (child.output += d));
  child.stderr.on('data', (d) => (child.output += d));
  // 'close' (not 'exit') fires after stdout and stderr have fully drained, so child.output is complete.
  child.exited = new Promise((resolve) => child.on('close', (code) => resolve(code)));
  return child;
}

async function freePort() {
  return new Promise((resolve) => {
    const probe = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

async function startServer(env) {
  const port = await freePort();
  const child = spawnServer({ ...env, PORT: String(port) });
  child.base = `http://127.0.0.1:${port}`;
  let timer;
  try {
    await Promise.race([
      new Promise((resolve, reject) => {
        child.stdout.on('data', () => {
          if (child.output.includes('is running')) resolve();
        });
        child.exited.then((code) => reject(new Error(`server exited with ${code}: ${child.output}`)));
      }),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('server did not start')), 10000);
      }),
    ]);
  } catch (err) {
    child.kill();
    await child.exited;
    throw err;
  } finally {
    clearTimeout(timer);
  }
  return child;
}

async function withServer(env, fn) {
  const child = await startServer(env);
  try {
    await fn(child.base);
  } finally {
    child.kill();
    await child.exited; // Windows keeps the DB file locked until the process is gone.
  }
}

async function send(base, url, body, headers = {}) {
  const res = await fetch(base + url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  await res.text();
  return res;
}

const WRONG_LOGIN = { username: 'alice', password: 'wrong password' };

test('TRUST_PROXY off: X-Forwarded-For is ignored, so rotating it does not escape the rate limit', async () => {
  // Unset and "0" both mean off.
  for (const env of [{}, { TRUST_PROXY: '0' }]) {
    await withServer(env, async (base) => {
      for (let i = 1; i <= 10; i++) {
        assert.equal((await send(base, '/api/login', WRONG_LOGIN, { 'X-Forwarded-For': `203.0.113.${i}` })).status, 401);
      }
      // The app still sees one client (the socket address), so the 11th attempt is locked out.
      assert.equal((await send(base, '/api/login', WRONG_LOGIN, { 'X-Forwarded-For': '203.0.113.99' })).status, 429);
    });
  }
});

test('TRUST_PROXY=1: X-Forwarded-For identifies the real client', async () => {
  await withServer({ TRUST_PROXY: '1' }, async (base) => {
    const from = (ip) => send(base, '/api/login', WRONG_LOGIN, { 'X-Forwarded-For': ip });
    for (let i = 0; i < 10; i++) assert.equal((await from('198.51.100.7')).status, 401);
    assert.equal((await from('198.51.100.7')).status, 429); // the same client is locked out...
    assert.equal((await from('198.51.100.8')).status, 401); // ...but a different client is not.
  });
});

test('TRUST_PROXY parser: hop counts, lists and off values', () => {
  const { parseTrustProxy } = require('../server');
  assert.equal(parseTrustProxy(undefined), false);
  assert.equal(parseTrustProxy(''), false);
  assert.equal(parseTrustProxy('0'), false);
  assert.equal(parseTrustProxy('3'), 3);
  assert.deepEqual(parseTrustProxy('2001:db8::/32, 10.0.0.0/8'), ['2001:db8::/32', '10.0.0.0/8']);
  assert.throws(() => parseTrustProxy('::ffff:128.0.0.0/97'), /TRUST_PROXY/);
});

test('TRUST_PROXY accepts IPv6 subnets at startup and ignores X-Forwarded-For from outside them', async () => {
  await withServer({ TRUST_PROXY: '2001:db8::/32' }, async (base) => {
    // The client is 127.0.0.1, outside this subnet, so X-Forwarded-For must be ignored (no match).
    for (let i = 1; i <= 10; i++) {
      assert.equal((await send(base, '/api/login', WRONG_LOGIN, { 'X-Forwarded-For': `2001:db8::${i}` })).status, 401);
    }
    assert.equal((await send(base, '/api/login', WRONG_LOGIN, { 'X-Forwarded-For': '2001:db8::99' })).status, 429);
  });
  await withServer({ TRUST_PROXY: '127.0.0.0/8' }, async (base) => {
    const from = (ip) => send(base, '/api/login', WRONG_LOGIN, { 'X-Forwarded-For': ip });
    for (let i = 0; i < 10; i++) assert.equal((await from('198.51.100.7')).status, 401);
    assert.equal((await from('198.51.100.7')).status, 429);
    assert.equal((await from('198.51.100.8')).status, 401);
  });
});

test('TRUST_PROXY accepts a list of proxy addresses and subnets', async () => {
  await withServer({ TRUST_PROXY: '10.0.0.0/8, 127.0.0.1' }, async (base) => {
    const from = (ip) => send(base, '/api/login', WRONG_LOGIN, { 'X-Forwarded-For': ip });
    for (let i = 0; i < 10; i++) assert.equal((await from('198.51.100.7')).status, 401);
    assert.equal((await from('198.51.100.7')).status, 429);
    assert.equal((await from('198.51.100.8')).status, 401);
  });
});

async function sessionCookie(base, headers = {}) {
  const res = await send(base, '/api/register', { username: 'erin', password: 'correct horse' }, headers);
  assert.equal(res.status, 201);
  return { cookie: res.headers.get('set-cookie'), hsts: res.headers.get('strict-transport-security') };
}

test('production mode: session cookie is Secure and HSTS is sent', async () => {
  await withServer({ NODE_ENV: 'production' }, async (base) => {
    const { cookie, hsts } = await sessionCookie(base);
    assert.match(cookie, /; Secure/);
    assert.match(cookie, /HttpOnly/);
    assert.ok(hsts, 'Strict-Transport-Security should be set');
  });
});

test('local development: cookie and HSTS are not Secure by default', async () => {
  await withServer({}, async (base) => {
    const { cookie, hsts } = await sessionCookie(base);
    assert.doesNotMatch(cookie, /Secure/);
    assert.equal(hsts, null);
  });
});

test('a non-localhost ALLOWED_HOSTS entry makes the cookie Secure', async () => {
  await withServer({ ALLOWED_HOSTS: 'splitten.example' }, async (base) => {
    assert.match((await sessionCookie(base)).cookie, /; Secure/);
  });
});

test('COOKIE_SECURE=1 (or true/yes/on) forces Secure, and COOKIE_SECURE=0 turns off the production default', async () => {
  for (const value of ['1', 'true', 'yes', 'on']) {
    await withServer({ COOKIE_SECURE: value }, async (base) => {
      assert.match((await sessionCookie(base)).cookie, /; Secure/, value);
    });
  }
  await withServer({ NODE_ENV: 'production', COOKIE_SECURE: '0' }, async (base) => {
    assert.doesNotMatch((await sessionCookie(base)).cookie, /Secure/);
  });
  await withServer({ NODE_ENV: 'production', COOKIE_SECURE: 'false' }, async (base) => {
    assert.doesNotMatch((await sessionCookie(base)).cookie, /Secure/);
  });
});

test('X-Forwarded-Proto counts as HTTPS only behind a trusted proxy', async () => {
  const proto = { 'X-Forwarded-Proto': 'https' };
  await withServer({}, async (base) => {
    assert.doesNotMatch((await sessionCookie(base, proto)).cookie, /Secure/);
  });
  await withServer({ TRUST_PROXY: '1' }, async (base) => {
    const { cookie, hsts } = await sessionCookie(base, proto);
    assert.match(cookie, /; Secure/);
    assert.ok(hsts, 'HSTS should be sent for a request the proxy reports as HTTPS');
  });
  // COOKIE_SECURE=0 only switches off the default; it never strips Secure from a real HTTPS request.
  await withServer({ TRUST_PROXY: '1', COOKIE_SECURE: '0' }, async (base) => {
    assert.match((await sessionCookie(base, proto)).cookie, /; Secure/);
  });
});

test('bad TRUST_PROXY values stop the server at startup with a clear message', async () => {
  for (const bad of ['banana', '11', '10.0.0.256', '10.0.0.0/33', '2001:db8::/129', '10.0.0.1,', '1.2.3.4/8/9', '0.0.0.0/0', '0.0.0.0/1', '10.0.0.0/7', '::/0', '::/16', '::ffff:10.0.0.0/96', '::ffff:128.0.0.0/97', '2001:db8::/15', 'fe80::1%eth0']) {
    const child = spawnServer({ TRUST_PROXY: bad, PORT: String(await freePort()) });
    let timer;
    const code = await Promise.race([
      child.exited,
      new Promise((resolve) => {
        timer = setTimeout(() => resolve('still running'), 10000);
      }),
    ]);
    clearTimeout(timer);
    if (code === 'still running') child.kill();
    assert.notEqual(code, 'still running', `TRUST_PROXY=${bad} should have stopped the server`);
    assert.notEqual(code, 0, `TRUST_PROXY=${bad} should fail`);
    assert.match(child.output, /TRUST_PROXY/, `TRUST_PROXY=${bad}`);
  }
});
