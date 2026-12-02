'use strict';
// Account deletion, data export, and the balances that must survive a deletion.
// Ugh, every assertion in here is about somebody else's money. No pressure, baka.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

// Own database: the api.test.js registration cap needs its own 10 slots, so keep files apart.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'splitten-account-'));
process.env.DB_PATH = path.join(tmp, 'test.db');

const { app } = require('../server');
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
  db.close(); // Windows refuses to delete a file that's still open. Of course it does.
  fs.rmSync(tmp, { recursive: true, force: true });
});

// A tiny client that remembers its own cookie, like a browser would. state.cookie exposes it,
// so a test can keep an old session around and prove it died.
function client() {
  const state = { cookie: '' };
  const send = async (method, url, body) => {
    const res = await fetch(base + url, {
      method,
      headers: { 'Content-Type': 'application/json', ...(state.cookie ? { Cookie: state.cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get('set-cookie');
    if (set) state.cookie = set.startsWith('sid=') && !set.startsWith('sid=;') ? set.split(';')[0] : '';
    return { status: res.status, headers: res.headers, body: await res.json().catch(() => ({})) };
  };
  send.state = state;
  return send;
}

// Balances keyed by user id, so a renamed (anonymised) person still compares as the same person.
// Zero-balance rows are skipped: they carry no money, and they are the only rows that may come and go.
const snapshot = (b) => ({
  net: b.net_cents,
  people: Object.fromEntries(b.people.filter((p) => p.cents !== 0).map((p) => [p.user_id, p.cents])),
});

const PASS = 'correct horse';
const anon = client();
const alice = client();
const bob = client();
const bobPhone = client(); // bob's second device: its session must die too
const carol = client();
let aliceId, bobId, carolId, code;
let bobOldCookie, bobPhoneCookie;
let before;

test('build a ledger with three members', async () => {
  const a = await alice('POST', '/api/register', { username: 'alice', password: PASS });
  assert.equal(a.status, 201);
  aliceId = a.body.user.id;
  code = (await alice('POST', '/api/group', { name: 'Flat 7' })).body.group.invite_code;

  const b = await bob('POST', '/api/register', { username: 'bob', password: PASS });
  bobId = b.body.user.id;
  assert.equal((await bob('POST', '/api/group/join', { invite_code: code })).status, 200);
  assert.equal((await bobPhone('POST', '/api/login', { username: 'bob', password: PASS })).status, 200);

  const c = await carol('POST', '/api/register', { username: 'carol', password: PASS });
  carolId = c.body.user.id;
  assert.equal((await carol('POST', '/api/group/join', { invite_code: code })).status, 200);

  // Groceries: 30.00 split three ways, alice paid -> bob and carol owe alice 10.00 each.
  const e1 = await alice('POST', '/api/expenses', {
    description: 'Groceries',
    amount_cents: 3000,
    date: '2026-11-01',
    paid_by: aliceId,
    split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }, { user_id: carolId }],
  });
  // Taxi: 6.00 split two ways, bob paid -> alice owes bob 3.00.
  const e2 = await bob('POST', '/api/expenses', {
    description: 'Taxi',
    amount_cents: 600,
    date: '2026-11-02',
    paid_by: bobId,
    split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }],
  });
  // Carol pays alice 2.00 back.
  const e3 = await carol('POST', '/api/settlements', { from_user: carolId, to_user: aliceId, amount_cents: 200, date: '2026-11-03' });
  assert.equal(e1.status, 201);
  assert.equal(e2.status, 201);
  assert.equal(e3.status, 201);
});

test('balances before deletion (the numbers that must not move)', async () => {
  before = {
    alice: snapshot((await alice('GET', '/api/balance')).body),
    carol: snapshot((await carol('GET', '/api/balance')).body),
  };
  // Alice: bob owes 10.00 - 3.00 = 7.00, carol owes 10.00 - 2.00 = 8.00.
  assert.deepEqual(before.alice, { net: 1500, people: { [bobId]: 700, [carolId]: 800 } });
  assert.deepEqual(before.carol, { net: -800, people: { [aliceId]: -800 } });
  assert.equal((await carol('GET', '/api/balance')).body.people.length, 2); // alice and bob, zero for bob
});

test('the export holds only the caller data: no password hash, no other shares', async () => {
  const res = await carol('GET', '/api/me/export');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-disposition'), /^attachment;/);
  assert.doesNotMatch(JSON.stringify(res.body), /scrypt|password/i);
  assert.equal('password_hash' in res.body.account, false);
  assert.equal(res.body.account.username, 'carol');
  assert.equal(res.body.group.name, 'Flat 7');
  // Carol is in Groceries and her payment, but not in the Taxi between alice and bob.
  assert.deepEqual(res.body.expenses.map((e) => e.description).sort(), ['Groceries', 'Settle up']);
  const groceries = res.body.expenses.find((e) => e.description === 'Groceries');
  assert.equal(groceries.my_share_cents, 1000);
  assert.equal(groceries.paid_by, 'alice');
  assert.equal(groceries.shares, undefined); // nobody else's share amounts
  assert.equal(res.body.expenses.find((e) => e.description === 'Settle up').paid_to, 'alice');
});

test('export and deletion both require a login (401)', async () => {
  assert.equal((await anon('GET', '/api/me/export')).status, 401);
  assert.equal((await anon('DELETE', '/api/me', { password: PASS })).status, 401);
});

test('deleting the account needs the current password', async () => {
  assert.equal((await bob('DELETE', '/api/me')).status, 400);
  assert.equal((await bob('DELETE', '/api/me', { password: 'wrong wrong wrong' })).status, 403);
  assert.equal((await bob('DELETE', '/api/me', { password: 'x'.repeat(5000) })).status, 403);
  // Still logged in, still a member, nothing changed.
  assert.equal((await bob('GET', '/api/me')).status, 200);
  assert.equal((await bob('GET', '/api/balance')).status, 200);
});

test('repeated wrong passwords lock the deletion (429)', async () => {
  const dave = client();
  assert.equal((await dave('POST', '/api/register', { username: 'dave', password: PASS })).status, 201);
  for (let i = 0; i < 5; i++) {
    assert.equal((await dave('DELETE', '/api/me', { password: 'nope nope nope' })).status, 403);
  }
  assert.equal((await dave('DELETE', '/api/me', { password: PASS })).status, 429);
  assert.equal((await dave('GET', '/api/me')).status, 200); // a lockout does not log you out
});

test('deleting the account anonymises it and clears the session cookie', async () => {
  bobOldCookie = bob.state.cookie;
  bobPhoneCookie = bobPhone.state.cookie;
  const res = await bob('DELETE', '/api/me', { password: PASS });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('set-cookie'), /^sid=;.*Max-Age=0/);
  assert.equal(bob.state.cookie, '');

  const row = db.prepare('SELECT username, password_hash, deleted_at FROM users WHERE id = ?').get(bobId);
  assert.equal(row.username, `former_member_${bobId}`);
  assert.equal(row.password_hash.startsWith('scrypt$'), false);
  assert.notEqual(row.deleted_at, null);
  // Membership and sessions are gone; the ledger rows that other people's balances use are not.
  assert.equal(db.prepare('SELECT 1 FROM members WHERE user_id = ?').get(bobId), undefined);
  assert.equal(db.prepare('SELECT 1 FROM sessions WHERE user_id = ?').get(bobId), undefined);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM expense_shares WHERE user_id = ?').get(bobId).n, 2);
});

test('sessions die on every device', async () => {
  for (const cookie of [bobOldCookie, bobPhoneCookie]) {
    const r = await fetch(base + '/api/me', { headers: { Cookie: cookie } });
    assert.equal(r.status, 401);
    const e = await fetch(base + '/api/me/export', { headers: { Cookie: cookie } });
    assert.equal(e.status, 401);
  }
});

test('login fails afterwards, with the old username or the placeholder', async () => {
  const fresh = client();
  assert.equal((await fresh('POST', '/api/login', { username: 'bob', password: PASS })).status, 401);
  assert.equal((await fresh('POST', '/api/login', { username: `former_member_${bobId}`, password: PASS })).status, 401);
});

test('the freed username is reusable, but the placeholder prefix is reserved', async () => {
  const newBob = client();
  const r = await newBob('POST', '/api/register', { username: 'bob', password: PASS });
  assert.equal(r.status, 201);
  assert.notEqual(r.body.user.id, bobId);
  assert.equal((await client()('POST', '/api/register', { username: `former_member_${bobId}`, password: PASS })).status, 400);
  assert.equal((await client()('POST', '/api/register', { username: 'Former_Member_9', password: PASS })).status, 400);
});

test('remaining members keep exactly the same balances', async () => {
  // Bob's 7.00 still shows up for alice, under his placeholder name.
  const aliceNow = (await alice('GET', '/api/balance')).body;
  const carolNow = (await carol('GET', '/api/balance')).body;
  assert.deepEqual(snapshot(aliceNow), before.alice);
  assert.deepEqual(snapshot(carolNow), before.carol);
  assert.equal(aliceNow.people.find((p) => p.user_id === bobId).username, `former_member_${bobId}`);
  // Nobody else learns anything new: carol still sees only alice.
  assert.equal(carolNow.people.length, 1);
});

test('a deleted member leaves the member list and the expense list keeps the ledger', async () => {
  const members = (await alice('GET', '/api/members')).body.members.map((m) => m.username);
  assert.deepEqual(members, ['alice', 'carol']);
  const expenses = (await alice('GET', '/api/expenses')).body.expenses;
  const taxi = expenses.find((e) => e.description === 'Taxi');
  assert.equal(taxi.paid_by_name, `former_member_${bobId}`);
  const exp = await alice('GET', '/api/me/export');
  const taxiExport = exp.body.expenses.find((e) => e.description === 'Taxi');
  assert.equal(taxiExport.paid_by, `former_member_${bobId}`);
  assert.equal(taxiExport.my_share_cents, 300);
});

test('the registration cap counts only active accounts', async () => {
  // Active now: alice, carol, dave, and the new bob = 4. Six more fill the 10 slots.
  const users = [];
  for (let i = 0; i < 6; i++) {
    const u = client();
    const r = await u('POST', '/api/register', { username: `user${i}`, password: PASS });
    assert.equal(r.status, 201, `user${i}`);
    users.push(u);
  }
  assert.equal((await client()('POST', '/api/register', { username: 'toomany', password: PASS })).status, 403);
  // One of them deletes: the slot is free again.
  assert.equal((await users[0]('DELETE', '/api/me', { password: PASS })).status, 200);
  assert.equal((await client()('POST', '/api/register', { username: 'toomany', password: PASS })).status, 201);
});
