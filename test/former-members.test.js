'use strict';
// Former members: editing their expenses, settling debts with them, and the last member leaving.
// Ugh, all of this is about people who are gone and still owed money. Why do they make me do this.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

// Own database: keeps this file's single group and user count away from the other test files.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'splitten-former-'));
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

// A tiny client that keeps its own cookie, like a browser would.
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
    return { status: res.status, body: await res.json().catch(() => ({})) };
  };
  send.state = state;
  return send;
}

const PASS = 'correct horse';
const alice = client();
const bob = client();
const carol = client();
const erin = client(); // registered, never joins the group: a stranger with no history
const frank = client(); // joins the group after it was deleted, to check the old code is dead
let aliceId, bobId, carolId, erinId, code;
let expenseIds = {};

const snapshot = (b) => ({
  net: b.net_cents,
  people: Object.fromEntries(b.people.filter((p) => p.cents !== 0).map((p) => [p.user_id, p.cents])),
});
const expenseById = async (who, id) => (await who('GET', '/api/expenses')).body.expenses.find((e) => e.id === id);

test('set up a group with three members and one stranger', async () => {
  aliceId = (await alice('POST', '/api/register', { username: 'alice', password: PASS })).body.user.id;
  code = (await alice('POST', '/api/group', { name: 'Flat 9' })).body.group.invite_code;
  bobId = (await bob('POST', '/api/register', { username: 'bob', password: PASS })).body.user.id;
  assert.equal((await bob('POST', '/api/group/join', { invite_code: code })).status, 200);
  carolId = (await carol('POST', '/api/register', { username: 'carol', password: PASS })).body.user.id;
  assert.equal((await carol('POST', '/api/group/join', { invite_code: code })).status, 200);
  erinId = (await erin('POST', '/api/register', { username: 'erin', password: PASS })).body.user.id;
});

test('build expenses: E1 groceries, E2 taxi (bob paid), E3 snacks (no bob)', async () => {
  const e1 = await alice('POST', '/api/expenses', {
    description: 'Groceries', amount_cents: 3000, date: '2026-11-01', paid_by: aliceId, split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }, { user_id: carolId }],
  });
  const e2 = await bob('POST', '/api/expenses', {
    description: 'Taxi', amount_cents: 600, date: '2026-11-02', paid_by: bobId, split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }],
  });
  const e3 = await alice('POST', '/api/expenses', {
    description: 'Snacks', amount_cents: 1000, date: '2026-11-03', paid_by: aliceId, split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: carolId }],
  });
  assert.equal(e1.status, 201);
  assert.equal(e2.status, 201);
  assert.equal(e3.status, 201);
  expenseIds = { groceries: e1.body.id, taxi: e2.body.id, snacks: e3.body.id };
});

test('bob leaves the group (anonymised) and his balance survives for alice', async () => {
  assert.equal((await bob('DELETE', '/api/me', { password: PASS })).status, 200);
  const b = (await alice('GET', '/api/balance')).body;
  // Groceries: bob owes 10.00. Taxi: alice owes bob 3.00. Net: bob owes alice 7.00.
  const bobRow = b.people.find((p) => p.user_id === bobId);
  assert.equal(bobRow.cents, 700);
  assert.equal(bobRow.username, `former_member_${bobId}`);
});

test('editing an expense with a former member keeps their share and the payer', async () => {
  const before = snapshot((await alice('GET', '/api/balance')).body);

  // The edit dialog sends every row it shows, including bob (former) with his share.
  const groceries = await alice('PUT', `/api/expenses/${expenseIds.groceries}`, {
    description: 'Groceries (edited)', amount_cents: 3000, date: '2026-11-01', paid_by: aliceId, split_type: 'exact',
    splits: [{ user_id: aliceId, value: 1000 }, { user_id: bobId, value: 1000 }, { user_id: carolId, value: 1000 }],
  });
  assert.equal(groceries.status, 200);
  const g = await expenseById(alice, expenseIds.groceries);
  assert.equal(g.paid_by, aliceId);
  assert.equal(g.description, 'Groceries (edited)');
  assert.deepEqual(g.shares.map((s) => [s.user_id, s.share_cents, s.input_value]).sort(), [
    [aliceId, 1000, 1000], [bobId, 1000, 1000], [carolId, 1000, 1000],
  ].sort());

  // A former payer stays the payer when the expense is edited.
  const taxi = await alice('PUT', `/api/expenses/${expenseIds.taxi}`, {
    description: 'Taxi', amount_cents: 600, date: '2026-11-02', paid_by: bobId, split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }],
  });
  assert.equal(taxi.status, 200);
  const t = await expenseById(alice, expenseIds.taxi);
  assert.equal(t.paid_by, bobId);
  assert.equal(t.shares.length, 2);

  assert.deepEqual(snapshot((await alice('GET', '/api/balance')).body), before);
});

test('a former member cannot be added to a different expense', async () => {
  const snacksBefore = await expenseById(alice, expenseIds.snacks);
  const addToSplit = await alice('PUT', `/api/expenses/${expenseIds.snacks}`, {
    description: 'Snacks', amount_cents: 1000, date: '2026-11-03', paid_by: aliceId, split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: carolId }, { user_id: bobId }],
  });
  assert.equal(addToSplit.status, 400);
  const makePayer = await alice('PUT', `/api/expenses/${expenseIds.snacks}`, {
    description: 'Snacks', amount_cents: 1000, date: '2026-11-03', paid_by: bobId, split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: carolId }],
  });
  assert.equal(makePayer.status, 400);
  const createWithFormer = await alice('POST', '/api/expenses', {
    description: 'New', amount_cents: 500, date: '2026-11-04', paid_by: aliceId, split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }],
  });
  assert.equal(createWithFormer.status, 400);
  // Nothing about snacks changed.
  assert.deepEqual(await expenseById(alice, expenseIds.snacks), snacksBefore);
});

test('settling with a former member works and zeroes the balance', async () => {
  const res = await alice('POST', '/api/settlements', { from_user: bobId, to_user: aliceId, amount_cents: 700, date: '2026-12-01' });
  assert.equal(res.status, 201);
  const b = (await alice('GET', '/api/balance')).body;
  assert.equal(b.people.find((p) => p.user_id === bobId), undefined); // zero balances are not listed
});

test('a former member can also be the receiver of a settlement', async () => {
  const res = await alice('POST', '/api/settlements', { from_user: aliceId, to_user: bobId, amount_cents: 100, date: '2026-12-01' });
  assert.equal(res.status, 201);
});

test('a stranger with no history in this group is still rejected', async () => {
  const toStranger = await alice('POST', '/api/settlements', { from_user: aliceId, to_user: erinId, amount_cents: 100, date: '2026-12-01' });
  assert.equal(toStranger.status, 400);
  const fromStranger = await alice('POST', '/api/settlements', { from_user: erinId, to_user: aliceId, amount_cents: 100, date: '2026-12-01' });
  assert.equal(fromStranger.status, 400);
  const unknownId = await alice('POST', '/api/settlements', { from_user: aliceId, to_user: 999999, amount_cents: 100, date: '2026-12-01' });
  assert.equal(unknownId.status, 400);
});

test('the last member leaving removes the group, its ledger and its invite code', async () => {
  // Alice leaves first: carol is still a member, so the group must survive.
  assert.equal((await alice('DELETE', '/api/me', { password: PASS })).status, 200);
  assert.equal((await carol('GET', '/api/me')).body.group.invite_code, code);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM expense_groups').get().n, 1);

  // Carol is the last one. The group, its expenses and its shares all go.
  assert.equal((await carol('DELETE', '/api/me', { password: PASS })).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM expense_groups').get().n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM expenses').get().n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM expense_shares').get().n, 0);

  // The old invite code no longer works, and a brand new group can be created.
  assert.equal((await frank('POST', '/api/register', { username: 'frank', password: PASS })).status, 201);
  assert.equal((await frank('POST', '/api/group/join', { invite_code: code })).status, 404);
  const created = await frank('POST', '/api/group', { name: 'New flat' });
  assert.equal(created.status, 201);
  assert.notEqual(created.body.group.invite_code, code);
});
