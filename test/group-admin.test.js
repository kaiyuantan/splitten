'use strict';
// Revoking access: rotating invite codes, removing and leaving members, owner-only rules,
// session revocation, password change, the audit trail, and the database migration.
// Ugh, so many rules to test. Each one is a way somebody could get back in, baka.
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'splitten-admin-'));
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

// A tiny client that keeps one session cookie, like one browser would.
function client() {
  let cookie = '';
  const send = async (method, url, body) => {
    const res = await fetch(base + url, {
      method,
      headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return { status: res.status, body: await res.json().catch(() => ({})) };
  };
  send.cookie = () => cookie;
  return send;
}

async function register(c, username, password = 'correct horse') {
  const r = await c('POST', '/api/register', { username, password });
  assert.equal(r.status, 201, username);
  return r.body.user.id;
}

const anon = client();
const alice = client(); // owner
const bob = client();
const eve = client();
const dave = client();
const carol = client(); // registered, never joins
const gina = client();
const hank = client();
const ivan = client(); // never in the group, has no history
let aliceId, bobId, eveId, daveId, carolId, ginaId, ivanId;
let code; // current invite code
const issuedCodes = [];
let dinnerId;

test('setup: the owner creates the group, members join, expenses are recorded', async () => {
  aliceId = await register(alice, 'alice');
  bobId = await register(bob, 'bob');
  eveId = await register(eve, 'eve');
  daveId = await register(dave, 'dave');
  carolId = await register(carol, 'carol');
  ivanId = await register(ivan, 'ivan');

  const g = await alice('POST', '/api/group', { name: 'Flat 12B' });
  assert.equal(g.status, 201);
  code = g.body.group.invite_code;
  issuedCodes.push(code);
  for (const c of [bob, eve, dave]) {
    assert.equal((await c('POST', '/api/group/join', { invite_code: code })).status, 200);
  }

  // Dinner: alice paid 9.00 split three ways, so bob and eve each owe alice 3.00.
  const dinner = await alice('POST', '/api/expenses', {
    description: 'Dinner',
    amount_cents: 900,
    date: '2026-12-01',
    paid_by: aliceId,
    split_type: 'equal',
    splits: [{ user_id: aliceId }, { user_id: bobId }, { user_id: eveId }],
  });
  assert.equal(dinner.status, 201);
  dinnerId = dinner.body.id;

  // Taxi: bob paid 10.00 for himself and dave, so dave owes bob 5.00.
  const taxi = await bob('POST', '/api/expenses', {
    description: 'Taxi',
    amount_cents: 1000,
    date: '2026-12-01',
    paid_by: bobId,
    split_type: 'equal',
    splits: [{ user_id: bobId }, { user_id: daveId }],
  });
  assert.equal(taxi.status, 201);
});

test('owner-only actions return 403 for other members and non-members, 401 when logged out', async () => {
  assert.equal((await bob('POST', '/api/group/invite/rotate', {})).status, 403);
  assert.equal((await eve('POST', '/api/group/invite/rotate', {})).status, 403);
  assert.equal((await carol('POST', '/api/group/invite/rotate', {})).status, 403); // not in the group at all
  assert.equal((await anon('POST', '/api/group/invite/rotate', {})).status, 401);

  assert.equal((await bob('DELETE', `/api/group/members/${daveId}`)).status, 403);
  assert.equal((await carol('DELETE', `/api/group/members/${daveId}`)).status, 403);
  assert.equal((await bob('POST', '/api/group/owner', { user_id: bobId })).status, 403);
});

test('rotating the invite code kills the old one; expiry is enforced; bad expiry values are refused', async () => {
  const rotated = await alice('POST', '/api/group/invite/rotate', {});
  assert.equal(rotated.status, 200);
  assert.match(rotated.body.invite_code, /^[A-Z2-9]{8}$/);
  assert.notEqual(rotated.body.invite_code, code);
  assert.equal(rotated.body.invite_expires_at, null);
  code = rotated.body.invite_code;
  issuedCodes.push(code);

  ginaId = await register(gina, 'gina');
  // The old code no longer works.
  assert.equal((await gina('POST', '/api/group/join', { invite_code: issuedCodes[0] })).status, 404);

  for (const bad of [0, 721, 1.5, 'soon']) {
    assert.equal((await alice('POST', '/api/group/invite/rotate', { expires_in_hours: bad })).status, 400, String(bad));
  }

  // A code that expires in an hour is handed out with its expiry time.
  const timed = await alice('POST', '/api/group/invite/rotate', { expires_in_hours: 1 });
  assert.equal(timed.status, 200);
  issuedCodes.push(timed.body.invite_code);
  const expiresMs = Date.parse(timed.body.invite_expires_at);
  assert.ok(Math.abs(expiresMs - (Date.now() + 60 * 60 * 1000)) < 60 * 1000);

  // Pretend an hour has passed: the code is refused like a wrong one.
  db.prepare('UPDATE expense_groups SET invite_expires_at = ?').run(Date.now() - 1000);
  await register(hank, 'hank');
  assert.equal((await hank('POST', '/api/group/join', { invite_code: timed.body.invite_code })).status, 404);

  // Owner rotates again with no expiry, and the new code works for gina.
  const fresh = await alice('POST', '/api/group/invite/rotate', {});
  code = fresh.body.invite_code;
  issuedCodes.push(code);
  assert.equal((await gina('POST', '/api/group/join', { invite_code: code })).status, 200);
});

test('removing a member: owner only, not yourself, not strangers; their sessions die; their history stays', async () => {
  const bobBefore = (await bob('GET', '/api/balance')).body.net_cents;
  assert.equal(bobBefore, 200); // +5.00 from dave, -3.00 to alice
  const oldCode = code; // the code that was live right before dave is removed

  assert.equal((await alice('DELETE', `/api/group/members/${aliceId}`)).status, 400);
  assert.equal((await alice('DELETE', '/api/group/members/999999')).status, 404);
  assert.equal((await alice('DELETE', `/api/group/members/${carolId}`)).status, 404); // registered, not a member

  const removed = await alice('DELETE', `/api/group/members/${daveId}`);
  assert.equal(removed.status, 200);

  // Dave's old session is dead, so he is logged out right away.
  assert.equal((await dave('GET', '/api/me')).status, 401);
  // Logging back in works, but the group is gone for him: 403.
  const daveAgain = client();
  assert.equal((await daveAgain('POST', '/api/login', { username: 'dave', password: 'correct horse' })).status, 200);
  assert.equal((await daveAgain('GET', '/api/balance')).status, 403);
  assert.equal((await daveAgain('GET', '/api/expenses')).status, 403);

  // The invite code changed with the removal: the response carries the fresh code, with no expiry.
  const fresh = removed.body.invite_code;
  assert.match(fresh, /^[A-Z2-9]{8}$/);
  assert.notEqual(fresh, oldCode);
  assert.equal(removed.body.invite_expires_at, null);
  issuedCodes.push(fresh);
  code = fresh;

  // Dave cannot rejoin with the old code, and it stays dead after the removal.
  assert.equal((await daveAgain('POST', '/api/group/join', { invite_code: oldCode })).status, 404);
  assert.equal((await dave('POST', '/api/group/join', { invite_code: oldCode })).status, 401);

  // The fresh code works for someone new, so the owner can still add people.
  const jun = client();
  await register(jun, 'jun');
  assert.equal((await jun('POST', '/api/group/join', { invite_code: fresh })).status, 200);
  assert.equal((await jun('POST', '/api/group/leave', {})).status, 200);
  assert.equal((await daveAgain('POST', '/api/group/join', { invite_code: oldCode })).status, 404);

  // Dave's debt to bob is history, so bob's balance is unchanged.
  assert.equal((await bob('GET', '/api/balance')).body.net_cents, bobBefore);
  const bobPeople = (await bob('GET', '/api/balance')).body.people;
  assert.ok(bobPeople.some((p) => p.user_id === daveId && p.cents === 500));

  const members = await alice('GET', '/api/members');
  assert.ok(!members.body.members.some((m) => m.id === daveId));
});

test('leaving: the owner cannot leave, others can, and nobody else’s balance moves', async () => {
  const aliceBefore = (await alice('GET', '/api/balance')).body.net_cents;
  assert.equal(aliceBefore, 600); // bob 3.00 + eve 3.00

  assert.equal((await alice('POST', '/api/group/leave', {})).status, 409);

  assert.equal((await eve('POST', '/api/group/leave', {})).status, 200);
  assert.equal((await alice('GET', '/api/balance')).body.net_cents, aliceBefore);
  assert.equal((await bob('GET', '/api/balance')).body.net_cents, 200);

  // Eve is still owed-to in alice's list as a former member, so she can be settled with.
  const aliceBal = (await alice('GET', '/api/balance')).body;
  assert.ok(aliceBal.people.some((p) => p.user_id === eveId && p.cents === 300));
  assert.equal((await eve('GET', '/api/balance')).status, 403);
  assert.equal((await eve('GET', '/api/me')).body.group, null);

  const members = await alice('GET', '/api/members');
  assert.ok(!members.body.members.some((m) => m.id === eveId));

  const pay = await alice('POST', '/api/settlements', { from_user: eveId, to_user: aliceId, amount_cents: 300, date: '2026-12-02' });
  assert.equal(pay.status, 201);
  assert.equal((await alice('GET', '/api/balance')).body.net_cents, 300);
  // Someone with no history in the group still can't be settled with.
  const noHistory = await alice('POST', '/api/settlements', { from_user: ivanId, to_user: aliceId, amount_cents: 1, date: '2026-12-02' });
  assert.equal(noHistory.status, 400);
});

test('handing ownership over lets the old owner leave; the new owner gets the owner powers', async () => {
  assert.equal((await alice('POST', '/api/group/owner', { user_id: bobId })).status, 200);
  assert.equal((await alice('POST', '/api/group/invite/rotate', {})).status, 403); // no longer the owner
  assert.equal((await bob('POST', '/api/group/owner', { user_id: bobId })).status, 400); // already the owner
  assert.equal((await bob('POST', '/api/group/owner', { user_id: carolId })).status, 400); // not a member

  const rotated = await bob('POST', '/api/group/invite/rotate', {});
  assert.equal(rotated.status, 200);
  code = rotated.body.invite_code;
  issuedCodes.push(code);

  assert.equal((await alice('POST', '/api/group/leave', {})).status, 200);
  assert.equal((await bob('GET', '/api/balance')).body.net_cents, 200);
  assert.equal((await alice('GET', '/api/balance')).status, 403);
});

test('password change: wrong or weak passwords are refused, other sessions die, this one stays', async () => {
  const aliceA = alice; // still logged in
  const aliceB = client();
  assert.equal((await aliceB('POST', '/api/login', { username: 'alice', password: 'correct horse' })).status, 200);

  assert.equal((await aliceA('POST', '/api/me/password', { current_password: 'wrong one', new_password: 'river stone lamp' })).status, 403);
  assert.equal((await aliceA('POST', '/api/me/password', { current_password: 'correct horse', new_password: 'short' })).status, 400);
  assert.equal((await aliceA('POST', '/api/me/password', { current_password: 'correct horse', new_password: 'alice-is-here-1' })).status, 400);
  assert.equal((await aliceA('POST', '/api/me/password', {})).status, 400);

  assert.equal((await aliceA('POST', '/api/me/password', { current_password: 'correct horse', new_password: 'river stone lamp' })).status, 200);

  assert.equal((await aliceB('GET', '/api/me')).status, 401);
  assert.equal((await aliceA('GET', '/api/me')).status, 200);

  const old = client();
  assert.equal((await old('POST', '/api/login', { username: 'alice', password: 'correct horse' })).status, 401);
  const fresh = client();
  assert.equal((await fresh('POST', '/api/login', { username: 'alice', password: 'river stone lamp' })).status, 200);
});

test('log out everywhere: every session dies, including this one, and the cookie is cleared', async () => {
  const aliceC = client();
  assert.equal((await aliceC('POST', '/api/login', { username: 'alice', password: 'river stone lamp' })).status, 200);

  assert.equal((await anon('POST', '/api/me/sessions/revoke-all')).status, 401); // needs a session

  // Revoke from alice's current session; the response must clear the cookie.
  const res = await fetch(base + '/api/me/sessions/revoke-all', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: alice.cookie() },
    body: '{}',
  });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('set-cookie'), /^sid=; .*Max-Age=0/);

  assert.equal((await alice('GET', '/api/me')).status, 401);
  assert.equal((await aliceC('GET', '/api/me')).status, 401);
});

test('audit trail: every change is recorded, members can read it, outsiders and guests cannot', async () => {
  // Some more writes so the log covers edit and delete too.
  const snack = await bob('POST', '/api/expenses', {
    description: 'Snacks',
    amount_cents: 600,
    date: '2026-12-03',
    paid_by: bobId,
    split_type: 'equal',
    splits: [{ user_id: bobId }, { user_id: ginaId }],
  });
  assert.equal(snack.status, 201);
  const edit = await bob('PUT', `/api/expenses/${snack.body.id}`, {
    description: 'Snacks (edited)',
    amount_cents: 700,
    date: '2026-12-03',
    paid_by: bobId,
    split_type: 'equal',
    splits: [{ user_id: bobId }, { user_id: ginaId }],
  });
  assert.equal(edit.status, 200);
  assert.equal((await bob('DELETE', `/api/expenses/${snack.body.id}`)).status, 200);

  const log = await bob('GET', '/api/audit');
  assert.equal(log.status, 200);
  const actions = new Set(log.body.entries.map((e) => e.action));
  for (const a of ['group.create', 'expense.create', 'expense.update', 'expense.delete', 'payment.create', 'member.join', 'member.remove', 'member.leave', 'invite.rotate', 'owner.transfer']) {
    assert.ok(actions.has(a), a);
  }
  assert.ok(log.body.entries.length <= 100);
  assert.equal(log.body.entries[0].action, 'expense.delete'); // newest first
  assert.ok(log.body.entries.every((e) => typeof e.actor_name === 'string' && e.actor_name.length > 0));

  // No secrets in the log: none of the invite codes ever issued appear in it.
  const text = JSON.stringify(log.body);
  for (const c of issuedCodes) assert.ok(!text.includes(c), 'an invite code leaked into the audit log');

  assert.equal((await carol('GET', '/api/audit')).status, 403);
  assert.equal((await anon('GET', '/api/audit')).status, 401);
  assert.equal((await dave('GET', '/api/audit')).status, 401); // dave's session was revoked above, so no login at all
});

test('the group creation is audited, with the group name and no code in it', async () => {
  // Alice has left the group by now, so the current owner (bob) reads the log.
  const log = await bob('GET', '/api/audit');
  assert.equal(log.status, 200);
  const created = log.body.entries.find((e) => e.action === 'group.create');
  assert.ok(created, 'no group.create row');
  assert.equal(created.summary, 'Flat 12B created the group');
  assert.equal(created.actor_name, 'alice');
  assert.equal(log.body.entries.filter((e) => e.action === 'group.create').length, 1);
  assert.ok(!JSON.stringify(log.body).includes(issuedCodes[0]));
});

test('the audit log keeps only the newest 1000 rows per group', async () => {
  const groupId = db.prepare('SELECT id FROM expense_groups').get().id;
  const insert = db.prepare(
    'INSERT INTO audit_log (group_id, actor_user_id, action, expense_id, summary) VALUES (?, ?, ?, ?, ?)'
  );
  // Insert straight through the db handle, so no prune runs until the next real audit write.
  for (let i = 0; i < 1100; i++) insert.run(groupId, bobId, 'filler', null, `filler ${i}`);
  assert.ok(db.prepare('SELECT COUNT(*) AS n FROM audit_log WHERE group_id = ?').get(groupId).n > 1000);

  // One real change (the owner rotates the code) writes an audit row, which triggers the prune.
  assert.equal((await bob('POST', '/api/group/invite/rotate', {})).status, 200);

  const count = db.prepare('SELECT COUNT(*) AS n FROM audit_log WHERE group_id = ?').get(groupId).n;
  assert.equal(count, 1000);
  const newest = db.prepare('SELECT action FROM audit_log WHERE group_id = ? ORDER BY id DESC LIMIT 1').get(groupId);
  assert.equal(newest.action, 'invite.rotate');
  // The 999 newest fillers survive, so the oldest one left is "filler 101".
  const oldest = db.prepare("SELECT summary FROM audit_log WHERE group_id = ? AND action = 'filler' ORDER BY id ASC LIMIT 1").get(groupId);
  assert.equal(oldest.summary, 'filler 101');
  const fillers = db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE group_id = ? AND action = 'filler'").get(groupId).n;
  assert.equal(fillers, 999);
});

test('an existing database without the new column gets it added, and keeps its data', async () => {
  const { DatabaseSync } = require('node:sqlite');
  const oldPath = path.join(tmp, 'old.db');
  const old = new DatabaseSync(oldPath);
  old.exec(`
    CREATE TABLE expense_groups (
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, invite_code TEXT NOT NULL UNIQUE,
      created_by INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    INSERT INTO expense_groups (name, invite_code, created_by) VALUES ('Old flat', 'OLDCODE1', 1);
  `);
  old.close();

  const dbModule = path.join(__dirname, '..', 'db.js');
  const script = `const { db } = require(${JSON.stringify(dbModule)});
    console.log(JSON.stringify(db.prepare('SELECT name, invite_expires_at FROM expense_groups').all()));`;
  for (let run = 0; run < 2; run++) {
    // Run twice: the second start must not fail on a column that already exists.
    const out = spawnSync(process.execPath, ['-e', script], {
      env: { ...process.env, DB_PATH: oldPath },
      encoding: 'utf8',
    });
    assert.equal(out.status, 0, out.stderr);
    assert.deepEqual(JSON.parse(out.stdout.trim().split('\n').pop()), [{ name: 'Old flat', invite_expires_at: null }]);
  }
});
