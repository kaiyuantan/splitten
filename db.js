'use strict';
// Ugh... a database file. Of course I have to write the schema by hand. Whatever, baka SQL.
const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const fs = require('node:fs');

const dbPath = process.env.DB_PATH || path.join(__dirname, 'data', 'app.db');
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

const db = new DatabaseSync(dbPath);
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

// Why is it always ME who has to decide the table names?! "groups" is a reserved word
// in newer SQLite, so it's expense_groups. Don't look at me like that. It's not like I wanted to.
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS expense_groups (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL,
  invite_code TEXT NOT NULL UNIQUE,
  created_by  INTEGER NOT NULL REFERENCES users(id),
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- A user can belong to at most one group (user_id is the primary key).
CREATE TABLE IF NOT EXISTS members (
  user_id   INTEGER PRIMARY KEY REFERENCES users(id),
  group_id  INTEGER NOT NULL REFERENCES expense_groups(id),
  joined_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS expenses (
  id           INTEGER PRIMARY KEY,
  group_id     INTEGER NOT NULL REFERENCES expense_groups(id),
  description  TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  expense_date TEXT NOT NULL,
  paid_by      INTEGER NOT NULL REFERENCES users(id),
  split_type   TEXT NOT NULL CHECK (split_type IN ('equal','exact','percent','settlement')),
  created_by   INTEGER NOT NULL REFERENCES users(id),
  created_at   TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

-- input_value keeps what the user typed (cents for exact, basis points for percent)
-- so that editing an expense shows the original numbers. Tch, extra column. Fine.
CREATE TABLE IF NOT EXISTS expense_shares (
  expense_id  INTEGER NOT NULL REFERENCES expenses(id) ON DELETE CASCADE,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  share_cents INTEGER NOT NULL CHECK (share_cents >= 0),
  input_value INTEGER,
  PRIMARY KEY (expense_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_expenses_group ON expenses(group_id, expense_date);

-- Append-only record of group changes. Written in the same transaction as the change itself.
-- Summaries must never hold secrets: no invite codes, no password hashes, no tokens.
CREATE TABLE IF NOT EXISTS audit_log (
  id            INTEGER PRIMARY KEY,
  group_id      INTEGER NOT NULL REFERENCES expense_groups(id),
  actor_user_id INTEGER NOT NULL REFERENCES users(id),
  action        TEXT NOT NULL,
  expense_id    INTEGER,
  summary       TEXT NOT NULL,
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_group ON audit_log(group_id, id);
`);

// Existing databases were created before invite codes could expire. Add the column only if it's missing.
if (!db.prepare('PRAGMA table_info(expense_groups)').all().some((c) => c.name === 'invite_expires_at')) {
  db.exec('ALTER TABLE expense_groups ADD COLUMN invite_expires_at INTEGER');
}

// Run fn inside a transaction. Rolls back if it throws. (Nobody thanks me for this, you know.)
function tx(fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

module.exports = { db, tx };
