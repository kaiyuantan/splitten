# SplitTen

A small Splitwise-style CRUD app for a group of up to 10 people. Log in, add shared expenses, and see who owes whom, in SGD.

**Stack:** Node.js + Express, SQLite (built-in `node:sqlite`), vanilla HTML/CSS/JS. No build step.

## Run it

Requires Node 22.13 or newer (for the built-in `node:sqlite`).

```bash
npm install
npm start
```

Then open <http://localhost:3000>.

The database is created automatically at `data/app.db`. Delete the `data/` folder to start fresh.

## How it works

- **Login:** username + password (scrypt-hashed), httpOnly session cookie. Registration is capped at 10 accounts.
- **One group:** the first person to sign in creates the group and gets an invite code. Everyone else creates an account, then joins by entering the code. An account that isn't in the group sees nothing.
- **CRUD:** create, read, update and delete expenses. Anyone in the group can edit or delete any expense.
- **Splits:** equal (default), exact amounts, or percentages. Amounts are stored as integer cents; leftover cents go to whoever has the largest remainder.
- **Settle up:** record a payment between two members; it cancels out debt.
- **Balances (the shared action):** balances are only visible to signed-in members of the group. The balance view shows *your own* net balance and what you owe or are owed per person. The API returns 401 when logged out and 403 when logged in but not in the group. (Everyone in the group can see the expense list itself, since anyone can edit it.)

## Tests

```bash
npm test
```

Covers auth, the 401/403 privacy rules, split math, edit/delete, settle up, and the 10-user cap.

## API

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/api/register`, `/api/login`, `/api/logout` | |
| GET | `/api/me` | current user and group |
| POST | `/api/group`, `/api/group/join` | create the group / join with invite code |
| GET | `/api/members` | group members |
| GET/POST | `/api/expenses` | list / create |
| PUT/DELETE | `/api/expenses/:id` | update / delete |
| POST | `/api/settlements` | record a payment |
| GET | `/api/balance` | your own balance only |
