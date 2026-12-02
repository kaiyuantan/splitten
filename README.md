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

## Security

| Risk | What the app does |
| --- | --- |
| SQL injection | Every query is parameterized; no SQL is built from user input |
| XSS | All user text is rendered with `textContent`, never `innerHTML`; strict CSP (`default-src 'none'`, scripts and styles from self only) |
| CSRF | `SameSite=Strict` cookie, plus `Origin` / `Sec-Fetch-Site` checks and JSON-only bodies on every state-changing request |
| Session theft | Random 256-bit token in an `HttpOnly` cookie; only its SHA-256 is stored; sessions expire after 7 days; `Secure` and HSTS when served over HTTPS (`COOKIE_SECURE=1`) |
| Password storage | scrypt with a per-user random salt; constant-time comparison; same work done for unknown usernames |
| Brute force | Login lockout per address + username and per address; invite-code guesses limited per account; sign-ups throttled per address |
| DNS rebinding | `Host` header allowlist (localhost only by default; set `ALLOWED_HOSTS=your.domain` to serve elsewhere) |
| Access control | 401 when logged out, 403 when not in the group, on every data route |
| Clickjacking and sniffing | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `no-store` on API responses |
| Dependencies | One runtime dependency (Express); `npm audit` reports 0 vulnerabilities |

This is built to run locally. If you ever put it on the internet, add HTTPS (and set `COOKIE_SECURE=1`) and run it behind a reverse proxy.

## Privacy

**What is stored.** Your username; a scrypt hash of your password (never the password itself); session tokens, but only their SHA-256; the group name and invite code; and every expense or payment you add or share in: description, amount, date, who paid, how it was split, and who created it.

**Who can see it.** Every member of your group sees the full expense list with usernames and everyone's share, because anyone can edit any expense. Balances are shown per person and only to signed-in members of the group. Nobody outside the group sees anything. The app sends nothing to third parties: no analytics, no external services.

**Free text.** Expense descriptions (up to 100 characters) are free text and are visible to the whole group. Do not put personal details about other people in them.

**Deleting your account.** Open *Account*, then *Delete my account* (you are asked for your password). Or call `DELETE /api/me` with `{"password": "..."}`. This:

- signs you out on every device and clears the session cookie;
- removes you from the group, so your place is free;
- renames your account to `former_member_<id>`, replaces your password hash with an unusable value so nobody can log in as you, and frees your username;
- keeps your expenses and shares.

Accounts are anonymised, not erased. Other members' balances depend on the expense history, so the history stays, and the expense list shows `former_member_<id>` where your name was. Deletion cannot be undone.

**If the last member deletes their account.** When the group has no members left, nobody living owns its ledger, so the group is removed along with its expenses, shares and invite code. The invite code stops working and a new group can be created. Anyone who deletes an account while others are still in the group does not trigger this.

**Downloading your data.** Open *Account*, then *Download my data* (or call `GET /api/me/export`). You get a JSON file with your username and account creation date (never the password hash), your group name, and every expense you paid or share in, with your own share and who paid. It leaves out other people's share amounts.

**Retention.** Your data is kept until you delete your account. There is no automatic expiry. The app runs on your own machine and keeps everything in `data/app.db`. To wipe everything, stop the server and delete the `data/` folder. That deletes every account and expense for the whole group, so do it only when everyone agrees.

## Tests

```bash
npm test
```

Covers auth, the 401/403 privacy rules, split math, edit/delete, settle up, the 10-user cap, account deletion (password check, sessions, balances kept intact) and the data export.

## API

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/api/register`, `/api/login`, `/api/logout` | |
| GET | `/api/me` | current user and group |
| DELETE | `/api/me` | delete (anonymise) your account; body `{"password": "..."}` |
| GET | `/api/me/export` | download your data as JSON |
| POST | `/api/group`, `/api/group/join` | create the group / join with invite code |
| GET | `/api/members` | group members |
| GET/POST | `/api/expenses` | list / create |
| PUT/DELETE | `/api/expenses/:id` | update / delete |
| POST | `/api/settlements` | record a payment |
| GET | `/api/balance` | your own balance only |
