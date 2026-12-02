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
- **Owner:** the person who created the group. Only the owner can rotate the invite code, remove members, or hand the group to another member.
- **Revoking access:** rotating the code makes the old one stop working at once. The owner can also give the new code an expiry (1 hour to 30 days). Removing a member logs them out everywhere and cuts their access straight away.
- **Leaving:** any member except the owner can leave. The owner must hand the group to another member first (or the owner can't leave while others remain). Leaving or being removed keeps all past expenses and payments, and nobody else's balance changes. Someone who left still appears in your balance until the money between you is settled, and you can record a payment with them.
- **Editing old expenses:** an expense that involves someone who has left can't be edited (they are no longer a group member). Delete it and add it again instead.
- **Sessions and passwords:** "Change password" logs out every other device and keeps this one. "Log out everywhere" ends every session, including this one.
- **Activity:** every expense add, edit or delete, payment, member join, leave or removal, invite rotation and ownership change is written to an audit log in the same transaction as the change. Members see the latest 100 entries. Summaries never contain invite codes or passwords.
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
| POST | `/api/group`, `/api/group/join` | create the group / join with invite code (expired codes are refused) |
| POST | `/api/group/invite/rotate` | owner only. New invite code; optional `expires_in_hours` (1-720) |
| POST | `/api/group/leave` | any member except the owner |
| DELETE | `/api/group/members/:id` | owner only. Removes the member and all their sessions |
| POST | `/api/group/owner` | owner only. Body `{ "user_id": n }` hands over ownership |
| GET | `/api/members` | group members |
| GET/POST | `/api/expenses` | list / create |
| PUT/DELETE | `/api/expenses/:id` | update / delete |
| POST | `/api/settlements` | record a payment |
| GET | `/api/balance` | your own balance only (includes people who have left) |
| GET | `/api/audit` | latest 100 group actions, members only |
| POST | `/api/me/password` | body `current_password`, `new_password`; logs out every other session |
| POST | `/api/me/sessions/revoke-all` | log out everywhere and clear the cookie |

Existing databases are upgraded automatically on start: the `invite_expires_at` column is added if it's missing, and the `audit_log` table is created.
