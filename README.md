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
| Brute force | Login lockout per address + username and per address; invite-code guesses limited per account; sign-ups throttled per address (this includes guesses at the registration secret) |
| Registration abuse | Open sign-up is capped at 10 accounts. Set `REGISTRATION_SECRET` to a long random string and sign-up also needs it (compared in constant time, surrounding spaces ignored; unset means open, as before, and a blank value is treated as unset with a startup warning). Set `REGISTRATION_EXPIRY_DAYS` (default `7`; `0`, a blank value, or anything that isn't a whole number of days from 0 to 99999, turns it off) so accounts that never joined the group are deleted at startup and hourly, which frees their slots. The clock starts at sign-up, or at the group's creation if that is later. A full list, or a taken name, triggers the sweep straight away. Until the group is created, only a full list does. The earliest sign-up (the likely founder) is always kept, but later sign-ups past their window can be removed, so the founder should create the group promptly. Members and anyone who created or paid for an expense are never deleted. Note: the default applies on the first start after upgrading, so accounts that are already more than 7 days old and never joined will be removed then; set `REGISTRATION_EXPIRY_DAYS=0` first if you want to keep them |
| Username enumeration (accepted risk) | Taken usernames get a 409 "That username is taken.", so a sign-up attempt reveals whether a name exists. This can't be avoided while users pick their own usernames. It is limited by the per-address sign-up throttle, and the login response is identical for unknown and wrong usernames. Keep the registration secret set if you don't want strangers probing |
| DNS rebinding | `Host` header allowlist (localhost only by default; set `ALLOWED_HOSTS=your.domain` to serve elsewhere) |
| Access control | 401 when logged out, 403 when not in the group, on every data route |
| Clickjacking and sniffing | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `no-store` on API responses |
| Dependencies | One runtime dependency (Express); `npm audit` reports 0 vulnerabilities |

This is built to run locally. If you ever put it on the internet, add HTTPS (and set `COOKIE_SECURE=1`) and run it behind a reverse proxy.

## Tests

```bash
npm test
```

Covers auth, the 401/403 privacy rules, split math, edit/delete, settle up, and the 10-user cap. `test/registration.test.js` runs in its own test process and covers the registration secret, the config endpoint and the expiry cleanup.

## API

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/api/register`, `/api/login`, `/api/logout` | |
| GET | `/api/config` | public; only says whether `REGISTRATION_SECRET` is required |
| GET | `/api/me` | current user and group |
| POST | `/api/group`, `/api/group/join` | create the group / join with invite code |
| GET | `/api/members` | group members |
| GET/POST | `/api/expenses` | list / create |
| PUT/DELETE | `/api/expenses/:id` | update / delete |
| POST | `/api/settlements` | record a payment |
| GET | `/api/balance` | your own balance only |
