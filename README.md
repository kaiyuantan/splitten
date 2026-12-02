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
| Session theft | Random 256-bit token in an `HttpOnly` cookie; only its SHA-256 is stored; sessions expire after 7 days; `Secure` cookies and HSTS are on by default when `NODE_ENV=production` or a non-localhost `ALLOWED_HOSTS` is set, and always with `COOKIE_SECURE=1` (`COOKIE_SECURE=0` or `false` turns off the default) |
| Password storage | scrypt with a per-user random salt; constant-time comparison; same work done for unknown usernames |
| Brute force | Login lockout per address + username and per address; invite-code guesses limited per account; sign-ups throttled per address |
| DNS rebinding | `Host` header allowlist (localhost only by default; set `ALLOWED_HOSTS=your.domain` to serve elsewhere) |
| Client address behind a proxy | `TRUST_PROXY` (off by default) makes rate limits use the real client IP from `X-Forwarded-For`. Only set it for a proxy you control |
| Access control | 401 when logged out, 403 when not in the group, on every data route |
| Clickjacking and sniffing | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `no-store` on API responses |
| Dependencies | One runtime dependency (Express); `npm audit` reports 0 vulnerabilities |

This is built to run locally. If you ever put it on the internet, add HTTPS and run it behind a reverse proxy, as described below.

**Upgrading:** cookies used to be `Secure` only when `COOKIE_SECURE=1`. Now they are also `Secure` by default with `NODE_ENV=production` or a non-localhost `ALLOWED_HOSTS`. If you already serve the app over plain HTTP on such a host, set `COOKIE_SECURE=0`, or sign-in will not stick. The same applies if you run `NODE_ENV=production` locally and open it at `http://localhost`, in any browser that refuses `Secure` cookies there. HSTS (`max-age=31536000; includeSubDomains`) is now also sent by default under the same conditions. Before you upgrade a site whose other subdomains are plain HTTP, read the note in the proxy section below.

### Running behind a reverse proxy

Set `NODE_ENV=production` and `ALLOWED_HOSTS=your.domain`. That makes session cookies `Secure` and sends HSTS by default. Then tell the app how many proxies sit in front of it:

```bash
TRUST_PROXY=1 NODE_ENV=production ALLOWED_HOSTS=splitten.example.com npm start
```

- `TRUST_PROXY=1` means one proxy in front (its `X-Forwarded-For` and `X-Forwarded-Proto` headers are trusted). Without it, every user looks like the proxy, so the login and sign-up rate limits are shared by everyone.
- The app listens only on `127.0.0.1`, so the proxy must run on the same machine and every connection arrives from loopback. `TRUST_PROXY=1` is the setting to use. The list form (e.g. `TRUST_PROXY=127.0.0.1`) is also accepted, but with this binding it does the same job.
- Only set `TRUST_PROXY` when the app is reachable solely through that proxy. If clients can reach the app directly, they can forge `X-Forwarded-For` and dodge the rate limits. The app binds to `127.0.0.1`, so other accounts on the same machine can still reach it directly. Run it only on a machine you trust.
- `TRUST_PROXY=0` or unset turns the setting off. An invalid `TRUST_PROXY` value stops the server at startup with an error. Valid values are a hop count from 1 to 10, or IP addresses and subnets. Subnets must be /8 or narrower for IPv4 and /16 or narrower for IPv6 (for example `127.0.0.0/8` is fine, `10.0.0.0/7` and `0.0.0.0/0` are refused). IPv6 subnets that overlap IPv4-mapped addresses (`::ffff:0:0/96`) must be /104 or narrower.
- The proxy must append its view of the client to `X-Forwarded-For` (nginx's `$proxy_add_x_forwarded_for` does this) or overwrite it. It must not pass the client's value through unchanged, because that lets a client spoof its address. It must also set `X-Forwarded-Proto` itself, overwriting any value the client sent (nginx: `proxy_set_header X-Forwarded-Proto $scheme;`).
- The proxy must also forward the client's `Host` header, including any port (for nginx: `proxy_set_header Host $http_host;`). The Origin check compares the browser's `Origin` with that header, so the default upstream Host (`127.0.0.1:3000`) makes every POST fail with 403. `$host` drops the port, which breaks sites on a non-default port. The forwarded name must also be listed in `ALLOWED_HOSTS`.
- HSTS is sent as `max-age=31536000; includeSubDomains`. Serve every subdomain over HTTPS before turning this on.
- With a non-localhost `ALLOWED_HOSTS`, cookies are `Secure` even over plain HTTP, and browsers drop `Secure` cookies set over HTTP. For plain-HTTP testing on such a host, set `COOKIE_SECURE=0`.

## Tests

```bash
npm test
```

Covers auth, the 401/403 privacy rules, split math, edit/delete, settle up, the 10-user cap, `TRUST_PROXY` handling (including rejected values), and the Secure-cookie and HSTS defaults.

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
