# oj-identity-service

Identity for My Online Judge: password and Google login, refresh and logout, users, roles,
permissions, login attempts and IP/device bans. It issues the RS256 access tokens every other
service verifies through its `/.well-known/jwks.json`. Split out of judge-api in sub-project 1b;
the code kept its packages (`auth`, `user`, `role`, `permission`, `security`).

| Port | Purpose |
|---|---|
| 8000 | API — reachable only inside oj-net; the api-gateway routes `/api/v1/{auth,users,roles,permissions,security}/**` and `/api/v1/audit/identity` here |
| 8081 | actuator: `/actuator/health`, `/actuator/prometheus` (dev/prod profiles) |

Configuration comes from `judge-deployment/.env.identity` (see `.env.identity.example` there): its
own Postgres (`identity-db`, schema by Flyway `V1` + `V2`), the JWT RSA key pair and lifetimes,
Google OAuth, Redis.

## Root admin password

The V2 migration seeds the root admin `admin` with a published password. At startup, while `admin` still has it,
the service replaces it with `OJ_ADMIN_PASSWORD` (`oj.admin.password`, in `.env.identity`) and ends the admin's
sessions. If the setting is empty, is the seed password itself or breaks the password rule (8 characters, a letter
and a digit), the service refuses to start with an `IllegalStateException` naming the setting. Once the password has
been changed, the setting is ignored: change it later with `PUT /api/v1/users/me/password`.

## Login limits

- `OJ_LOGIN_IP_LIMIT` (`oj.login.ip-limit`, default 30 failed password checks per address in 5 minutes) and
  `OJ_LOGIN_ACCOUNT_LIMIT` (`oj.login.account-limit`, default 50 attempts per account in an hour) must be at least 1:
  a value below 1 makes the service refuse to start with an `IllegalStateException` naming the setting.
- Usernames are public, so no account is ever disabled for wrong passwords: anyone could then disable any account, the
  admin's included. A browser that signed in to an account before holds a random value in the HttpOnly cookie
  `trustedDevice` (its SHA-256 is in `t_trusted_devices`, for 180 days after its last login) and is counted apart. A
  password change or reset cancels every one of them. A browser holds one, for the account it signed in to last. The address, `X-Device-Id` and the User-Agent prove nothing.

  | Who fails | Limit | Then |
  |---|---|---|
  | a trusted browser | 5 in 5 minutes | that browser waits 5 minutes for that account |
  | an unknown client, one account from one address | 5 in 5 minutes | that pair waits 5 minutes |
  | unknown clients together, one account | 50 in an hour | the account is shut to unknown clients for an hour; its trusted browsers and Google login still get in |
  | unknown clients, one address | 30 in 5 minutes | the address is banned until an admin lifts it (Security page) |

  A refusal is 429 with the wait in `Retry-After`, the right password included. During an attack a new device waits up
  to an hour for its first login. A banned address stops trusted browsers behind it too. A private address is only
  locked for 5 minutes, never banned: it stands for this network or for a proxy.
- An unknown username, or an account without a password, costs the same BCrypt check and answers the same error as a
  wrong password, so neither the answer nor its time tells which accounts have one.
- A password change takes its place before BCrypt runs: 5 per user in 5 minutes, then one probe, and everything after
  it is refused 429 `PASSWORD_CHANGE_RATE_LIMITED` (Retry-After 2 s while the probe is in flight). The fifth wrong
  current password locks password changes for 5 minutes. So a burst of guesses gets at most 6 BCrypt checks.

## Mail and forgotten passwords

Mail goes out through any SMTP server named by `OJ_MAIL_HOST`, `OJ_MAIL_PORT`, `OJ_MAIL_SECURITY` (`STARTTLS`, the default,
`TLS` or `NONE`), `OJ_MAIL_USERNAME`, `OJ_MAIL_PASSWORD` and `OJ_MAIL_FROM` (examples in `.env.identity.example`). The service
refuses to start on half a configuration. Without a host there is no mail. A dead mail server does not make the service
unhealthy: each mail that could not be sent is an ERROR line, without the address or the link.

- `POST /api/v1/auth/password-reset` (`email`) mails a link to an active account that has a password. The answer is the same
  for an unknown, disabled or Google-only address. 3 requests an hour per address and per email (429); 503 without a mail host.
- `POST /api/v1/auth/password-reset/confirm` (`token`, `newPassword`) sets the password and ends every session. A link works
  once, for 30 minutes, and dies when the password or the email changes. Redis holds only its SHA-256.

## Accounts

- `POST /api/v1/users/import` (`user:create`): up to 100 `users` (`username`, `name`, `email`, `password`), all with the role
  USER. Every row is created or none; a 400 `USERS_IMPORT_INVALID` names the wrong rows in `errors`, keyed from 1.
- `PUT /api/v1/users/me` (`name`): the signed-in user's own display name. Other services show the old one for up to 5 minutes.
- `GET /api/v1/audit/identity` (`audit:read`, SYS_ROOT only): every write made with an admin permission, refused ones included
  (oj-common's `audit` package; `t_admin_audit`). It holds the path and the status, never the body.

## Messages to the admins

`POST /api/v1/contact` (`message` up to 2000 characters, `replyTo` up to 254) is open to everyone; the gateway lets even
a banned client through to it. Each address may send 3 an hour (429 after that; 503 while Redis is down, because nothing
would bound them). `GET /api/v1/security/contacts` (`ban:read`) lists them, `PUT /api/v1/security/contacts/{id}/handled`
(`ban:delete`) settles one, and a settled one is deleted after 90 days. The gauge `oj_contact_unhandled` drives the
Telegram notice, which never carries the text.

## Build and test

`oj-common` must be installed first (`./mvnw install` in the sibling `oj-common` repo).

    ./mvnw verify

Docker builds compile `oj-common` from the named build context:
`docker build --build-context oj-common=../oj-common .`
