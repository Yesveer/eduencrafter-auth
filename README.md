# auth service

Go service for authentication, authorization and user management in the EduEncrafters LMS portal.

- Go 1.27, standard library HTTP server, MongoDB (driver v2)
- Port `8080`; database `lms-portal`
- Login is password, then an email OTP. Sessions are httpOnly cookies (a `Bearer` token also works)
- Multi-organization: one email can belong to many organizations, each with its own roles

## Run

```bash
cd auth
cp .env.example .env        # fill MONGO_URI, SUPERADMIN_*, ENCRYPTION_KEY (openssl rand -hex 32)
go run ./cmd/server         # http://localhost:8080/healthz
```

Docker:

```bash
docker build -t eduencrafters-auth .
docker run --env-file .env -p 8080:8080 eduencrafters-auth
```

On every start the service:

1. Creates or updates the four built-in roles: Super Administrator, Organization Admin, Tutor, Learner.
2. Creates the **Public** organization, where self sign-ups land.
3. Creates the super administrator from `SUPERADMIN_EMAIL`. If that email already exists, it skips this step.

Startup log:

```text
2026-12-09 02:31:04 | INFO  | Configuration loaded | {"env": "development", "port": "8080", "database": "lms-portal"}
2026-12-09 02:31:04 | INFO  | Connected to MongoDB | {"database": "lms-portal"}
2026-12-09 02:31:04 | INFO  | Default roles ready | {"roles": ["Super Administrator","Organization Admin","Tutor","Learner"]}
2026-12-09 02:31:04 | INFO  | Super administrator ready | {"email": "admin@example.com", "note": "already exists, creation skipped"}
2026-12-09 02:31:04 | WARN  | Email is off | {"fix": "configure SMTP in the portal → Global Settings → Email (SMTP)"}
2026-12-09 02:31:04 | INFO  | API listening | {"url": "http://localhost:8080", "health": "/healthz"}
```

Set `LOG_FORMAT=json` to get JSON logs for a log aggregator. `LOG_LEVEL` can be `debug`, `info`, `warn` or `error`.

## Environment

| Variable | Default | Notes |
| --- | --- | --- |
| `PORT` | `8080` | |
| `APP_ENV` | `development` | Shown in the logs |
| `APP_URL` | `http://localhost:3002` | Portal URL, used for links in emails |
| `ALLOWED_ORIGINS` | | Comma-separated origins allowed to call the API with cookies (portal and website) |
| `MONGO_URI` / `MONGO_DB` | required / `lms-portal` | |
| `SUPERADMIN_EMAIL` / `SUPERADMIN_PASSWORD` / `SUPERADMIN_NAME` | required | Used only to create the first super administrator |
| `ENCRYPTION_KEY` | required | 32 bytes, hex or base64. Encrypts the saved SMTP password and hashes OTPs. Keep it stable |
| `COOKIE_NAME` / `COOKIE_DOMAIN` / `COOKIE_SECURE` | `ee_session` / empty / `false` | In production use `COOKIE_SECURE=true` and `COOKIE_DOMAIN=.eduencrafters.com` |
| `SESSION_TTL` / `OTP_TTL` | `168h` / `10m` | Defaults only; **Global Settings → Security** overrides them at runtime |
| `DEV_LOG_OTP` | `false` | **Development only.** When no SMTP is set up, OTPs and temporary passwords are written to the log |
| `SMTP_*` | | Optional fallback. SMTP is normally set from **Global Settings → Email** in the UI, which takes priority |
| `LOG_FORMAT` / `LOG_LEVEL` | `text` / `info` | |
| `LOG_MANAGER_URL` / `LOG_INGEST_KEY` | empty | Optional. Sends activity and security events to the [log-manager](../log-manager/README.md), in the background. Events: every audited change, sign-in, failed sign-in, blocked sign-in, account locked, password change or reset. The key equals the log-manager's `INGEST_KEY`. Events are still written to `audit_logs` here. |

## User management flows

| Flow | What happens |
| --- | --- |
| Self sign-up | `/auth/signup`, then the email OTP. The account becomes active and joins the **Public** organization as a **Learner** (or Tutor, see Portal Settings). Portal Settings can turn sign-up off or limit the account types. |
| Super administrator | Never a member of an organization (startup removes any old memberships; promoting a user removes theirs). Signs in straight to the platform and manages every organization through `/admin/*` and `/orgs/{orgId}/*`. Can't be added to an organization. |
| Super admin creates an organization | `POST /admin/orgs` with an `admin` block. That person becomes the org's **Organization Admin**. |
| Admin adds a user | A new email gets an account with a temporary password, sent by email, and must set their own password at first login. An existing account is just given access to the org and told by email. |
| Login | `/auth/login` checks the password and emails an OTP (unless Global Settings → Security turns the sign-in code off; then login answers like `/auth/otp/verify`). `/auth/otp/verify` then returns one of two things: a session, or `{ passwordChangeRequired, resetToken }` on first login, which goes to `/auth/password/reset`. |
| Several organizations | The session reports `needsOrgSelection: true`. The portal shows an org picker and calls `/auth/switch-org`; the same call switches org later. |
| Roles | Super admins can create roles in any org; Organization Admins only in their own. A custom role can only include permissions the creator already has. |
| Password reset by an admin | An Organization Admin can reset only users who belong to their organization alone. A super admin can reset anyone. |

Security:

- Passwords are hashed with bcrypt (cost 12), and new passwords need at least 8 characters (configurable) using 3 character types.
- The account is locked for 15 minutes after 5 wrong passwords (both configurable in Global Settings → Security).
- An OTP allows 5 attempts, with a 30 s wait before resend.
- POST `/auth/*` is limited to 20 requests per minute per IP.
- Session tokens are stored only as hashes.
- The SMTP password is encrypted with AES-256-GCM.
- Admin actions are written to `audit_logs`.

## Permissions

`org.view`, `users.view`, `users.manage`, `groups.view`, `groups.manage`, `roles.manage`, `audit.view`, `org.settings` (LMS Settings), `courses.view`, `courses.manage` (scoped to an organization). Super administrators (`platform.manage`) pass every check.

| Role | Permissions |
| --- | --- |
| Organization Admin | all of the above |
| Tutor | org.view, users.view, groups.view, courses.view, courses.manage |
| Learner | org.view, courses.view |

## API

Errors look like `{ "error": "message", "field"?: "email" }`. Every request is JSON; send cookies (`credentials: "include"`).

### Auth

| Endpoint | Details |
| --- | --- |
| `POST /auth/login` | `{ identifier, password }` → `{ otpRequired, sentTo, resendAfter }` (or, with the sign-in code off, the `/auth/otp/verify` login result) |
| `POST /auth/otp/send` | `{ identifier, purpose: login\|signup\|reset }` |
| `POST /auth/otp/verify` | `{ identifier, code, purpose }` → session · `{ passwordChangeRequired, resetToken }` · `{ resetToken }` (reset) |
| `POST /auth/signup` | `{ name, email, phone, role: student\|college\|corporate, password }` (role is a profile type limited by Portal Settings; the org role comes from Portal Settings) |
| `POST /auth/password/reset` | `{ identifier, resetToken, password }` |
| `GET /auth/me` | session |
| `POST /auth/switch-org` | `{ orgId }` → session |
| `POST /auth/password/change` | `{ currentPassword, newPassword }` (signs out other devices) |
| `PATCH /auth/me/preferences` | `{ themeColor: cyan\|green\|purple\|orange\|blue\|"" }` → session ("" = organization default) |
| `POST /auth/logout` | |

The session object is `{ user, isSuperAdmin, orgs: [{ id, name, slug, type, roles }], activeOrg, permissions, needsOrgSelection, branding }`. For a super administrator `orgs` is empty and `activeOrg` is null. `branding` is `{ namePart1, namePart2, themeColor, logoUrl?, faviconUrl? }` (URLs are relative to the API).

**Lists.** Every list endpoint takes `?page=` (from 1), `?limit=` (default 10, max 100), `?sort=field` or `-field`, `?search=` and its own filters, and answers `{ items, total, page, limit, pages }`.

**Public** (no sign-in)

| Endpoint | Details |
| --- | --- |
| `GET /public/portal?org=slug` | `{ allowSignup, signupTypes, loginOtp, supportEmail, supportPhone, announcement, branding }` |
| `GET /public/branding?org=slug` | branding of that organization (or the platform default) |
| `GET /public/branding/{orgId}/logo.png`, `/favicon.ico` | uploaded images; `?v=` URLs are cached for a year |

**Super administrator** (`/admin`)

| Endpoint | Details |
| --- | --- |
| `GET /admin/stats` | platform totals |
| `GET\|POST /admin/orgs` | list (`search`, `status`, `type`, `sort=name\|created\|status\|type`; `all=1` for pickers) · create with an `admin` block |
| `GET\|PATCH /admin/orgs/{orgId}` | summary · rename, describe, suspend/activate |
| `GET /admin/users` | every account with its organizations and roles (`search`, `orgId`, `status`, `kind=super\|none`) |
| `PATCH\|DELETE /admin/users/{userId}`, `POST …/reset-password` | edit name/phone, enable/disable, make/remove super admin · delete · temporary password |
| `GET /admin/groups`, `GET /admin/roles` | across organizations (`orgId`, `type` / `scope=system\|custom`) |
| `GET\|PUT /admin/settings/portal` | `{ allowSignup, signupTypes, signupRole, supportEmail, supportPhone, announcement }` |
| `GET\|PUT /admin/settings/security` | `{ sessionHours, otpMinutes, maxFailedLogins, lockoutMinutes, minPasswordLength, loginOtp }` |
| `GET\|PUT /admin/settings/smtp`, `POST /admin/settings/smtp/test` | email server |
| `GET /admin/audit` | activity (`orgId`, `search`) |

**Organization** (`/orgs/{orgId}`, permission in brackets)

| Endpoint | Details |
| --- | --- |
| `GET overview` | org.view |
| `GET permissions` | roles.manage (catalog with `grantable`) |
| `GET\|POST members`, `PATCH\|DELETE members/{userId}`, `POST members/{userId}/reset-password` | users.view / users.manage |
| `GET\|POST roles`, `PATCH\|DELETE roles/{roleId}` | org.view / roles.manage (Super Administrator is never listed or assignable here) |
| `GET\|POST groups`, `GET\|PATCH\|DELETE groups/{groupId}`, `POST groups/{groupId}/members`, `DELETE groups/{groupId}/members/{userId}` | groups.view / groups.manage |
| `GET audit` | audit.view |
| `GET\|PUT branding`, `PUT\|DELETE branding/logo` (raw PNG body, square, ≥256 px, ≤2 MB), `PUT\|DELETE branding/favicon` (raw .ico, ≤512 KB) | org.settings |

## Not included yet

- SMS OTP. OTPs go by email only, and a mobile number works as a login identifier only when the account has one.
- A shared rate limiter. The current one is in memory, per instance, so use Redis or the gateway when running more than one instance.
