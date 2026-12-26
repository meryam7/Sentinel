# Security

## Controls

| Area | Control |
|---|---|
| Passwords | Argon2id, at least 12 characters. Unknown accounts take the same time and give the same answer as wrong passwords. |
| Password reset | Six-digit code by e-mail, valid for 10 minutes and 5 attempts, at most 10 codes a day per account. Stored as a keyed hash. The answer does not reveal whether an account exists. A reset ends all sessions. |
| Access tokens | JWT, 15 minutes, kept in browser memory only. Changing the password or signing out everywhere revokes them at once. |
| Refresh tokens | Random, stored as hashes, in an `HttpOnly`, `SameSite=Strict` cookie. Rotated on every use; reusing an old one ends the session. |
| Tenant isolation | Organization and workspace come from the URL and are checked against the caller's membership on every request. Other tenants' objects answer 404. |
| Roles | Rules, models, members, settings and the audit log are restricted to administrators on the server. The last administrator cannot be removed. |
| Uploads | Limited by size while streaming, by extension, record count and line length. Binary content is refused, except `.xlsx` workbooks, which have an unpacked size limit; macros and formulas are not run. The mapping window hides values of columns that look like secrets. Files are stored under random names, read as text and deleted afterwards. |
| Stored log data | Values that look like credentials are masked before storage. The import report lists line numbers and reasons, never rejected content. |
| Rate limits | Sign-in by address and by account, plus registration, API, upload, training and rescan limits. |
| Models | Signed with HMAC; the signature is checked before loading. |
| Browser | Content Security Policy without inline scripts, framing denied, WebSocket origin checked, tokens never placed in URLs. |
| Audit | Sign-ins, failed sign-ins and changes are recorded in the same transaction as the change. |
| Containers | Unprivileged users, dropped capabilities for the backend. Only the web port is published, on localhost. |

## Interpretation safeguards

- Findings and scores are worded as activity to review.
- Location rules use only countries supplied by the log source, default to low severity, and state that VPNs and mobile networks cause the same pattern.
- Sentinel performs no IP lookups.

## Before exposing it to a network

1. Serve it over HTTPS and set `COOKIE_SECURE=true`.
2. Set `ALLOW_REGISTRATION=false` once your organization exists.
3. If another proxy sits in front of the web container, configure nginx's `real_ip` module. Otherwise all clients share one address for rate limits. The single-container deployment has no nginx; there, `CLIENT_IP_HEADER` names a header that the platform overwrites with the visitor's address. Set it only when every request passes through that platform.
4. Back up the database and restrict access to it. Events are not encrypted at the application level.

## Known limits

- No multi-factor authentication or single sign-on.
- E-mail addresses are not confirmed at registration. An account with a mistyped address cannot be recovered by e-mail.
- Someone who knows an address can use up its daily reset codes, which delays a reset but gives no access.
- Credential masking uses patterns and cannot recognize every format. Clean logs that contain secrets before importing them.
- Audit entries cannot be changed through the application, but a database administrator can change them.
- Tenant isolation is enforced in the application, not with PostgreSQL row-level security.
- Registering an address that already has an account says so. Rate limits slow down enumeration but do not prevent it.
