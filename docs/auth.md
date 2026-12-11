# DeadDrop authentication (PyJWT migration)

## Design
- **Access token:** PyJWT, header `typ=at+jwt` + `kid`; claims `iss aud sub iat nbf exp jti sid tv` all required. Algorithm is fixed by configuration (`HS256` or `EdDSA`), never read from the token. No role or email in the token: privileges are loaded from the database on every request. 10-minute lifetime, held **in memory only** in the browser.
- **Refresh token:** opaque 384-bit random value in an `HttpOnly`, `SameSite=Strict`, path-scoped (`/api/auth`) cookie; only its SHA-256 is stored. Every refresh rotates it inside a family. Replaying a rotated token (outside a 5 s double-submit window) revokes the whole family. Idle expiry 7 days, absolute 30 days.
- **Immediate revocation:** `sid` (session) and `tv` (per-user token version) are checked on every request, so logout, logout-all, password change and deactivation take effect at once.
- **CSRF on cookie endpoints** (`/refresh`, `/logout`): `Origin` must be an allowed origin and header `X-DeadDrop-CSRF: 1` must be present, on top of `SameSite=Strict`.
- **Login:** identical error for unknown user / wrong password / deactivated / locked; dummy hash work on unknown or locked accounts; progressive lockout (5 failures, 60 s doubling to 15 min); scrypt N=2^16, r=8, p=2 with transparent upgrade of old hashes.
- **Headers/CORS:** explicit origin list, specific allowed headers, `nosniff`, `no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store` on `/api/auth`, HSTS when cookies are Secure.

## Deployment requirements
- Frontend and API must be **same-site** (e.g. `app.example.org` and `api.example.org`), because the refresh cookie is `SameSite=Strict`. `localhost:5173` -> `localhost:8000` is same-site in development.
- Production refuses to start without strong keys, `Secure` cookies and `https://` CORS origins.
- EdDSA is recommended: generate a key (command in `backend/.env.example`), rotate by changing `JWT_KEY_ID` and listing the retired public key in `JWT_EXTRA_PUBLIC_KEYS_JSON` until its tokens expire.
- Run behind a reverse proxy/WAF that rate-limits `/api/auth/*` per IP; the application only locks per account.
- Run `alembic upgrade head` (migration `a1b2c3d4e5f6`: `auth_sessions`, `users.token_version`, `failed_login_count`, `locked_until`). Existing sessions end at deployment; users sign in again.
- Expired/revoked `auth_sessions` rows are not pruned yet; add a periodic delete of rows past `absolute_expires_at`.

## Verification status
- Pure logic (tokens, passwords, CSRF check, session rotation/reuse/revocation): `tests/test_auth_tokens.py` (40) and `tests/test_auth_sessions.py` (12) pass.
- **Not run:** `tests/test_auth_api.py`, `tests/test_auth_security.py`, the Alembic migration and the frontend build. They need FastAPI/SQLAlchemy/Postgres/npm packages that this review environment does not have; the files compile but have not been executed. Run `pytest`, `alembic upgrade head` and `npm run build`, then click through login, refresh, logout and a multi-tab reload.
- `PyJWT` is listed as `>=2.7.0,<3`; replace with the exact version from `pip freeze` in a clean environment together with the full dependency check.
