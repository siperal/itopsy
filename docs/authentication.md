# Authentication

Users sign in to the Itopsy UI with [Keycloak](https://www.keycloak.org), an open-source identity provider. The compose file runs Keycloak 26.8.3, with the Itopsy sign-in theme added, and its own PostgreSQL database. On first start Keycloak creates everything Itopsy needs. You manage users in Keycloak and can connect it to Active Directory, LDAP or another single sign-on provider.

Agents do not sign in. They use the hub's agent token (see [api.md](api.md)).

## Roles

| Role     | Group            | Can                                                                            |
| -------- | ---------------- | ------------------------------------------------------------------------------ |
| `viewer` | `itopsy-viewers` | See every page, open node details, use the assistant                           |
| `admin`  | `itopsy-admins`  | Everything a viewer can, plus import files and install, update or remove tools |

The roles are client roles of the `itopsy-ui` client. `admin` includes `viewer`. A user with neither role can sign in to Keycloak, but Itopsy shows "No access to Itopsy". Assign roles through the groups, or directly to users or to groups synced from your directory.

## First start

1. Set the sign-in values in `.env` (generate each secret with `openssl rand -hex 32`):

   | Variable                        | Purpose                                                               |
   | ------------------------------- | --------------------------------------------------------------------- |
   | `KEYCLOAK_ADMIN_PASSWORD`       | Keycloak's own administrator (`KEYCLOAK_ADMIN_USER`, default `admin`) |
   | `KEYCLOAK_DB_PASSWORD`          | Keycloak's PostgreSQL database                                        |
   | `ITOPSY_AUTH_CLIENT_SECRET`     | Shared by Keycloak and the UI                                         |
   | `ITOPSY_AUTH_SECRET`            | Encrypts the UI's session cookie                                      |
   | `ITOPSY_INITIAL_ADMIN_PASSWORD` | Temporary password of the first Itopsy administrator                  |

   Keycloak refuses to start while any of these is empty or still `CHANGE_ME…`, and the UI refuses every request while its own secrets are missing.

2. Start the stack: `podman-compose up -d`. Keycloak takes about 30 seconds on its first start.

3. Open <http://localhost:3000>. You are sent to the Keycloak sign-in page. Sign in as `itopsy-admin` (or `ITOPSY_INITIAL_ADMIN_USER`) with the initial password. Keycloak asks you to choose a new password.

4. Open the Keycloak admin console at <http://localhost:8080/admin>, sign in as `admin` with `KEYCLOAK_ADMIN_PASSWORD`, and switch to the **itopsy** realm to add users. Keycloak marks the bootstrap administrator as temporary: create a permanent administrator in the master realm and delete the bootstrap one.

The realm is imported from [`config/keycloak/itopsy-realm.json`](../config/keycloak/itopsy-realm.json) **only when it does not exist yet**. After the first start, make changes in the admin console. Editing the file or `.env` then has no effect on the realm.

## Adding users

In the admin console, open the **itopsy** realm:

- **Users → Add user**: fill in the username, name and email; under **Join groups**, choose `itopsy-viewers` or `itopsy-admins`. Then set a temporary password under **Credentials**.
- **User federation**: connect Active Directory or LDAP to use existing accounts. Map a directory group to `itopsy-viewers` or `itopsy-admins` with a group mapper, or assign the client roles to the imported groups.
- **Identity providers**: let users sign in through another OpenID Connect or SAML provider (Entra ID, Google Workspace, Okta).

The realm comes with:

- passwords of at least 12 characters that differ from the username and email;
- brute-force protection (a temporary lockout after 10 failed attempts);
- no self-registration;
- a public client `itopsy-mcp` for MCP clients that sign in with OAuth. To add it to a realm created by an earlier version, see [mcp.md](mcp.md#keycloak-oauth).

Add two-factor authentication under **Authentication → Required actions → Configure OTP**, or make it mandatory in the browser flow.

## Sign-in language

The UI passes its language (English or Turkish) to Keycloak, whose sign-in pages include both. New installations have this enabled. If your realm was created by an earlier version, enable it once in the admin console, in the **itopsy** realm: **Realm settings → Localization → Internationalization: Enabled**, add **English** and **Türkçe** under **Supported locales**, keep English as the default, and save. Until then, the sign-in pages stay in English.

## Sign-in theme

The sign-in pages use the `itopsy` theme from [`keycloak/theme`](../keycloak/theme/README.md), which is built into the Itopsy Keycloak image. New installations use it automatically. If your realm was created by an earlier version:

1. Update and restart Keycloak: `podman-compose pull keycloak`, then `podman-compose up -d keycloak`.
2. In the admin console, open the **itopsy** realm and go to **Realm settings → Themes**. Set **Login theme** to **itopsy** and save.

The theme applies to the **itopsy** realm only. The admin console keeps Keycloak's own look.

## Remote access and TLS

The defaults publish the UI and Keycloak on `127.0.0.1` only. To let users connect from other machines, put both behind a reverse proxy that terminates TLS, then set the public URLs in `.env`:

```sh
ITOPSY_PUBLIC_URL=https://itopsy.example.com
KEYCLOAK_URL=https://auth.example.com
```

Keycloak sends its sign-in cookies with the `Secure` flag. Over plain HTTP, browsers accept them only on `localhost`, so remote users need HTTPS.

If the realm already exists, also update the `itopsy-ui` client in the admin console: **Valid redirect URIs** `https://itopsy.example.com/api/auth/callback`, **Valid post logout redirect URIs** `https://itopsy.example.com/*`, **Web origins** `https://itopsy.example.com`.

The UI reaches Keycloak inside the compose network at `http://keycloak:8080` (`ITOPSY_AUTH_INTERNAL_URL`), while the browser uses `KEYCLOAK_URL`. Tokens are checked against `KEYCLOAK_URL`, so it must be the exact URL users see.

## Sessions

- **Sign-in** uses the OpenID Connect authorization code flow with PKCE and a confidential client. The UI validates the ID token (signature, issuer, audience, expiry, nonce) with [openid-client](https://github.com/panva/openid-client).
- **The session** is an encrypted, HttpOnly, SameSite=Lax cookie (AES-256-GCM, keyed by `ITOPSY_AUTH_SECRET`). It holds the user's name, roles and refresh token, and never reaches JavaScript. The UI keeps no session state of its own.
- **Re-validation**: every 5 minutes (the access-token lifetime), the UI renews the session with Keycloak. A user who is disabled, removed from their groups or signed out in Keycloak loses access within 5 minutes. Role changes take effect at the same time.
- **Timeouts** are Keycloak's: the session ends after 30 minutes without activity or after 10 hours at the latest (**Realm settings → Sessions**).
- **Signing out** (user menu at the bottom of the sidebar) ends the Keycloak session too.
- **Cross-site requests**: the UI refuses POST and DELETE requests whose `Origin` is not `ITOPSY_PUBLIC_URL`.

Changing `ITOPSY_AUTH_SECRET` signs everyone out.

## UI settings

| Variable                    | Default (compose)             | Meaning                                                     |
| --------------------------- | ----------------------------- | ----------------------------------------------------------- |
| `ITOPSY_AUTH`               | `keycloak`                    | `off` disables sign-in (see below)                          |
| `ITOPSY_PUBLIC_URL`         | `http://localhost:3000`       | URL users open the UI at                                    |
| `ITOPSY_AUTH_ISSUER`        | `$KEYCLOAK_URL/realms/itopsy` | OpenID Connect issuer                                       |
| `ITOPSY_AUTH_INTERNAL_URL`  | `http://keycloak:8080`        | Origin the UI server uses to reach the issuer, if different |
| `ITOPSY_AUTH_CLIENT_ID`     | `itopsy-ui`                   | Client ID                                                   |
| `ITOPSY_AUTH_CLIENT_SECRET` |                               | Client secret                                               |
| `ITOPSY_AUTH_SECRET`        |                               | Session cookie key, at least 32 characters                  |
| `ITOPSY_AUTH_ROLES_CLAIM`   | `roles`                       | ID-token claim that lists the user's roles                  |

Any OpenID Connect provider works if it puts `viewer` or `admin` into the roles claim of the ID token. Keycloak is the one Itopsy configures and tests.

## Running without sign-in

`ITOPSY_AUTH=off` turns sign-in off: everyone who can reach the UI is an administrator. Use it only for a local demo with `ITOPSY_DATA_SOURCE=mock`, or during development. The cross-site request check stays on, so other websites cannot make your browser change a local Itopsy.

The UI never runs without sign-in by accident. If `ITOPSY_AUTH` is not `off` and a setting is missing, every page shows "Sign-in is not configured" with the missing settings.

## Troubleshooting

| Symptom                                               | Cause                                                                                                                                            |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| "Sign-in is unavailable"                              | The UI cannot reach Keycloak. Check `podman logs itopsy_keycloak`; it may still be starting                                                      |
| Keycloak shows "Invalid parameter: redirect_uri"      | `ITOPSY_PUBLIC_URL` does not match the client's redirect URIs; update the client in the admin console                                            |
| Keycloak shows "Cookie not found" or "HTTPS required" | A browser on another machine connects over HTTP. Put Keycloak and the UI behind TLS                                                              |
| "Sign-in failed" after entering the password          | Usually `KEYCLOAK_URL` differs from the URL in the browser, or the client secret differs between Keycloak and the UI. The UI log names the cause |
| "No access to Itopsy"                                 | The user has neither role: add them to `itopsy-viewers` or `itopsy-admins`                                                                       |
| Admin actions are missing                             | The user is a viewer. Imports and tool management need `admin`                                                                                   |
