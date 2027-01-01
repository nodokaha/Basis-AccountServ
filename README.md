# Basis AccountServ

Anope-inspired account and operator services for [Basis](https://github.com/BasisVR/Basis). AccountServ adds account registration, authentication, session management, and administrator-controlled role assignment.

The repository contains four components:

| Component | Location | Installed / run as |
|---|---|---|
| **Basis Server module** | `Server~/BasisNetworkServer` | Installed into a Basis Server checkout with `basispm` |
| **Unity client module** | `Runtime/Unity` | Installed separately through Unity Package Manager (UPM) |
| **Web bridge** | `Server~/BasisNetworkServer/AccountServWebBridge.cs`, `AccountServEquivalence.cs` | Part of the server module; internal HTTP listener, disabled by default. Web sessions, default-library upload tickets, equivalence credentials, and Authentik (OIDC) account linking (see below) |
| **Central authentication API** | `Api~/BasisAccountServ.Api` | ASP.NET Core service; provides DID proof-of-possession linking, not account sign-in (see below) |

AccountServ uses a dedicated private client-to-server plugin-message route. It does **not** replace, intercept, inspect, or suppress Basis' ordinary `ChatChannel`. AccountServ requests are handled by the server and replies are sent only to the requesting peer.

## Features

- Register an AccountServ account bound to the authenticated Basis UUID
- Identify, logout, and inspect the current AccountServ session
- PBKDF2-HMAC-SHA256 credential derivation
- One-time challenge-response authentication; the password itself is never sent over the network
- Failed-login lockout and expiring sessions
- Assign `admin`, `moderator`, or `none` roles through Basis' existing permission groups
- Web sign-in sessions for a trusted dashboard (12 hours by default), separated from default-library upload
- Server-wide and per-world roles (`admin` / `moderator` / `member`), report handling, timed suspensions, player kicks, MOTD editing, an audit log, and default-library item hiding, republishing, and deletion for the dashboard
- Equivalence credentials: a signed JWT (EdDSA, 12 hours) asserting that another DID is equivalent to an account, issued only after approval on the web dashboard, presented with DID proof of possession; federated verification through a manually maintained trust list and shadow accounts
- Authentik (OIDC) account linking: ID tokens are verified server-side against the IdP JWKS; one Authentik subject per account. Verify the Authentik connection in your own deployment before relying on it
- Native **Basis Settings > AccountServ** tab for account registration, authentication, session management, and operator role management; **F8** opens the same Settings tab
- Ordinary public chat remains unchanged

## Requirements

- A Basis Server checkout with `basispm` available
- A Unity client project using the compatible Basis Framework and BasisNetworkCore assemblies
- The AccountServ server module and Unity client package must both be installed

## Installation

### 1. Install the server module

From the Basis Server checkout, install the package from the repository's default branch and restore the server project:

```bash
basispm --project . server-install https://github.com/nodokaha/Basis-AccountServ.git
basispm --project . server-restore
```

### 2. Configure the server

The Basis Server module reads `config/accountserv.json` relative to the Basis Server process working directory when `NetworkServer.ServerStarted` fires. The repository contains only the template `config/accountserv.example.json`; copy it to the live filename and edit it:

```bash
mkdir -p config
cp config/accountserv.example.json config/accountserv.json
```

Example:

```json
{
  "enabled": true,
  "database": "config/accountserv.db",
  "security": {
    "minimumPasswordLength": 12,
    "maximumFailedLogins": 5,
    "lockoutSeconds": 300,
    "sessionLifetimeMinutes": 1440,
    "maximumAccountsPerIdentity": 1
  }
}
```

The example intentionally defaults to `"enabled": false`. Set it to `true` in the live file only when you are ready to enable AccountServ.

#### Environment variables

The server module can also be configured entirely through environment variables. Environment variables override JSON values, and JSON values override built-in defaults. If the JSON file does not exist, the module can still start when `ACCOUNTSERV_ENABLED=true` is supplied.

| Environment variable | Default | Description |
|---|---:|---|
| `ACCOUNTSERV_CONFIG_FILE` | `config/accountserv.json` | JSON config file path |
| `ACCOUNTSERV_ENABLED` | `false` | Enables AccountServ |
| `ACCOUNTSERV_DATABASE` | `config/accountserv.db` | Account database path |
| `ACCOUNTSERV_SECURITY_MINIMUM_PASSWORD_LENGTH` | `12` | Minimum reported password length |
| `ACCOUNTSERV_SECURITY_MAXIMUM_FAILED_LOGINS` | `5` | Failed Identify attempts before lockout |
| `ACCOUNTSERV_SECURITY_LOCKOUT_SECONDS` | `300` | Lockout duration |
| `ACCOUNTSERV_SECURITY_SESSION_LIFETIME_MINUTES` | `1440` | AccountServ session lifetime |
| `ACCOUNTSERV_SECURITY_MAXIMUM_ACCOUNTS_PER_IDENTITY` | `1` | Accounts one Basis identity may register |

For example, set these on the **Basis Server container/service** in Docker Compose or Coolify:

```yaml
environment:
  ACCOUNTSERV_ENABLED: "true"
  ACCOUNTSERV_DATABASE: "/data/accountserv.db"
  ACCOUNTSERV_SECURITY_MINIMUM_PASSWORD_LENGTH: "12"
  ACCOUNTSERV_SECURITY_MAXIMUM_FAILED_LOGINS: "5"
  ACCOUNTSERV_SECURITY_LOCKOUT_SECONDS: "300"
  ACCOUNTSERV_SECURITY_SESSION_LIFETIME_MINUTES: "1440"
  ACCOUNTSERV_SECURITY_MAXIMUM_ACCOUNTS_PER_IDENTITY: "1"
```

You can omit the JSON file when all required values are provided through environment variables. The database path should point to persistent storage; back it up with the rest of your server data. Do not commit live configuration or account database files to a public repository. Restart the Basis Server after changing environment variables or the JSON file; configuration is read at server startup.

### 3. Install the Unity client package

Add the package Git URL to the Unity project's `Packages/manifest.json` under `dependencies`:

```json
{
  "dependencies": {
    "com.nodokaha.accountserv": "https://github.com/nodokaha/Basis-AccountServ.git"
  }
}
```

You can also use Unity Package Manager's **Add package from Git URL** and enter:

```
https://github.com/nodokaha/Basis-AccountServ.git
```

The Unity integration is provided as the separate `BasisAccountServ.Unity` assembly. It references Basis Framework, BasisNetworkCore, Cilbox, UnityEngine.UI, Unity.TextMeshPro and the Unity Input System package (Basis projects use the Input System package only, so the F8 shortcut is read through `Keyboard.current`, not the legacy `Input` class). The private plugin-message handler and the Settings tab extension are initialized before and after scene load. AccountServ registers through Basis' public `SettingsProvider.ExternalTabs` extension point and builds its controls with native Basis panel components. It does not add a separate main-menu provider button or create an IMGUI window. It is not part of the server module installed by basispm.

### 4. Open the panel

Start the server with AccountServ enabled, launch the Unity client with the package installed, and connect to that server. Open the Basis main menu, select **Settings**, then select the **AccountServ** tab. Press **F8** to navigate directly to that same tab.

If the tab does not appear, inspect Unity Console errors from `BasisAccountServ.Unity` and confirm that the package compiled against the installed Basis Framework version.

Also confirm that the package is installed in the client project (installing the server module alone does not add the Unity Settings tab).

## Using the panel

The AccountServ Settings tab uses native Basis panel controls and contains three sections:

| Section | Actions |
|---|---|
| Account | Register an account or identify an existing account bound to this Basis UUID |
| Session | Check the current AccountServ session or log out |
| Operator | Assign `admin`, `moderator`, or `none` to a target Basis UUID |

The Operator action is accepted only when the requesting authenticated UUID is already in Basis' `admin` permission group. AccountServ does not bootstrap the first administrator. Configure the initial administrator through Basis' existing administrator/permission setup before using role management.

## Password and authentication security

- The client generates a random 16-byte salt and derives credential material with PBKDF2-HMAC-SHA256 using 210,000 iterations.
- Registration sends the salt and a SCRAM-style stored key, not the password.
- During Identify, the server issues a random 32-byte one-time challenge. The challenge expires after one minute.
- The client returns a proof derived from the password. The server verifies that proof against the stored key.
- Failed Identify attempts are counted per authenticated Basis UUID and can trigger the configured temporary lockout.
- Account names are 3-24 **ASCII** characters (letters, digits, `_`, `-`). Non-ASCII letters are rejected so look-alike (homoglyph) names cannot impersonate other accounts. Accounts created earlier with other characters keep working.
- One Basis identity may register at most `maximumAccountsPerIdentity` accounts (default 1).
- Each authenticated identity is limited to 30 AccountServ requests per 60 seconds.
- Role changes require the actor to be in Basis' `admin` group, the target must look like a Basis UUID/DID, an administrator cannot remove their own `admin` role (so the last administrator cannot lock themselves out by accident), and every successful change is written to the server log as an `Audit:` line.
- Accounts created by the earlier PBKDF2-only package version are upgraded to the stored-key format on their first challenge-based Identify attempt.

The private plugin channel provides message routing and peer scoping; it is **not** a claim that every Basis transport encrypts every packet. Use a trusted network or a secure transport when confidentiality of all traffic is required.

The client currently enforces a 12-character minimum locally. The server checks the configured minimum against the reported password length, but the password is intentionally never transmitted. A modified client can therefore falsify this reported length. Password length validation must not be treated as an authorization or anti-compromise boundary.

## Server configuration reference

| Key | Default | Meaning |
|---|---:|---|
| `enabled` | `false` | Enables or disables AccountServ |
| `database` | `config/accountserv.db` | Account database path |
| `security.minimumPasswordLength` | `12` | Client-side minimum; see the security note above |
| `security.maximumFailedLogins` | `5` | Failed Identify attempts before lockout |
| `security.lockoutSeconds` | `300` | Lockout duration |
| `security.sessionLifetimeMinutes` | `1440` | AccountServ session lifetime |
| `security.maximumAccountsPerIdentity` | `1` | Accounts a single Basis identity (DID) may register |

Accounts are stored in the configured database. Despite the `.db` extension the file is a JSON document that is rewritten atomically (temporary file, flushed to disk, then replaced) on every change; keep it on persistent storage and back it up. Active sessions and pending authentication challenges are held in memory; sessions are cleared when the server restarts.

## Server-side API

Trusted server-side modules can use `BasisAccountServ.AccountServService`:

- `RegisterVerifier(authenticatedUuid, accountName, salt, verifier, passwordLength, out error)`
- `BeginIdentifyChallenge(authenticatedUuid, accountName, out salt, out nonce, out error)`
- `CompleteIdentifyChallenge(authenticatedUuid, accountName, nonce, proof, out error)`
- `IsIdentified(authenticatedUuid)`
- `GetIdentifiedAccount(authenticatedUuid)`
- `Logout(authenticatedUuid)`
- `ListAccounts()`
- `SetOperatorRole(actorUuid, targetUuid, role, out error)`

These APIs are for trusted server-side code. Network clients must use the private message endpoint. Do not expose an endpoint that trusts a client-provided UUID or accepts a plaintext password from the network. The server never derives or compares passwords itself, so no PBKDF2 work runs under the service lock; the earlier plaintext `Register`/`Identify` entry points were removed.

## Web bridge

The server module also contains an optional internal HTTP bridge
(`AccountServWebBridge`, with equivalence credentials in
`AccountServEquivalence`) that lets a trusted web dashboard act for
authenticated AccountServ accounts: web sign-in sessions, default-library
upload tickets, equivalence credential approvals, and Authentik (OIDC)
account linking. The public web face — the sign-in, upload, and approval
pages and the file-storage relay — is **not** in this repository; it lives
in the dashboard that calls this bridge. The bridge itself only has to run
inside the Basis Server process, because it drives the AccountServ
challenge state and the `SaveItem + BroadcastLibraryToAll` write path.

Account registration stays client-only: there is no web registration
endpoint. An account must first be registered in-world, bound to the
authenticated Basis UUID, before any web sign-in works.

It is disabled by default and configured through environment variables only:

| Environment variable | Default | Description |
|---|---:|---|
| `ACCOUNTSERV_WEB_ENABLED` | `false` | Enables the bridge listener |
| `ACCOUNTSERV_WEB_BIND` | `127.0.0.1` | Bind address; keep it on loopback or the private container network (`+` binds all interfaces, for container networks) |
| `ACCOUNTSERV_WEB_PORT` | `18080` | Listen port |
| `ACCOUNTSERV_WEB_INTERNAL_SECRET` | *(none)* | Shared secret; required when enabled, the bridge refuses to start without it |
| `ACCOUNTSERV_WEB_TICKET_TTL_MINUTES` | `15` | Upload ticket lifetime |
| `ACCOUNTSERV_WEB_TICKET_TTL_SECONDS` | *(unset)* | Optional ticket lifetime override in seconds (takes precedence; mainly for tests) |
| `ACCOUNTSERV_WEB_SESSION_TTL_HOURS` | `12` | Web session lifetime in hours |
| `ACCOUNTSERV_WEB_SESSION_TTL_SECONDS` | *(unset)* | Optional session lifetime override in seconds (takes precedence; mainly for tests) |
| `ACCOUNTSERV_EQUIV_ISSUER` | *(dashboard URL)* | Equivalence credential `iss` URL |
| `ACCOUNTSERV_EQUIV_AUDIENCE` | `sankaku` | This server's own audience id for presented credentials |
| `ACCOUNTSERV_EQUIV_SIGNING_SEED` | *(unset)* | Base64 32-byte Ed25519 signing seed. When unset, a seed is generated once and stored in `accountserv-equiv-signing.key` next to the account database, then reused on every restart. Either way, back the seed up with the account database and never commit it to the repository |
| `ACCOUNTSERV_EQUIV_STATE_PATH` | `accountserv-equiv.json` next to the account database | Equivalence ledger state file: Authentik links, issued/revoked credential records, shadow accounts, and audit entries |
| `ACCOUNTSERV_EQUIV_SIGNING_KEY_PATH` | `accountserv-equiv-signing.key` next to the account database | File holding the generated signing seed when `ACCOUNTSERV_EQUIV_SIGNING_SEED` is unset |
| `ACCOUNTSERV_WEB_SESSION_STATE_PATH` | `accountserv-web-sessions.json` next to the account database | Web session state file. Only SHA-256 hashes of session tokens are stored |
| `ACCOUNTSERV_EQUIV_PREVIOUS_SEED` / `ACCOUNTSERV_EQUIV_PREVIOUS_UNTIL_UNIX` | *(unset)* | Previous signing seed kept verifiable during key rotation (7-day overlap by policy), with its expiry as a Unix timestamp |
| `ACCOUNTSERV_EQUIV_REQUEST_TTL_SECONDS` | `600` | Approval-request lifetime (short-lived code) |
| `ACCOUNTSERV_EQUIV_TRUST_JSON` | *(unset)* | JSON array of trusted federated issuers (manual registration, pinned key fingerprints, per-issuer scope cap) |
| `ACCOUNTSERV_OIDC_ISSUER` / `ACCOUNTSERV_OIDC_AUDIENCE` | *(unset)* | Expected Authentik ID-token issuer and audience; required for OIDC linking |
| `ACCOUNTSERV_OIDC_JWKS_URL` | *(unset)* | IdP JWKS endpoint used to verify ID tokens server-side |
| `ACCOUNTSERV_OIDC_JWKS_JSON` | *(unset)* | Inline JWKS instead of a URL (internal tests) |
| `ACCOUNTSERV_ADMIN_ACCOUNTS` | *(unset)* | Comma-separated account names that are server-wide administrators. This is how the first administrator is made; the web dashboard cannot create one. Removing an account from this list and restarting removes that administrator role |
| `ACCOUNTSERV_WORLD_SLUG` | *(unset)* | Slug of the world this server process runs (for example `sankaku`). A suspension for this slug blocks Identify and web sessions on this process. Set it on every world server |
| `ACCOUNTSERV_PERMISSION_STATE_PATH` | `accountserv-permissions.json` next to the account database | Role and suspension ledger |
| `ACCOUNTSERV_AUDIT_STATE_PATH` | `accountserv-audit.jsonl` next to the account database | Audit log, one JSON entry per line, kept for 90 days |
| `ACCOUNTSERV_LIBRARY_STATE_PATH` | `accountserv-library.json` next to the account database | Default-library item records: owner account and hidden state |
| `ACCOUNTSERV_LIBRARY_FOLDER` | `defaultlibrary` next to the server executable | Default-library folder. Set this only when the library folder has been moved from its usual place |

Every `/internal/*` request must carry the shared secret in the
`X-Bridge-Secret` header (compared in constant time; a missing or wrong
secret is a 401). The listener is never meant to be exposed publicly; the
dashboard relays only `/.well-known/*` to the public. The bridge secret
alone cannot mint a session, ticket, link, or equivalence credential: a
user proof, a live session, or a dashboard approval is always required.

### Sessions and upload

| Endpoint | Request JSON | Result |
|---|---|---|
| `POST /internal/challenge` | `{ account }` | `200 { salt, nonce }` from the ordinary identify challenge |
| `POST /internal/verify` | `{ account, nonce, proof, session? }` | On success `200 { ticket, expiresInSeconds }`: a single-use upload ticket bound to the account. With `session: true`, also issues a reusable web session token (12 hours by default) |
| `POST /internal/session/ticket` | `{ sessionToken }` | Fresh single-use upload ticket for a live session |
| `POST /internal/session/whoami` | `{ sessionToken }` | `200 { account, amr, expiresInSeconds }`, 401 otherwise |
| `POST /internal/session/logout` | `{ sessionToken }` | Revokes the session (idempotent) |
| `POST /internal/add` | `{ ticket, account, mode, url, bundlePassword? }` | Consumes the ticket and registers the URL through the default-library `SaveItem + BroadcastLibraryToAll` path |

Authentication is settled at `/internal/verify`, before any file moves, so a
failed sign-in never leaves an uploaded file behind in storage. The ticket
must be unused, unexpired and bound to the same account. The URL is taken as
given: the dashboard only passes back the URL its storage relay returned, and
only the dashboard holds the secret, so arbitrary URLs cannot be registered
through this route by anyone else. Web sessions are stored in
`accountserv-web-sessions.json` next to the account database (token hashes
only), so a server restart does not sign everyone out. Upload tickets and
challenges are short-lived and held in memory only.

### Roles, reports, suspensions, and the audit log

Roles belong to AccountServ accounts. There are three roles —
`admin`, `moderator`, and `member` — held server-wide (scope `"*"`) or
per world (scope is the world slug). The stronger of the server-wide
role and the world role decides what an account may do in that world.

Set the first server-wide administrator before starting the server:

```yaml
environment:
  ACCOUNTSERV_ADMIN_ACCOUNTS: "your_account_name"
  ACCOUNTSERV_WORLD_SLUG: "sankaku"
```

The rules are:

- Only an administrator of a scope can grant or revoke roles in that
  scope, and only roles below their own. An `admin` role is therefore
  granted through `ACCOUNTSERV_ADMIN_ACCOUNTS`, not through the API.
  Setting `member` revokes the stored role in that scope.
- Nobody can remove their own administrator role, and the last
  server-wide administrator cannot be removed.
- Reports are read and resolved by server-wide moderators and
  administrators.
- A suspension has a scope and a length in hours (`0` means no
  expiry; `1` and `24` are the usual choices). A server-wide
  suspension needs a server-wide administrator; a world suspension
  needs a moderator or administrator of that world. Expired
  suspensions end by themselves. A server-wide suspension blocks
  Identify and web sessions on every AccountServ server. A world
  suspension blocks Identify and web sessions on the server process
  whose `ACCOUNTSERV_WORLD_SLUG` matches the scope, and is recorded
  for the dashboard everywhere else.
- A moderator or administrator (server-wide, or of this world) can
  kick a connected player, but never themselves. The MOTD is read by
  moderators and administrators and changed only by an administrator
  (server-wide, or of this world); it is at most 256 characters, with
  line breaks as the only control characters allowed, and an empty
  MOTD clears it.
- Role changes, suspensions, report resolutions, player kicks, MOTD
  changes, and library hides, republishes, and deletions are written
  to the audit log with the actor, target, scope, and reason.
  Server-wide administrators read the whole log; moderators read
  only their own entries. Entries are kept for 90 days and
  cannot be deleted through the API.
- The account whose role or suspension changed, and the owner of a
  library item that someone else hid, republished, or deleted,
  receive a notification.

Every operation that changes something needs a `reason`; a missing
reason is a `400`, and missing permission is a `403`. The dashboard
supplies `actor` from its signed-in session; the bridge secret is
what lets the dashboard call these endpoints at all.

| Endpoint | Request JSON | Result |
|---|---|---|
| `POST /internal/roles/get` | `{ account }` | `{ account, global, worlds }` with the stored role per world slug |
| `POST /internal/roles/list` | `{ actor }` | Every stored role plus the environment administrators (`source: "environment"`). Moderators and administrators only |
| `POST /internal/roles/set` | `{ actor, target, scope, role, reason }` | Grants `moderator`, or revokes with `member` |
| `POST /internal/reports/list` | `{ actor }` | Reports, newest first, each with `status` `open` or `resolved` |
| `POST /internal/reports/resolve` | `{ actor, id, reason }` | Marks a report resolved |
| `POST /internal/audit/list` | `{ actor }` | Audit entries, newest first |
| `POST /internal/suspensions/list` | `{ actor }` | Active suspensions the actor may see |
| `POST /internal/suspensions/set` | `{ actor, target, scope, hours, reason }` | Suspends an account; `hours: 0` has no expiry |
| `POST /internal/suspensions/remove` | `{ actor, target, scope, reason }` | Ends a suspension early |
| `POST /internal/library/list` | `{ actor }` | Default-library items: `id`, `name`, `mode`, `kind`, `url`, `ownerAccount`, `hidden`, and whether this actor `canHide`, `canRepublish`, or `canDelete` it. Hidden items are listed only for their owner and for moderators |
| `POST /internal/library/hide` | `{ actor, id, reason }` | Hides an item without deleting it |
| `POST /internal/library/republish` | `{ actor, id, reason }` | Publishes a hidden item again; `alreadyPublished: true` when it was not hidden |
| `POST /internal/library/delete` | `{ actor, id, reason }` | Deletes a hidden item and its record; a published item is a `409` |
| `POST /internal/players/kick` | `{ actor, uuid, reason }` | Disconnects the connected player with that UUID. Moderators and administrators only, never the actor themselves |
| `POST /internal/motd/get` | `{ actor }` | `{ motd }`, the current server MOTD. Moderators and administrators only |
| `POST /internal/motd/set` | `{ actor, motd, reason }` | Sets the server MOTD (256 characters at most, empty clears it) and saves the server configuration. Administrators only |

Uploads through `/internal/add` record the uploading account as the
item owner. Hiding moves the item file into the `hidden` folder
inside the library folder, removes it from the list sent to clients,
and broadcasts the updated list; the file stays on disk.
Republishing moves it back, adds it to the list sent to clients, and
broadcasts the updated list. Deleting removes the file and its
record, and only a hidden item can be deleted. The owner can hide,
republish, and delete their own item; anyone else's item needs a
moderator or administrator. Items uploaded before owner recording
existed have `ownerAccount: null` and only a moderator or
administrator can hide, republish, or delete them.

Roles in this ledger are synchronized with this world's
`permissions.xml` groups (`admin` and `moderator`) for the account's
owner DID:

- A role change on the web is written to this world's groups at once.
  A server-wide role applies to every world that runs AccountServ with
  its own `ACCOUNTSERV_WORLD_SLUG`; a role for another world is not
  written by this process.
- At startup, groups already in `permissions.xml` are imported into
  the ledger as roles for this world. Hand edits to the file are
  picked up at the next restart; do not edit it while the server is
  running, because Basis keeps the groups in memory and saves them
  back.
- When the ledger and `permissions.xml` disagree, the higher role
  wins, so an upgrade never removes an administrator. Lowering a
  role is done from the web, or by removing the group for a role that
  was imported from `permissions.xml`.
- Accounts named in `ACCOUNTSERV_ADMIN_ACCOUNTS` are web
  administrators only and are not written to `permissions.xml`.
- Set `ACCOUNTSERV_PERMISSIONS_XML_SYNC=0` to turn synchronization
  off. Without `ACCOUNTSERV_WORLD_SLUG`, synchronization does not
  run.

### Equivalence credentials

An equivalence credential is a JWT/JWS (EdDSA only, 12-hour lifetime)
asserting that a presented DID is equivalent to an account. Claims are
minimized to `iss`/`sub` (presented DID)/`aud`/`account`/`scope`/`amr`/
`iat`/`exp`/`jti`/`ver`; the owner UUID and the Authentik subject are
never included. Issuance requires approval on the web dashboard (the
account holder approves a short-lived code); the credential is handed over
by single-use claim and must be presented together with DID proof of
possession (single-use nonce signature), so a stolen credential alone is
useless. Scope is tiered by authentication method (`amr`): password or
OIDC without MFA reaches `identified` + upload only, OIDC with MFA may
reach moderator scope, and `admin` is never issued through web approval.
Revocation is immediate on the issuing server; across federated servers
the 12-hour lifetime is the bound. Federated issuers are trusted only
through the manually maintained trust list with pinned key fingerprints
and a per-issuer scope cap (default `identified` + upload); accepted
foreign credentials map to shadow accounts (`account@issuer`). The
Authentik link ledger, issued/revoked credential records, shadow
accounts, and audit events (issue, approve, present, revoke, link;
90-day retention) are stored in `accountserv-equiv.json` next to the
account database and reloaded at startup, so they survive a server
restart. Approval/link requests and presentation challenges are
short-lived and held in memory only; a restart drops pending requests,
which are then created again.

| Endpoint | Purpose |
|---|---|
| `POST /internal/equiv/request` | Create an approval request (presented DID + short-lived code) |
| `POST /internal/equiv/requests` | List pending requests for the signed-in account |
| `POST /internal/equiv/approve` / `reject` | Dashboard approval or rejection (code-checked, single-use) |
| `POST /internal/equiv/claim` | Single-use claim of the issued credential |
| `POST /internal/equiv/present/challenge` / `present` | Presentation with DID proof of possession |
| `POST /internal/equiv/revoke` | Revoke by `jti` (immediate on this server) |
| `POST /internal/equiv/audit` | Audit log readout |
| `GET /.well-known/jwks.json` | Public signing keys (current + previous during rotation) |
| `GET /.well-known/basis-equivalence.json` | Issuer metadata (versions, scope vocabulary, max lifetime) |

The approval-request creation endpoint is currently bridge-internal only;
whether clients or the dashboard open requests is an open product decision,
and the in-client presentation UI is not implemented yet.

### Authentik (OIDC) linking

Authentik is only the sign-in entry point; the linking ledger, credential
issuance, verification, revocation, and roles stay in AccountServ. ID
tokens are verified by AccountServ itself against the IdP JWKS
(RS256/EdDSA, `iss`/`aud`/`exp`/`nonce`, fixed algorithms) — the dashboard's
assertion about a token is never trusted. Linking is one Authentik subject
per account, established with a short-lived code plus dashboard approval;
unlinking revokes all credentials issued through that link. If Authentik
is down, world entry and chat continue; only new web sign-ins and new
credential issuance stop. A live Authentik connection (provider
registration, redirect URI match, MFA claim shape) must be verified in your own deployment.

| Endpoint | Purpose |
|---|---|
| `POST /internal/oidc/verify` | Verify an ID token; resolve to a linked account or start linking |
| `POST /internal/oidc/link/approve` | Approve a pending link (short-lived code) |
| `POST /internal/oidc/link/status` | Link status for an account |
| `POST /internal/oidc/unlink` | Remove the link and revoke its credentials |

### Reference deployment shape

In the Marusankakusikaku deployment only one world (sankaku) runs
AccountServ with the bridge; the other worlds have no bridge and their
dashboards fail closed. The bridge binds on the private container network,
the dashboard holds the shared secret and the Zipline credentials, and the
signing seed lives in the deployment secret store or in the generated
signing key file next to the account database.

## Architecture and boundaries

- The server registers `com.nodokaha.accountserv.dm` as a reliable-ordered plugin message.
- The Unity client registers the matching handler with `BasisClientMessageRegistry`.
- The server derives the caller's UUID from the authenticated peer using Basis' network identity mapping; it does not trust a UUID supplied in the request.
- Replies are sent only to the requesting peer and are not broadcast to other players.
- Role changes are authorized server-side against Basis' existing `admin` permission group.
- The **Settings > AccountServ** tab and F8 shortcut open the same native Basis Settings page and private client-to-server AccountServ interface, not player-to-player direct messaging.
- AccountServ registers through Basis' `SettingsProvider.ExternalTabs` extension point; no separate main-menu button or IMGUI window is created.
- Ordinary `ChatChannel` handling is not modified, intercepted, observed, or suppressed.
- The server and Unity client components are installed independently.

## Testing

The current GitHub Actions workflow does **not** compile the Unity client assembly.
Its checks are split as follows:

- **Package metadata and configuration:** parses package/config JSON, checks required source and Unity metadata files exist, and checks expected strings in the Unity asmdef references. This is not a C# compilation.
- **Unity client tests:** `Tests/Editor/AccountServSettingsTabTests.cs` contains EditMode tests for registration into `SettingsProvider.ExternalTabs` and duplicate prevention. Run these with Unity Test Runner in a compatible Basis Unity project; the current GitHub Actions workflow does not execute Unity Editor tests. The actual `PanelButton` prefab instantiation and in-client visibility still require a compatible Unity runtime check.
- **Test AccountServ server logic:** `Server~/BasisNetworkServer.Tests` compiles the server sources together with small stand-ins for Basis' logger and permission manager, and covers the challenge-response round trip, replay and lockout, the account policy, legacy credential upgrade, persistence across restarts (accounts, Authentik links, issued/revoked credentials, the signing key, and web sessions) and role management. CI runs it with `dotnet test Server~/BasisNetworkServer.Tests/BasisAccountServ.Server.Tests.csproj --configuration Release`.
- **Compile AccountServ server module:** injects the server source into the official Basis checkout pinned by `BASIS_REF` in `.github/workflows/ci.yml` and runs `dotnet build` on `BasisNetworkServer`. The pin is bumped only together with a verified local build, so CI does not silently track the moving `developer` branch.
- **Web bridge end-to-end (internal harness):** login/upload separation (18 cases) and equivalence credentials with an Authentik stub (35 cases) pass against the real bridge with Basis type stand-ins and a storage stub. Verify a live Authentik connection, real-browser operation, and in-server identified/role reflection in your own deployment.
- **Build central authentication API:** builds the ASP.NET Core API with .NET 10.
- **Test Basis DID proof verification:** runs the central API's .NET unit tests.

Therefore, a green CI run does not establish that `BasisAccountServ.Unity` compiles. The Unity client assembly depends on Unity and Basis assemblies and must be compiled in a compatible Unity project/editor. Until a Unity Editor build job is added, this remains a manual validation step.

Before production use, open a test project using the same Basis Framework and BasisNetworkCore version targeted by this package, add this repository through UPM, let Unity import and compile the package, and confirm the Console contains no C# compilation errors. Then validate the following in a compatible Unity Editor and a test Basis server:

1. The Unity project imports `com.nodokaha.accountserv` without assembly or compilation errors.
2. With AccountServ enabled on the server, the client can open **Settings > AccountServ** and navigate to the same tab with F8.
3. Register creates an account associated with the connected Basis UUID.
4. Identify succeeds for the matching account and Status reports the session.
5. Logout clears the session; a subsequent Status reflects that state.
6. An existing Basis `admin` can assign `admin`, `moderator`, and `none`; a non-admin cannot change roles.
7. Replies are visible only to the requesting client.
8. Ordinary public chat continues to work normally and is not intercepted by AccountServ.

Use test accounts and a non-production server for this validation. Do not treat a successful CI run alone as proof of live network or Unity runtime compatibility.

## Central authentication service

The central authentication API is a shared AccountServ identity service. See
[Central authentication architecture](docs/central-auth.md) for the API
service, PostgreSQL identity schema, server-scoped role model, and
deployment boundary.

The central API provides an Ed25519 DID proof-of-possession linking flow.
It does not provide central account registration or sign-in; use the
server module's plugin-message flow for account sign-in.

This is separate from the Authentik integration in the web bridge above:
that integration verifies Authentik ID tokens inside the server module
for dashboard sign-in and equivalence credentials, and does not use the
central API.
The existing Basis plugin-message flow remains operational and ordinary chat
handling is unchanged.

## License

MIT

## Languages

The Unity Settings tab follows the Basis language setting (Japanese and
English). Strings live in `Runtime/Unity/Localization/ja.json` and
`en.json` under `accountserv.*` keys and resolve through Basis'
localization table when present. The web dashboard has its own Japanese /
English switch (browser language first, then the on-page selector).
