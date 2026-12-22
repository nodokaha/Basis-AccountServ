# Central authentication service

## Deployment boundary

The central API is an independently deployable ASP.NET Core service in
Api~/BasisAccountServ.Api. It owns the shared PostgreSQL identity database.
Basis game servers and web applications are intended to become clients of this
service; they must not share the database directly.

The first implementation milestone provides an independently buildable .NET 10
API container, a PostgreSQL-backed identity/server-role schema, liveness and
database-readiness endpoints, and a Compose deployment with private persistent
database storage.

The API now contains the Basis DID proof-of-possession endpoints described
below. They accept only an already-authenticated account principal with a GUID
`sub` (or NameIdentifier) claim. This API milestone does not yet configure the
account login/OIDC authentication handler, so the endpoints fail closed with
401 until that authentication layer is integrated. Registration, password
login, token issuance, and public administrative endpoints are not enabled.
Do not expose this service as a public authentication provider until the full
OIDC Authorization Code + PKCE flow, strict redirect URI validation, one-time
authorization-code consumption, token hashing, signing-key management, and
client authentication are complete.

## Identity model

- accounts represents a global AccountServ identity.
- basis_servers represents an independently registered Basis server.
- Basis identities are `did:key:z...` identifiers, not server-issued UUIDs.
  Basis currently resolves `did:key` using the Ed25519 public key encoded with
  multicodec + base58-btc. The DID is therefore a public-key identifier; it is
  not proof that the connecting client controls the corresponding private key.
- `account_did_keys` records a DID only after proof of possession. A link flow
  must issue a short-lived, single-use random challenge and verify an Ed25519
  signature against the public key extracted from the DID. The signed payload
  must bind the challenge to this service, the intended account, the DID, the
  operation, and the expiry to prevent replay and cross-service relay.
- `account_basis_links` maps a verified account/DID pair to a registered Basis
  server. The DID must be obtained from the authenticated Basis peer or verified
  by the central service; never accept a DID supplied only as an arbitrary
  request field. A Basis server may attest the peer identity over an authenticated
  server-to-server channel after its native Basis DID challenge succeeds.
- The current Basis implementation supports `did:key` with Ed25519. Do not
  assume arbitrary DID methods or other key algorithms are valid. DID parsing,
  multicodec validation, key extraction, and signature verification must match
  Basis semantics; string-prefix checks alone are not authentication.
- server_roles scopes moderator/admin privileges to one server. A role on one
  Basis server does not grant privileges on another.
- oauth_clients, oauth_authorization_codes, and oauth_refresh_tokens establish
  storage boundaries for the upcoming OIDC implementation. Raw authorization
  codes and refresh tokens are not stored.

Migrations in `Migrations/*.sql` are applied at API startup in file-name order, each
exactly once, and recorded in the `schema_migrations` table. A PostgreSQL advisory
lock serializes replicas that start at the same moment. Add schema changes as new
numbered files (`002_...sql`); never edit an applied file. `001` is idempotent, so a
database created before `schema_migrations` existed simply has it recorded on the
next start. Back up the accountserv-postgres volume before upgrades and production
migration work.

## Health endpoints

- GET /health/live — process liveness; does not depend on PostgreSQL.
- GET /health/ready — returns 200 only when PostgreSQL is reachable.

## Local deployment

    export POSTGRES_PASSWORD='replace-with-a-long-random-secret'
    export DID_PROOF_ISSUER='https://auth.example.com'
    docker compose -f compose.central-auth.yaml up -d --build

The API listens on port 8080 inside the Compose network. Do not publish the
PostgreSQL port. In Coolify, expose only the API service through HTTPS after
OIDC and API authentication are implemented; keep the database private.

## Build and validation scope

The current GitHub Actions workflow does **not** compile the Unity client assembly.
Its jobs cover different parts of the repository:

| CI job | What it actually verifies | What it does not verify |
|---|---|---|
| Package metadata and configuration | Parses package/config JSON, checks required source files exist, and checks expected strings in the Unity asmdef references | C# syntax, type resolution, Unity API compatibility, or assembly compilation |
| Compile AccountServ server module | Injects the server module source into the official Basis checkout pinned by `BASIS_REF` in the workflow and runs `dotnet build` for `BasisNetworkServer` | Unity client code |
| Test AccountServ server logic | Runs the server logic tests (challenge-response, lockout, legacy credential upgrade, persistence, roles, rate limiting) against Basis stand-ins | Unity client code or a live Basis server |
| Build central authentication API | Builds the ASP.NET Core central API with .NET 10 | Unity client code or the Basis server plugin |
| Test Basis DID proof verification | Runs the central API's .NET unit tests | Unity client code or an in-game DID linking flow |

In particular, a green `package-validation` job is only a metadata/source-presence
check. It must not be described as a successful client build. The Unity-only
`BasisAccountServ.Unity` assembly depends on Unity and Basis assemblies and
requires a compatible Unity project/editor to perform a real compilation.

Until a Unity Editor build job is added, client compilation remains a manual
validation step. Open a test project using the same Basis Framework and
BasisNetworkCore version targeted by this package, add this repository through
UPM, allow Unity to import/recompile scripts, and confirm the Console contains
no C# compilation errors. A successful import alone is not sufficient if
compilation errors remain. Also test the panel and plugin-message behavior on a
test server; compilation does not prove runtime compatibility.

Do not infer client compatibility solely from the server-module build, central
API build, package metadata checks, or DID proof unit tests.

## Compatibility constraints

## Basis DID proof-of-possession

Basis's native DID authentication uses a random challenge (256-bit nonce) and
verifies the response signature against the public key resolved from the
challenge identity. The API uses NSec/libsodium for Ed25519 verification and
decodes the same `did:key` Ed25519 multicodec + base58-btc representation as
Basis. Unsupported key types, malformed encodings, and signatures not exactly
64 bytes are rejected.

The link payload is a binary, length-prefixed sequence (each length is a signed 32-bit little-endian integer) containing the purpose
(`accountserv:did-link:v1`), configured issuer, account ID, DID, challenge ID,
expiry (Unix seconds encoded as invariant UTF-8 decimal text), and random nonce (32 raw bytes preceded by its 32-bit little-endian length). Text fields are UTF-8 with 32-bit little-endian byte lengths. Clients must sign the exact decoded payload bytes
returned by the challenge endpoint; they must not reconstruct a JSON string or
sign only the nonce. This binds the proof to the verifier, account, identity,
operation, and expiry and prevents cross-service replay.

### DID linking API

Both endpoints require an authenticated principal whose `sub` (or
NameIdentifier) is the AccountServ account UUID. The login/OIDC authentication
handler is not yet wired in this milestone, so requests currently fail closed
with 401 until that layer is connected.

The current Basis client helper `BasisDIDAuthIdentityClient.RespondToChallenge`
signs the Basis network-login transcript, which is bound to a live connection.
It does not currently expose a generic arbitrary-payload signing method for
AccountServ's web linking flow. The API verifier is implemented and tested, but
end-to-end in-game linking still needs either a narrowly scoped public
`SignPayload` helper in the Basis client (using the existing local DID key),
or a server-attestation flow that forwards the DID of an already-authenticated
Basis peer over an authenticated server-to-server channel. Do not try to reuse
the network-login transcript as an HTTP proof without the corresponding
connection context.

1. `POST /api/did/link/challenges` with JSON `{"did":"did:key:z..."}`.
   The response contains `challengeId`, `did`, a Base64URL `payload`, and
   `expiresAt`. Challenges expire after five minutes. An account may be issued at most 10
   challenges per five minutes, whether or not earlier ones were completed.
2. Decode `payload` from Base64URL and sign those exact bytes with the
   matching Basis Ed25519 private key. Submit
   `POST /api/did/link/challenges/{challengeId}/complete` with JSON
   `{"signature":"<base64url-signature>"}`.
3. On success the DID is inserted into `account_did_keys`. A DID can belong
   to only one global account. Failed signature attempts consume the challenge;
   challenge completion is serialized in a database transaction to prevent
   concurrent replay.

Set `DID_PROOF_ISSUER` to the canonical public HTTPS issuer URL before enabling
the account authentication layer. The issuer is included in the signed payload.
Never store private keys or ask clients to upload them. A successful OIDC login
alone does not prove control of a Basis DID; account linking requires this
separate signature proof.

The existing Basis plugin-message authentication flow remains separate during
the migration. It continues to derive the caller UUID from the authenticated
Basis peer. Ordinary Basis chat and its ChatChannel are not modified. The
central service must not become a dependency for ordinary chat delivery; a
central-auth outage must not suppress or intercept chat traffic.
