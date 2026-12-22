# Changelog

## v0.3.0 — 2026-12-22

First tagged release. Verified against Basis `developer` `12f88c2`
(2026-12-22) with Unity 6000.7.0f1.

- **Server module**: account registration, challenge-response Identify,
  logout and status, sessions, failed-login lockout, request rate limiting,
  and `admin` / `moderator` / `none` roles through Basis' permission groups.
  The password is never sent; the server stores only the salt and a
  SCRAM-style stored key. Legacy CredentialVersion 1 accounts are upgraded
  to the stored-key format on their first challenge-based Identify.
- **Unity client**: native **Settings > AccountServ** tab (F8 opens the same
  tab) and the public `AccountServClient` API. Fixed the asmdef references
  (Cilbox, UnityEngine.UI) so the client assembly compiles against current
  Basis; verified with a Unity batch compile (0 errors).
- **Web upload bridge**: optional internal HTTP listener with single-use
  upload tickets that register items into the default library. Requires
  `X-Bridge-Secret`; refuses to start without it. See the README.
- **Central authentication API**: identity schema and Ed25519 DID
  proof-of-possession verification only. Login and OIDC are not implemented
  yet and the endpoints fail closed; it is not yet usable as a public
  authentication service.
- **CI**: Basis revision pinned (`BASIS_REF`), server logic tests run in CI
  (25 tests), and package validation covers the current file set and
  environment variables. All five jobs pass.

Known limitations: production enablement is a separate decision. The central
authentication direction (OIDC flow and DID signing route) is undecided.
