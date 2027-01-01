using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Basis.Network.Core;
using BasisPermissions;

namespace BasisAccountServ
{
    /// <summary>
    /// Equivalence credentials + Authentik linking + federation trust list
    /// (stage-1 prototype, internal test only; design and decisions:
    /// accountserv-equivalence-credential-design.md section 9 and
    /// accountserv-equivalence-decisions.md, 2026-12-29).
    ///
    /// Settled shape:
    ///  - Approval happens on the web dashboard and replaces existing-device
    ///    approval. Issuance strength therefore follows the web session
    ///    (password or Authentik OIDC, coexisting) and is recorded as `amr`;
    ///    scope and roles are tiered by `amr`.
    ///  - Credential is a JWT/JWS, alg pinned to EdDSA, 12 hour lifetime.
    ///    Claims are minimised for federation: iss/sub(presented DID)/aud/
    ///    account/scope/amr/iat/exp/jti/ver. Owner UUID and the Authentik
    ///    subject never leave this server inside a credential.
    ///  - Presentation requires proof of possession of the presented DID
    ///    key (single-use nonce signature); the credential alone is void.
    ///  - Revocation is immediate on this server; across federation the
    ///    12 hour lifetime is the propagation bound (no revocation list).
    ///  - Authentik is only the login entry point. The subject-to-account
    ///    ledger (1 account = 1 subject) and all issuance live here, and
    ///    ID tokens are verified here against the IdP JWKS, never trusted
    ///    from the dashboard's word. Linking is approved on the dashboard
    ///    with a short-lived single-use code.
    ///  - The bridge secret alone cannot mint a credential, a link or a
    ///    session: every state-changing route below requires either a live
    ///    web session (approval side) or the request code plus, at
    ///    presentation, the presented DID's signature.
    ///  - Federation trust is manual: issuers are registered by the server
    ///    operator with pinned key fingerprints and a per-issuer scope cap
    ///    (default identified+upload). Roles are decided by the verifying
    ///    server, never imported from the issuer. Shadow accounts carry
    ///    provenance (`account@issuer`).
    ///
    /// Ed25519 is implemented here in plain managed code (RFC 8032) because
    /// the server package has no Ed25519 dependency yet; it is slow
    /// (BigInteger) but only runs at issuance/presentation, not per packet.
    /// A production pass should swap in a vetted library behind the same
    /// surface. The link ledger, issued/revoked records, shadow accounts
    /// and audit entries (90 day retention) are stored in a JSON state
    /// file next to the account database and reloaded at startup, so they
    /// survive a server restart. Approval/link requests and presentation
    /// challenges are short-lived and stay in memory only.
    ///
    /// Configuration (environment variables only):
    ///   ACCOUNTSERV_EQUIV_ISSUER        iss URL (default
    ///                                   https://sankaku-dash.marusankakusikakuonline.com)
    ///   ACCOUNTSERV_EQUIV_AUDIENCE      own audience id (default sankaku)
    ///   ACCOUNTSERV_EQUIV_SIGNING_SEED  base64 32-byte Ed25519 seed.
    ///                                   Unset = a seed is generated once
    ///                                   and stored in the signing key
    ///                                   file below, then reused.
    ///   ACCOUNTSERV_EQUIV_STATE_PATH    ledger/audit state file
    ///                                   (default accountserv-equiv.json
    ///                                   next to the account database).
    ///   ACCOUNTSERV_EQUIV_SIGNING_KEY_PATH
    ///                                   generated-seed file (default
    ///                                   accountserv-equiv-signing.key
    ///                                   next to the account database).
    ///   ACCOUNTSERV_EQUIV_PREVIOUS_SEED / _PREVIOUS_UNTIL_UNIX
    ///                                   previous key kept verifiable during
    ///                                   the 7 day rotation overlap.
    ///   ACCOUNTSERV_EQUIV_TRUST_JSON    JSON array of trusted issuers:
    ///                                   [{iss, scopeCap, keys:[{kid,x}],
    ///                                     jwksUrl, pinned:{kid:fingerprint},
    ///                                     cacheTtlSeconds}]
    ///   ACCOUNTSERV_OIDC_ISSUER / ACCOUNTSERV_OIDC_AUDIENCE
    ///   ACCOUNTSERV_OIDC_JWKS_URL       IdP JWKS endpoint, or
    ///   ACCOUNTSERV_OIDC_JWKS_JSON      inline JWKS (internal tests)
    /// </summary>
    public static class AccountServEquivalence
    {
        private static readonly object Gate = new object();
        private const int CredentialTtlSeconds = 12 * 60 * 60;
        private static int RequestTtlSeconds
        {
            get
            {
                int v;
                string raw = Environment.GetEnvironmentVariable(
                    "ACCOUNTSERV_EQUIV_REQUEST_TTL_SECONDS");
                return int.TryParse(raw, out v) && v > 0 ? v : 10 * 60;
            }
        }
        private const int ChallengeTtlSeconds = 5 * 60;
        private const int AuditRetentionDays = 90;
        private static readonly string[] ScopeVocabulary =
            { "identified", "upload", "moderator", "admin" };

        private static string _issuer = "https://sankaku-dash.marusankakusikakuonline.com";
        private static string _audience = "sankaku";
        private static byte[] _signingSeed;
        private static byte[] _publicKey;
        private static string _kid;
        private static byte[] _previousPublicKey;
        private static string _previousKid;
        private static long _previousUntilUnix;
        private static bool _initialized;
        private static string _statePath;

        private sealed class ApprovalRequest
        {
            public string Id, Account, PresentedDid, Scope, CodeHash, Status, Credential, Jti, GrantedScope;
            public DateTime ExpiresUtc;
        }
        private sealed class LinkRequest
        {
            public string Id, Subject, Amr, CodeHash, Status;
            public DateTime ExpiresUtc;
        }
        private sealed class IssuedRecord
        {
            public string Jti, Account, Amr, Scope, Did;
            public long IatUnix, ExpUnix;
        }
        private sealed class Challenge
        {
            public string Jti, Sub;
            public DateTime ExpiresUtc;
        }
        private sealed class ShadowAccount
        {
            public string Iss, Account, DisplayName;
            public DateTime CreatedUtc, LastSeenUtc;
        }
        private sealed class TrustEntry
        {
            public string Iss, ScopeCap, JwksUrl;
            public Dictionary<string, byte[]> Keys = new Dictionary<string, byte[]>();
            public Dictionary<string, string> Pinned = new Dictionary<string, string>();
            public int CacheTtlSeconds = 3600;
            public DateTime CacheExpiresUtc = DateTime.MinValue;
        }
        private sealed class AuditEntry
        {
            public DateTime AtUtc;
            public string Kind, Account, Detail, Jti;
        }

        private static readonly Dictionary<string, ApprovalRequest> Requests =
            new Dictionary<string, ApprovalRequest>();
        private static readonly Dictionary<string, LinkRequest> LinkRequests =
            new Dictionary<string, LinkRequest>();
        private static readonly Dictionary<string, string> SubjectToAccount =
            new Dictionary<string, string>();
        private static readonly Dictionary<string, string> AccountToSubject =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, IssuedRecord> Issued =
            new Dictionary<string, IssuedRecord>();
        private static readonly HashSet<string> Revoked = new HashSet<string>();
        private static readonly Dictionary<string, Challenge> Challenges =
            new Dictionary<string, Challenge>();
        private static readonly Dictionary<string, ShadowAccount> Shadows =
            new Dictionary<string, ShadowAccount>();
        private static readonly Dictionary<string, TrustEntry> Trust =
            new Dictionary<string, TrustEntry>();
        private static readonly List<AuditEntry> Audit = new List<AuditEntry>();
        private static readonly Dictionary<string, List<DateTime>> RequestRate =
            new Dictionary<string, List<DateTime>>(StringComparer.OrdinalIgnoreCase);

        private static string _oidcIssuer, _oidcAudience, _oidcJwksUrl, _oidcJwksJson;
        private static string _oidcJwksCache;
        private static DateTime _oidcJwksCacheExpiresUtc = DateTime.MinValue;

        public static void InitializeFromEnv()
        {
            lock (Gate)
            {
                if (_initialized) return;
                _issuer = Env("ACCOUNTSERV_EQUIV_ISSUER") ?? _issuer;
                _audience = Env("ACCOUNTSERV_EQUIV_AUDIENCE") ?? _audience;
                _statePath = AccountServStateFile.ResolvePath(
                    "ACCOUNTSERV_EQUIV_STATE_PATH", "accountserv-equiv.json");
                string seed = Env("ACCOUNTSERV_EQUIV_SIGNING_SEED");
                if (!string.IsNullOrEmpty(seed))
                {
                    _signingSeed = Convert.FromBase64String(seed);
                }
                else
                {
                    _signingSeed = LoadOrCreateSigningSeedLocked();
                }
                _publicKey = Ed25519.PublicKeyFromSeed(_signingSeed);
                _kid = Fingerprint(_publicKey);
                string prev = Env("ACCOUNTSERV_EQUIV_PREVIOUS_SEED");
                if (!string.IsNullOrEmpty(prev))
                {
                    _previousPublicKey = Ed25519.PublicKeyFromSeed(Convert.FromBase64String(prev));
                    _previousKid = Fingerprint(_previousPublicKey);
                    long.TryParse(Env("ACCOUNTSERV_EQUIV_PREVIOUS_UNTIL_UNIX") ?? "0",
                        out _previousUntilUnix);
                }
                _oidcIssuer = Env("ACCOUNTSERV_OIDC_ISSUER");
                _oidcAudience = Env("ACCOUNTSERV_OIDC_AUDIENCE");
                _oidcJwksUrl = Env("ACCOUNTSERV_OIDC_JWKS_URL");
                _oidcJwksJson = Env("ACCOUNTSERV_OIDC_JWKS_JSON");
                LoadTrust(Env("ACCOUNTSERV_EQUIV_TRUST_JSON"));
                LoadStateLocked();
                PruneLocked();
                _initialized = true;
                BNL.Log("[AccountServ] Equivalence ready: iss=" + _issuer +
                        " aud=" + _audience + " trustedIssuers=" + Trust.Count + ".");
            }
        }

        private static string Env(string name)
        {
            string v = Environment.GetEnvironmentVariable(name);
            return string.IsNullOrWhiteSpace(v) ? null : v.Trim();
        }

        private static void LoadTrust(string json)
        {
            if (string.IsNullOrEmpty(json)) return;
            try
            {
                using (JsonDocument doc = JsonDocument.Parse(json))
                {
                    foreach (JsonElement e in doc.RootElement.EnumerateArray())
                    {
                        var t = new TrustEntry
                        {
                            Iss = GetStr(e, "iss"),
                            ScopeCap = GetStr(e, "scopeCap") ?? "identified upload",
                            JwksUrl = GetStr(e, "jwksUrl"),
                        };
                        JsonElement el;
                        if (e.TryGetProperty("cacheTtlSeconds", out el) &&
                            el.ValueKind == JsonValueKind.Number)
                            t.CacheTtlSeconds = el.GetInt32();
                        if (e.TryGetProperty("keys", out el) &&
                            el.ValueKind == JsonValueKind.Array)
                            foreach (JsonElement k in el.EnumerateArray())
                            {
                                string kid = GetStr(k, "kid"), x = GetStr(k, "x");
                                if (kid != null && x != null)
                                    t.Keys[kid] = Base64UrlDecode(x);
                            }
                        if (e.TryGetProperty("pinned", out el) &&
                            el.ValueKind == JsonValueKind.Object)
                            foreach (JsonProperty p in el.EnumerateObject())
                                t.Pinned[p.Name] = p.Value.GetString();
                        if (t.Iss != null) Trust[t.Iss] = t;
                    }
                }
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Equivalence: trust list not loaded: " + ex.Message);
            }
        }

        // ---- public metadata (served without the bridge secret) ----

        public static string JwksJson()
        {
            InitializeFromEnv();
            var keys = new List<object> { Jwk(_kid, _publicKey) };
            lock (Gate)
            {
                if (_previousPublicKey != null &&
                    DateTimeOffset.UtcNow.ToUnixTimeSeconds() < _previousUntilUnix)
                    keys.Add(Jwk(_previousKid, _previousPublicKey));
            }
            return JsonSerializer.Serialize(
                new Dictionary<string, object> { ["keys"] = keys });
        }

        private static Dictionary<string, object> Jwk(string kid, byte[] x)
        {
            return new Dictionary<string, object>
            {
                ["kty"] = "OKP", ["crv"] = "Ed25519", ["alg"] = "EdDSA",
                ["use"] = "sig", ["kid"] = kid, ["x"] = Base64UrlEncode(x),
            };
        }

        public static string MetadataJson()
        {
            InitializeFromEnv();
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["issuer"] = _issuer,
                ["audience"] = _audience,
                ["version"] = 1,
                ["scopes"] = ScopeVocabulary,
                ["maxCredentialTtlSeconds"] = CredentialTtlSeconds,
                ["revocationList"] = null,
                ["jwks"] = _issuer.TrimEnd('/') + "/.well-known/jwks.json",
            });
        }

        // ---- bridge dispatch ----

        /// <summary>Handles one internal route. Returns the JSON body;
        /// status is the HTTP status. Caller has already checked the
        /// bridge secret; that secret alone never authorises anything here.</summary>
        public static string Handle(string path, JsonElement root, out int status)
        {
            InitializeFromEnv();
            switch (path)
            {
                case "/internal/equiv/request": return CreateRequest(root, out status);
                case "/internal/equiv/requests": return ListRequests(root, out status);
                case "/internal/equiv/approve": return DecideRequest(root, true, out status);
                case "/internal/equiv/reject": return DecideRequest(root, false, out status);
                case "/internal/equiv/claim": return Claim(root, out status);
                case "/internal/equiv/revoke": return Revoke(root, out status);
                case "/internal/equiv/sessions": return ListSessions(root, out status);
                case "/internal/equiv/present/challenge": return PresentChallenge(root, out status);
                case "/internal/equiv/present": return Present(root, out status);
                case "/internal/equiv/audit": return AuditFor(root, out status);
                case "/internal/oidc/verify": return OidcVerify(root, out status);
                case "/internal/oidc/link/approve": return LinkApprove(root, out status);
                case "/internal/oidc/link/status": return LinkStatus(root, out status);
                case "/internal/oidc/unlink": return Unlink(root, out status);
                default:
                    status = 404;
                    return Error("Not found.");
            }
        }

        public static bool IsEquivalencePath(string path)
        {
            return path.StartsWith("/internal/equiv/", StringComparison.Ordinal) ||
                   path.StartsWith("/internal/oidc/", StringComparison.Ordinal);
        }

        // ---- approval request lifecycle ----

        private static string CreateRequest(JsonElement root, out int status)
        {
            string account = GetStr(root, "account");
            string presentedDid = GetStr(root, "presentedDid");
            string scope = NormalizeScope(GetStr(root, "scope") ?? "identified upload");
            string ownerUuid;
            byte[] presentedKey;
            if (string.IsNullOrWhiteSpace(account) ||
                !AccountServService.TryGetAccountOwnerUuid(account, out ownerUuid) ||
                !TryDecodeDidKey(presentedDid, out presentedKey) ||
                scope.Length == 0)
            {
                status = 400;
                return Error("A known account, a did:key presented identity and a known scope are required.");
            }
            lock (Gate)
            {
                PruneLocked();
                if (!RateOkLocked(account))
                {
                    status = 429;
                    return Error("Too many equivalence requests for this account.");
                }
                string code = NewCode();
                var req = new ApprovalRequest
                {
                    Id = Guid.NewGuid().ToString("N"),
                    Account = account.Trim(),
                    PresentedDid = presentedDid.Trim(),
                    Scope = scope,
                    CodeHash = HashCode(code),
                    Status = "pending",
                    ExpiresUtc = DateTime.UtcNow.AddSeconds(RequestTtlSeconds),
                };
                Requests[req.Id] = req;
                AddAuditLocked("request", req.Account, "did=" + ShortDid(req.PresentedDid), null);
                status = 200;
                return JsonSerializer.Serialize(new Dictionary<string, object>
                {
                    ["requestId"] = req.Id,
                    ["code"] = code,
                    ["expiresInSeconds"] = RequestTtlSeconds,
                });
            }
        }

        private static string ListRequests(JsonElement root, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            var list = new List<object>();
            lock (Gate)
            {
                PruneLocked();
                foreach (ApprovalRequest r in Requests.Values)
                {
                    if (!SameAccount(r.Account, account) || r.Status != "pending") continue;
                    list.Add(new Dictionary<string, object>
                    {
                        ["requestId"] = r.Id,
                        ["presentedDid"] = r.PresentedDid,
                        ["scope"] = r.Scope,
                        ["expiresInSeconds"] =
                            Math.Max(0, (long)(r.ExpiresUtc - DateTime.UtcNow).TotalSeconds),
                    });
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["account"] = account, ["amr"] = amr, ["requests"] = list,
            });
        }

        private static string DecideRequest(JsonElement root, bool approve, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            string id = GetStr(root, "requestId");
            string code = GetStr(root, "code") ?? "";
            lock (Gate)
            {
                PruneLocked();
                ApprovalRequest r;
                if (id == null || !Requests.TryGetValue(id, out r) ||
                    !SameAccount(r.Account, account) || r.Status != "pending" ||
                    r.ExpiresUtc <= DateTime.UtcNow)
                {
                    status = 404;
                    return Error("No such pending request.");
                }
                if (!CodeMatches(r.CodeHash, code))
                {
                    AddAuditLocked("approve-code-mismatch", account, "request=" + r.Id, null);
                    status = 403;
                    return Error("Code does not match.");
                }
                if (!approve)
                {
                    r.Status = "rejected";
                    AddAuditLocked("reject", account, "did=" + ShortDid(r.PresentedDid), null);
                    status = 200;
                    return JsonSerializer.Serialize(
                        new Dictionary<string, object> { ["ok"] = true, ["status"] = "rejected" });
                }
                // Scope is capped by the approving session's authentication
                // strength: password / plain OIDC sessions grant identified
                // + upload only; MFA-backed OIDC may also grant moderator.
                // Admin is never granted through web approval in this stage.
                string granted = CapScope(r.Scope, AmrScopeCap(amr));
                if (granted.Length == 0)
                {
                    status = 403;
                    return Error("This session cannot grant the requested scope.");
                }
                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                string jti = Guid.NewGuid().ToString("N");
                var claims = new Dictionary<string, object>
                {
                    ["iss"] = _issuer,
                    ["sub"] = r.PresentedDid,
                    ["aud"] = _audience,
                    ["account"] = r.Account,
                    ["scope"] = granted,
                    ["amr"] = amr,
                    ["iat"] = now,
                    ["exp"] = now + CredentialTtlSeconds,
                    ["jti"] = jti,
                    ["ver"] = 1,
                };
                r.Credential = SignJwt(claims);
                r.Jti = jti;
                r.GrantedScope = granted;
                r.Status = "approved";
                Issued[jti] = new IssuedRecord
                {
                    Jti = jti, Account = r.Account, Amr = amr,
                    Scope = granted, Did = r.PresentedDid, IatUnix = now,
                    ExpUnix = now + CredentialTtlSeconds,
                };
                AddAuditLocked("issue", r.Account,
                    "did=" + ShortDid(r.PresentedDid) + " scope=" + granted + " amr=" + amr, jti);
                status = 200;
                return JsonSerializer.Serialize(new Dictionary<string, object>
                {
                    ["ok"] = true, ["status"] = "approved",
                    ["grantedScope"] = granted, ["jti"] = jti,
                });
            }
        }

        private static string Claim(JsonElement root, out int status)
        {
            string id = GetStr(root, "requestId");
            string code = GetStr(root, "code") ?? "";
            lock (Gate)
            {
                PruneLocked();
                ApprovalRequest r;
                if (id == null || !Requests.TryGetValue(id, out r) ||
                    !CodeMatches(r.CodeHash, code))
                {
                    status = 404;
                    return Error("No such request.");
                }
                if (r.Status == "pending")
                {
                    status = 200;
                    return JsonSerializer.Serialize(new Dictionary<string, object>
                    { ["status"] = "pending" });
                }
                if (r.Status != "approved")
                {
                    status = 200;
                    return JsonSerializer.Serialize(new Dictionary<string, object>
                    { ["status"] = r.Status });
                }
                // Single hand-over: the credential leaves exactly once.
                string credential = r.Credential;
                r.Credential = null;
                r.Status = "claimed";
                status = 200;
                return JsonSerializer.Serialize(new Dictionary<string, object>
                {
                    ["status"] = "approved",
                    ["credential"] = credential,
                    ["jti"] = r.Jti,
                    ["grantedScope"] = r.GrantedScope,
                    ["expiresInSeconds"] = CredentialTtlSeconds,
                });
            }
        }

        private static string ListSessions(JsonElement root, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var sessions = new List<Dictionary<string, object>>();
            lock (Gate)
            {
                PruneLocked();
                foreach (IssuedRecord rec in Issued.Values)
                {
                    if (!SameAccount(rec.Account, account) ||
                        Revoked.Contains(rec.Jti) || rec.ExpUnix <= now) continue;
                    sessions.Add(new Dictionary<string, object>
                    {
                        ["jti"] = rec.Jti,
                        ["scope"] = rec.Scope ?? "",
                        ["amr"] = rec.Amr ?? "",
                        ["did"] = rec.Did == null ? "" : ShortDid(rec.Did),
                        ["issuedAtUnix"] = rec.IatUnix,
                        ["expiresAtUnix"] = rec.ExpUnix,
                    });
                }
            }
            sessions.Sort((a, b) =>
                ((long)b["expiresAtUnix"]).CompareTo((long)a["expiresAtUnix"]));
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            { ["ok"] = true, ["sessions"] = sessions });
        }

        private static string Revoke(JsonElement root, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            string jti = GetStr(root, "jti");
            lock (Gate)
            {
                IssuedRecord rec;
                if (jti == null || !Issued.TryGetValue(jti, out rec) ||
                    !SameAccount(rec.Account, account))
                {
                    status = 404;
                    return Error("No such credential for this account.");
                }
                Revoked.Add(jti);
                AddAuditLocked("revoke", account, null, jti);
            }
            status = 200;
            return JsonSerializer.Serialize(
                new Dictionary<string, object> { ["ok"] = true });
        }

        // ---- presentation ----

        private sealed class VerifiedCredential
        {
            public string Iss, Sub, Account, Scope, Amr, Jti;
            public long Exp;
            public bool OwnIssuer;
            public string ScopeCap;
        }

        private static string PresentChallenge(JsonElement root, out int status)
        {
            VerifiedCredential v;
            string error;
            if (!VerifyCredential(GetStr(root, "credential"), out v, out error))
            {
                status = 401;
                return Error(error);
            }
            string nonce = Base64UrlEncode(RandomBytes(32));
            lock (Gate)
            {
                PruneLocked();
                Challenges[nonce] = new Challenge
                {
                    Jti = v.Jti, Sub = v.Sub,
                    ExpiresUtc = DateTime.UtcNow.AddSeconds(ChallengeTtlSeconds),
                };
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["nonce"] = nonce,
                ["expiresInSeconds"] = ChallengeTtlSeconds,
                ["account"] = v.Account,
            });
        }

        private static string Present(JsonElement root, out int status)
        {
            VerifiedCredential v;
            string error;
            if (!VerifyCredential(GetStr(root, "credential"), out v, out error))
            {
                status = 401;
                return Error(error);
            }
            string nonce = GetStr(root, "nonce") ?? "";
            string signature = GetStr(root, "signature") ?? "";
            lock (Gate)
            {
                PruneLocked();
                Challenge ch;
                if (!Challenges.TryGetValue(nonce, out ch))
                {
                    status = 401;
                    return Error("Unknown or expired challenge.");
                }
                Challenges.Remove(nonce); // single-use, whatever happens next
                if (ch.Jti != v.Jti || ch.Sub != v.Sub ||
                    ch.ExpiresUtc <= DateTime.UtcNow)
                {
                    status = 401;
                    return Error("Challenge does not match this credential.");
                }
            }
            byte[] presentedKey;
            byte[] sig;
            try { sig = Base64UrlDecode(signature); }
            catch { sig = null; }
            if (!TryDecodeDidKey(v.Sub, out presentedKey) || sig == null ||
                !Ed25519.Verify(presentedKey,
                    Encoding.UTF8.GetBytes("basis-equivalence-present\n" + nonce + "\n" + v.Jti),
                    sig))
            {
                lock (Gate) AddAuditLocked("present-pop-failed", v.Account,
                    "did=" + ShortDid(v.Sub), v.Jti);
                status = 401;
                return Error("Proof of possession failed.");
            }

            // Effective scope: credential scope, capped by the issuer's
            // trust entry (federation) and by amr tier. Roles are decided
            // here, by the verifying server; the issuer's role names are
            // never imported. Moderator additionally requires the account
            // to actually hold moderator/admin on this server (own issuer)
            // or an explicit trust cap allowing it (foreign issuer).
            string effective = CapScope(v.Scope, v.ScopeCap);
            effective = CapScope(effective, AmrScopeCap(v.Amr));
            string role = "none";
            if (HasScope(effective, "moderator"))
            {
                if (v.OwnIssuer)
                {
                    string ownerUuid;
                    if (AccountServService.TryGetAccountOwnerUuid(v.Account, out ownerUuid) &&
                        (PermissionManager.PermissionIntegration.Manager.IsInGroup(ownerUuid, "moderator") ||
                         PermissionManager.PermissionIntegration.Manager.IsInGroup(ownerUuid, "admin")))
                        role = "moderator";
                }
                else if (HasScope(v.ScopeCap, "moderator"))
                {
                    role = "moderator";
                }
            }
            if (role == "none")
                effective = CapScope(effective, "identified upload");

            ShadowAccount shadow;
            lock (Gate)
            {
                string key = v.Iss + "|" + v.Account.ToLowerInvariant();
                if (!Shadows.TryGetValue(key, out shadow))
                {
                    shadow = new ShadowAccount
                    {
                        Iss = v.Iss,
                        Account = v.Account,
                        DisplayName = v.Account + "@" + IssuerShortName(v.Iss),
                        CreatedUtc = DateTime.UtcNow,
                    };
                    Shadows[key] = shadow;
                }
                shadow.LastSeenUtc = DateTime.UtcNow;
                AddAuditLocked("present", v.Account,
                    "did=" + ShortDid(v.Sub) + " scope=" + effective + " role=" + role, v.Jti);
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["identified"] = true,
                ["account"] = v.Account,
                ["displayName"] = shadow.DisplayName,
                ["issuer"] = v.Iss,
                ["scope"] = effective,
                ["amr"] = v.Amr,
                ["role"] = role,
                ["expiresAtUnix"] = v.Exp,
            });
        }

        private static bool VerifyCredential(string jwt, out VerifiedCredential v, out string error)
        {
            v = null;
            error = "Invalid credential.";
            if (string.IsNullOrWhiteSpace(jwt)) return false;
            string[] parts = jwt.Split('.');
            if (parts.Length != 3) return false;
            JsonElement header, payload;
            byte[] signature;
            try
            {
                using (JsonDocument d = JsonDocument.Parse(Base64UrlDecode(parts[0])))
                    header = d.RootElement.Clone();
                using (JsonDocument d = JsonDocument.Parse(Base64UrlDecode(parts[1])))
                    payload = d.RootElement.Clone();
                signature = Base64UrlDecode(parts[2]);
            }
            catch { return false; }
            // alg is pinned; the header never chooses the algorithm.
            if (GetStr(header, "alg") != "EdDSA") return false;
            string kid = GetStr(header, "kid");
            string iss = GetStr(payload, "iss");
            string aud = GetStr(payload, "aud");
            if (iss == null || aud != _audience) { error = "Credential is not for this server."; return false; }

            byte[] key = null;
            bool own = iss == _issuer;
            string scopeCap = "identified upload moderator";
            lock (Gate)
            {
                if (own)
                {
                    if (kid == _kid) key = _publicKey;
                    else if (kid == _previousKid && _previousPublicKey != null &&
                             DateTimeOffset.UtcNow.ToUnixTimeSeconds() < _previousUntilUnix)
                        key = _previousPublicKey;
                }
                else
                {
                    TrustEntry t;
                    if (!Trust.TryGetValue(iss, out t))
                    {
                        error = "Issuer is not trusted by this server.";
                        return false;
                    }
                    scopeCap = t.ScopeCap;
                    key = TrustedKeyLocked(t, kid);
                }
            }
            if (key == null) { error = "Unknown signing key."; return false; }
            if (!Ed25519.Verify(key, Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature))
                return false;

            long exp = GetLong(payload, "exp");
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (exp <= now - 300) { error = "Credential has expired."; return false; }
            string jti = GetStr(payload, "jti");
            string sub = GetStr(payload, "sub");
            string account = GetStr(payload, "account");
            byte[] subKey;
            if (jti == null || account == null || !TryDecodeDidKey(sub, out subKey))
                return false;
            lock (Gate)
            {
                if (own && Revoked.Contains(jti))
                {
                    error = "Credential has been revoked.";
                    return false;
                }
            }
            v = new VerifiedCredential
            {
                Iss = iss, Sub = sub, Account = account,
                Scope = NormalizeScope(GetStr(payload, "scope") ?? ""),
                Amr = GetStr(payload, "amr") ?? "",
                Jti = jti, Exp = exp, OwnIssuer = own, ScopeCap = scopeCap,
            };
            return true;
        }

        /// <summary>Key for a trusted issuer. Pinned keys from manual
        /// registration are authoritative; JWKS fetching only refreshes
        /// keys whose fingerprint still matches the pin. Fetch failure
        /// keeps serving the cache until it expires, then fails closed.</summary>
        private static byte[] TrustedKeyLocked(TrustEntry t, string kid)
        {
            if (kid == null) return null;
            byte[] key;
            if (t.Keys.TryGetValue(kid, out key))
            {
                string pin;
                if (t.Pinned.TryGetValue(kid, out pin) && pin != Fingerprint(key))
                    return null;
                return key;
            }
            if (t.JwksUrl == null) return null;
            if (DateTime.UtcNow > t.CacheExpiresUtc)
            {
                string json = FetchJson(t.JwksUrl);
                if (json == null) return null; // cache expired + fetch failed: fail closed
                try
                {
                    using (JsonDocument doc = JsonDocument.Parse(json))
                    {
                        JsonElement keys;
                        if (doc.RootElement.TryGetProperty("keys", out keys))
                            foreach (JsonElement k in keys.EnumerateArray())
                            {
                                string kKid = GetStr(k, "kid"), x = GetStr(k, "x");
                                if (kKid == null || x == null) continue;
                                byte[] candidate = Base64UrlDecode(x);
                                string pin;
                                // Unpinned fetched keys are never trusted:
                                // trust is granted by manual registration.
                                if (t.Pinned.TryGetValue(kKid, out pin) &&
                                    pin == Fingerprint(candidate))
                                    t.Keys[kKid] = candidate;
                            }
                    }
                }
                catch { return null; }
                t.CacheExpiresUtc = DateTime.UtcNow.AddSeconds(t.CacheTtlSeconds);
            }
            return t.Keys.TryGetValue(kid, out key) ? key : null;
        }

        private static string AuditFor(JsonElement root, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            var list = new List<object>();
            lock (Gate)
            {
                PruneLocked();
                foreach (AuditEntry a in Audit)
                {
                    if (!SameAccount(a.Account, account)) continue;
                    list.Add(new Dictionary<string, object>
                    {
                        ["atUnix"] = new DateTimeOffset(a.AtUtc).ToUnixTimeSeconds(),
                        ["kind"] = a.Kind, ["detail"] = a.Detail, ["jti"] = a.Jti,
                    });
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            { ["account"] = account, ["audit"] = list });
        }

        // ---- Authentik OIDC: entry point only, ledger lives here ----

        private static string OidcVerify(JsonElement root, out int status)
        {
            string idToken = GetStr(root, "idToken");
            string expectedNonce = GetStr(root, "nonce");
            string subject, amr, error;
            if (!VerifyIdToken(idToken, expectedNonce, out subject, out amr, out error))
            {
                status = 401;
                return Error(error);
            }
            lock (Gate)
            {
                PruneLocked();
                string account;
                if (SubjectToAccount.TryGetValue(subject, out account))
                {
                    string token = AccountServWebBridge.IssueSessionInternal(account, amr);
                    AddAuditLocked("oidc-login", account, "amr=" + amr, null);
                    status = 200;
                    return JsonSerializer.Serialize(new Dictionary<string, object>
                    {
                        ["status"] = "linked",
                        ["account"] = account,
                        ["amr"] = amr,
                        ["sessionToken"] = token,
                        ["sessionExpiresInSeconds"] =
                            AccountServWebBridge.SessionTtlSecondsInternal,
                    });
                }
                // Not linked yet: hand back a short-lived code. Linking is
                // completed by dashboard approval from an existing session;
                // the code alone links nothing.
                string code = NewCode();
                var link = new LinkRequest
                {
                    Id = Guid.NewGuid().ToString("N"),
                    Subject = subject, Amr = amr,
                    CodeHash = HashCode(code), Status = "pending",
                    ExpiresUtc = DateTime.UtcNow.AddSeconds(RequestTtlSeconds),
                };
                LinkRequests[link.Id] = link;
                status = 200;
                return JsonSerializer.Serialize(new Dictionary<string, object>
                {
                    ["status"] = "link-pending",
                    ["linkId"] = link.Id,
                    ["code"] = code,
                    ["expiresInSeconds"] = RequestTtlSeconds,
                });
            }
        }

        private static string LinkApprove(JsonElement root, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            string id = GetStr(root, "linkId");
            string code = GetStr(root, "code") ?? "";
            lock (Gate)
            {
                PruneLocked();
                LinkRequest link;
                if (id == null || !LinkRequests.TryGetValue(id, out link) ||
                    link.Status != "pending" || link.ExpiresUtc <= DateTime.UtcNow)
                {
                    status = 404;
                    return Error("No such pending link request.");
                }
                if (!CodeMatches(link.CodeHash, code))
                {
                    status = 403;
                    return Error("Code does not match.");
                }
                // 1 account = 1 subject, enforced in both directions.
                string existing;
                if (SubjectToAccount.TryGetValue(link.Subject, out existing) &&
                    !SameAccount(existing, account))
                {
                    status = 409;
                    return Error("This identity is already linked to another account.");
                }
                if (AccountToSubject.TryGetValue(account, out existing) &&
                    existing != link.Subject)
                {
                    status = 409;
                    return Error("This account already has a linked identity.");
                }
                SubjectToAccount[link.Subject] = account;
                AccountToSubject[account] = link.Subject;
                link.Status = "linked";
                AddAuditLocked("link", account, null, null);
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            { ["ok"] = true, ["account"] = account });
        }

        private static string LinkStatus(JsonElement root, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            bool linked;
            lock (Gate) linked = AccountToSubject.ContainsKey(account);
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            { ["account"] = account, ["linked"] = linked, ["amr"] = amr });
        }

        private static string Unlink(JsonElement root, out int status)
        {
            string account, amr;
            if (!SessionOf(root, out account, out amr))
            {
                status = 401;
                return Error("Invalid or expired session.");
            }
            lock (Gate)
            {
                string subject;
                if (AccountToSubject.TryGetValue(account, out subject))
                {
                    AccountToSubject.Remove(account);
                    SubjectToAccount.Remove(subject);
                }
                // Credentials granted through Authentik sessions die with
                // the link; password-granted ones are unaffected.
                foreach (IssuedRecord rec in Issued.Values)
                    if (SameAccount(rec.Account, account) &&
                        rec.Amr.StartsWith("authentik", StringComparison.Ordinal))
                        Revoked.Add(rec.Jti);
                AddAuditLocked("unlink", account, null, null);
            }
            status = 200;
            return JsonSerializer.Serialize(
                new Dictionary<string, object> { ["ok"] = true });
        }

        /// <summary>Verifies an Authentik ID token here, against the IdP
        /// JWKS: signature (RS256 or EdDSA, pinned by key type), iss, aud,
        /// exp and nonce. The dashboard only forwards the token; its word
        /// about the subject is never trusted. Which claim carries MFA
        /// passage must be confirmed on the real Authentik instance; the
        /// standard `amr` array is read here and anything else counts as
        /// plain OIDC.</summary>
        private static bool VerifyIdToken(string jwt, string expectedNonce,
            out string subject, out string amr, out string error)
        {
            subject = null;
            amr = "authentik-oidc";
            error = "Invalid identity token.";
            if (string.IsNullOrWhiteSpace(jwt) || _oidcIssuer == null ||
                _oidcAudience == null)
                return false;
            string[] parts = jwt.Split('.');
            if (parts.Length != 3) return false;
            JsonElement header, payload;
            byte[] signature;
            try
            {
                using (JsonDocument d = JsonDocument.Parse(Base64UrlDecode(parts[0])))
                    header = d.RootElement.Clone();
                using (JsonDocument d = JsonDocument.Parse(Base64UrlDecode(parts[1])))
                    payload = d.RootElement.Clone();
                signature = Base64UrlDecode(parts[2]);
            }
            catch { return false; }
            string alg = GetStr(header, "alg");
            string kid = GetStr(header, "kid");
            if (alg != "RS256" && alg != "EdDSA") return false;
            if (GetStr(payload, "iss") != _oidcIssuer) return false;
            if (!AudienceMatches(payload, _oidcAudience)) return false;
            long exp = GetLong(payload, "exp");
            if (exp <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 300)
            {
                error = "Identity token has expired.";
                return false;
            }
            if (!string.IsNullOrEmpty(expectedNonce) &&
                GetStr(payload, "nonce") != expectedNonce)
                return false;
            subject = GetStr(payload, "sub");
            if (string.IsNullOrEmpty(subject)) return false;

            string jwks = OidcJwks();
            if (jwks == null) { error = "Identity provider keys unavailable."; return false; }
            bool verified = false;
            try
            {
                using (JsonDocument doc = JsonDocument.Parse(jwks))
                {
                    JsonElement keys;
                    if (!doc.RootElement.TryGetProperty("keys", out keys)) return false;
                    foreach (JsonElement k in keys.EnumerateArray())
                    {
                        if (kid != null && GetStr(k, "kid") != kid) continue;
                        byte[] signed = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
                        if (alg == "EdDSA" && GetStr(k, "kty") == "OKP")
                        {
                            verified = Ed25519.Verify(
                                Base64UrlDecode(GetStr(k, "x")), signed, signature);
                        }
                        else if (alg == "RS256" && GetStr(k, "kty") == "RSA")
                        {
                            using (RSA rsa = RSA.Create())
                            {
                                rsa.ImportParameters(new RSAParameters
                                {
                                    Modulus = Base64UrlDecode(GetStr(k, "n")),
                                    Exponent = Base64UrlDecode(GetStr(k, "e")),
                                });
                                verified = rsa.VerifyData(signed, signature,
                                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                            }
                        }
                        if (verified) break;
                    }
                }
            }
            catch { return false; }
            if (!verified) return false;

            JsonElement amrEl;
            if (payload.TryGetProperty("amr", out amrEl) &&
                amrEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement a in amrEl.EnumerateArray())
                {
                    string v = a.GetString() ?? "";
                    if (v == "mfa" || v == "otp" || v == "webauthn" || v == "totp")
                        amr = "authentik-oidc+mfa";
                }
            }
            return true;
        }

        private static bool AudienceMatches(JsonElement payload, string audience)
        {
            JsonElement aud;
            if (!payload.TryGetProperty("aud", out aud)) return false;
            if (aud.ValueKind == JsonValueKind.String)
                return aud.GetString() == audience;
            if (aud.ValueKind == JsonValueKind.Array)
                foreach (JsonElement a in aud.EnumerateArray())
                    if (a.GetString() == audience) return true;
            return false;
        }

        private static string OidcJwks()
        {
            if (_oidcJwksJson != null) return _oidcJwksJson;
            if (_oidcJwksUrl == null) return null;
            lock (Gate)
            {
                if (_oidcJwksCache != null &&
                    DateTime.UtcNow < _oidcJwksCacheExpiresUtc)
                    return _oidcJwksCache;
                string json = FetchJson(_oidcJwksUrl);
                if (json == null) return null; // fail closed past cache expiry
                _oidcJwksCache = json;
                _oidcJwksCacheExpiresUtc = DateTime.UtcNow.AddHours(1);
                return json;
            }
        }

        private static string FetchJson(string url)
        {
            try
            {
                using (var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) })
                    return http.GetStringAsync(url).GetAwaiter().GetResult();
            }
            catch { return null; }
        }

        // ---- helpers ----

        private static bool SessionOf(JsonElement root, out string account, out string amr)
        {
            return AccountServWebBridge.TryGetSessionInternal(
                GetStr(root, "sessionToken"), out account, out amr);
        }

        private static bool SameAccount(string a, string b)
        {
            return string.Equals((a ?? "").Trim(), (b ?? "").Trim(),
                StringComparison.OrdinalIgnoreCase);
        }

        private static string AmrScopeCap(string amr)
        {
            // Web approval tiers (decision 3 after the dashboard-approval
            // correction): plain web sessions grant identified+upload;
            // MFA-backed Authentik sessions may also grant moderator.
            // Admin is never granted through web approval in this stage.
            if (amr == "authentik-oidc+mfa") return "identified upload moderator";
            return "identified upload";
        }

        private static string NormalizeScope(string scope)
        {
            var kept = new List<string>();
            foreach (string s in (scope ?? "").Split(new[] { ' ', ',' },
                         StringSplitOptions.RemoveEmptyEntries))
            {
                string v = s.Trim().ToLowerInvariant();
                if (Array.IndexOf(ScopeVocabulary, v) >= 0 && !kept.Contains(v))
                    kept.Add(v);
            }
            return string.Join(" ", kept);
        }

        private static string CapScope(string scope, string cap)
        {
            var capSet = new HashSet<string>(
                NormalizeScope(cap).Split(new[] { ' ' },
                    StringSplitOptions.RemoveEmptyEntries));
            var kept = new List<string>();
            foreach (string s in NormalizeScope(scope).Split(new[] { ' ' },
                         StringSplitOptions.RemoveEmptyEntries))
                if (capSet.Contains(s)) kept.Add(s);
            return string.Join(" ", kept);
        }

        private static bool HasScope(string scope, string wanted)
        {
            return Array.IndexOf(
                NormalizeScope(scope).Split(new[] { ' ' },
                    StringSplitOptions.RemoveEmptyEntries), wanted) >= 0;
        }

        private static string SignJwt(Dictionary<string, object> claims)
        {
            var header = new Dictionary<string, object>
            {
                ["alg"] = "EdDSA", ["typ"] = "JWT", ["kid"] = _kid,
            };
            string signingInput =
                Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(header))) +
                "." +
                Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(claims)));
            byte[] sig = Ed25519.Sign(_signingSeed, Encoding.ASCII.GetBytes(signingInput));
            return signingInput + "." + Base64UrlEncode(sig);
        }

        private static string Fingerprint(byte[] publicKey)
        {
            using (SHA256 sha = SHA256.Create())
                return Base64UrlEncode(sha.ComputeHash(publicKey));
        }

        private static string IssuerShortName(string iss)
        {
            try
            {
                string host = new Uri(iss).Host;
                int dot = host.IndexOf('.');
                return dot > 0 ? host.Substring(0, dot) : host;
            }
            catch { return "issuer"; }
        }

        private static string ShortDid(string did)
        {
            if (did == null) return "";
            return did.Length <= 24 ? did : did.Substring(0, 24) + "…";
        }

        private static string NewCode()
        {
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            byte[] bytes = RandomBytes(8);
            var sb = new StringBuilder(9);
            for (int i = 0; i < 8; i++)
            {
                if (i == 4) sb.Append('-');
                sb.Append(alphabet[bytes[i] % alphabet.Length]);
            }
            return sb.ToString();
        }

        private static string HashCode(string code)
        {
            using (SHA256 sha = SHA256.Create())
                return Convert.ToBase64String(sha.ComputeHash(
                    Encoding.UTF8.GetBytes(NormalizeCode(code))));
        }

        private static string NormalizeCode(string code)
        {
            return (code ?? "").Replace("-", "").Replace(" ", "")
                .Trim().ToUpperInvariant();
        }

        private static bool CodeMatches(string codeHash, string code)
        {
            if (codeHash == null || string.IsNullOrWhiteSpace(code)) return false;
            byte[] a = Convert.FromBase64String(codeHash);
            byte[] b = Convert.FromBase64String(HashCode(code));
            return CryptographicOperations.FixedTimeEquals(a, b);
        }

        private static bool RateOkLocked(string account)
        {
            List<DateTime> hits;
            if (!RequestRate.TryGetValue(account, out hits))
            {
                hits = new List<DateTime>();
                RequestRate[account] = hits;
            }
            DateTime cutoff = DateTime.UtcNow.AddHours(-1);
            hits.RemoveAll(t => t < cutoff);
            if (hits.Count >= 30) return false;
            hits.Add(DateTime.UtcNow);
            return true;
        }

        private static void AddAuditLocked(string kind, string account,
            string detail, string jti)
        {
            Audit.Add(new AuditEntry
            {
                AtUtc = DateTime.UtcNow, Kind = kind,
                Account = account, Detail = detail, Jti = jti,
            });
            SaveStateLocked();
        }


        private sealed class PersistedState
        {
            public int Version { get; set; }
            public List<PersistedLink> Links { get; set; } = new List<PersistedLink>();
            public List<PersistedIssued> Issued { get; set; } = new List<PersistedIssued>();
            public List<string> Revoked { get; set; } = new List<string>();
            public List<PersistedShadow> Shadows { get; set; } = new List<PersistedShadow>();
            public List<PersistedAudit> Audit { get; set; } = new List<PersistedAudit>();
        }
        private sealed class PersistedLink
        {
            public string Subject { get; set; }
            public string Account { get; set; }
        }
        private sealed class PersistedIssued
        {
            public string Jti { get; set; }
            public string Account { get; set; }
            public string Amr { get; set; }
            public string Scope { get; set; }
            public string Did { get; set; }
            public long IatUnix { get; set; }
            public long ExpUnix { get; set; }
        }
        private sealed class PersistedShadow
        {
            public string Iss { get; set; }
            public string Account { get; set; }
            public string DisplayName { get; set; }
            public DateTime CreatedUtc { get; set; }
            public DateTime LastSeenUtc { get; set; }
        }
        private sealed class PersistedAudit
        {
            public DateTime AtUtc { get; set; }
            public string Kind { get; set; }
            public string Account { get; set; }
            public string Detail { get; set; }
            public string Jti { get; set; }
        }

        private static void LoadStateLocked()
        {
            if (_statePath == null || !File.Exists(_statePath)) return;
            try
            {
                PersistedState state = JsonSerializer.Deserialize<PersistedState>(
                    File.ReadAllText(_statePath));
                if (state == null) return;
                if (state.Links != null)
                    foreach (PersistedLink link in state.Links)
                    {
                        if (string.IsNullOrEmpty(link.Subject) ||
                            string.IsNullOrEmpty(link.Account)) continue;
                        SubjectToAccount[link.Subject] = link.Account;
                        AccountToSubject[link.Account] = link.Subject;
                    }
                if (state.Issued != null)
                    foreach (PersistedIssued rec in state.Issued)
                    {
                        if (string.IsNullOrEmpty(rec.Jti)) continue;
                        Issued[rec.Jti] = new IssuedRecord
                        {
                            Jti = rec.Jti, Account = rec.Account,
                            Amr = rec.Amr ?? "", Scope = rec.Scope ?? "",
                            Did = rec.Did, IatUnix = rec.IatUnix,
                            ExpUnix = rec.ExpUnix,
                        };
                    }
                if (state.Revoked != null)
                    foreach (string jti in state.Revoked)
                        if (!string.IsNullOrEmpty(jti)) Revoked.Add(jti);
                if (state.Shadows != null)
                    foreach (PersistedShadow shadow in state.Shadows)
                    {
                        if (string.IsNullOrEmpty(shadow.Iss) ||
                            string.IsNullOrEmpty(shadow.Account)) continue;
                        Shadows[shadow.Iss + "|" + shadow.Account.ToLowerInvariant()] =
                            new ShadowAccount
                            {
                                Iss = shadow.Iss, Account = shadow.Account,
                                DisplayName = shadow.DisplayName,
                                CreatedUtc = shadow.CreatedUtc,
                                LastSeenUtc = shadow.LastSeenUtc,
                            };
                    }
                if (state.Audit != null)
                    foreach (PersistedAudit entry in state.Audit)
                        Audit.Add(new AuditEntry
                        {
                            AtUtc = entry.AtUtc, Kind = entry.Kind,
                            Account = entry.Account, Detail = entry.Detail,
                            Jti = entry.Jti,
                        });
                BNL.Log("[AccountServ] Equivalence: loaded " + SubjectToAccount.Count +
                        " link(s), " + Issued.Count + " issued record(s), " +
                        Revoked.Count + " revocation(s) from " + _statePath + ".");
            }
            catch (Exception ex)
            {
                string preserved = AccountServStateFile.PreserveBroken(_statePath);
                BNL.LogError("[AccountServ] Equivalence: state file " + _statePath +
                             " could not be loaded (" + ex.Message +
                             "); starting with an empty ledger." +
                             (preserved == null
                                 ? " The file was left untouched."
                                 : " The unreadable file was moved to " + preserved + "."));
            }
        }

        private static void SaveStateLocked()
        {
            if (_statePath == null) return;
            try
            {
                var state = new PersistedState { Version = 1 };
                foreach (KeyValuePair<string, string> link in SubjectToAccount)
                    state.Links.Add(new PersistedLink
                    { Subject = link.Key, Account = link.Value });
                foreach (IssuedRecord rec in Issued.Values)
                    state.Issued.Add(new PersistedIssued
                    {
                        Jti = rec.Jti, Account = rec.Account,
                        Amr = rec.Amr, Scope = rec.Scope, Did = rec.Did,
                        IatUnix = rec.IatUnix, ExpUnix = rec.ExpUnix,
                    });
                state.Revoked.AddRange(Revoked);
                foreach (ShadowAccount shadow in Shadows.Values)
                    state.Shadows.Add(new PersistedShadow
                    {
                        Iss = shadow.Iss, Account = shadow.Account,
                        DisplayName = shadow.DisplayName,
                        CreatedUtc = shadow.CreatedUtc,
                        LastSeenUtc = shadow.LastSeenUtc,
                    });
                foreach (AuditEntry entry in Audit)
                    state.Audit.Add(new PersistedAudit
                    {
                        AtUtc = entry.AtUtc, Kind = entry.Kind,
                        Account = entry.Account, Detail = entry.Detail,
                        Jti = entry.Jti,
                    });
                AccountServStateFile.WriteAtomic(_statePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Equivalence: state file " + _statePath +
                             " could not be saved: " + ex.Message);
            }
        }

        private static byte[] LoadOrCreateSigningSeedLocked()
        {
            string keyPath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_EQUIV_SIGNING_KEY_PATH",
                "accountserv-equiv-signing.key");
            if (File.Exists(keyPath))
            {
                byte[] existing = null;
                try
                {
                    existing = Convert.FromBase64String(
                        File.ReadAllText(keyPath).Trim());
                }
                catch { existing = null; }
                if (existing == null || existing.Length != 32)
                    throw new InvalidOperationException(
                        "Equivalence signing key file " + keyPath +
                        " does not contain a base64 32-byte seed. " +
                        "Fix or remove the file; refusing to silently rotate the key.");
                return existing;
            }
            byte[] seed = RandomBytes(32);
            AccountServStateFile.WriteAtomic(keyPath,
                Convert.ToBase64String(seed) + "\n");
            BNL.Log("[AccountServ] Equivalence: generated a signing seed and " +
                    "stored it in " + keyPath + ". Back this file up with the " +
                    "account database; losing it invalidates issued credentials.");
            return seed;
        }

        internal static void ResetStateForTests()
        {
            lock (Gate)
            {
                Requests.Clear();
                LinkRequests.Clear();
                SubjectToAccount.Clear();
                AccountToSubject.Clear();
                Issued.Clear();
                Revoked.Clear();
                Challenges.Clear();
                Shadows.Clear();
                Trust.Clear();
                Audit.Clear();
                RequestRate.Clear();
                _signingSeed = null;
                _publicKey = null;
                _kid = null;
                _previousPublicKey = null;
                _previousKid = null;
                _previousUntilUnix = 0;
                _statePath = null;
                _oidcJwksCache = null;
                _oidcJwksCacheExpiresUtc = DateTime.MinValue;
                _initialized = false;
            }
        }

        private static void PruneLocked()
        {
            DateTime now = DateTime.UtcNow;
            var dead = new List<string>();
            foreach (KeyValuePair<string, ApprovalRequest> e in Requests)
                if (e.Value.ExpiresUtc <= now && e.Value.Status == "pending")
                    dead.Add(e.Key);
            foreach (string k in dead) Requests[k].Status = "expired";
            dead.Clear();
            foreach (KeyValuePair<string, LinkRequest> e in LinkRequests)
                if (e.Value.ExpiresUtc <= now && e.Value.Status == "pending")
                    dead.Add(e.Key);
            foreach (string k in dead) LinkRequests[k].Status = "expired";
            dead.Clear();
            foreach (KeyValuePair<string, Challenge> e in Challenges)
                if (e.Value.ExpiresUtc <= now) dead.Add(e.Key);
            foreach (string k in dead) Challenges.Remove(k);
            long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            dead.Clear();
            foreach (KeyValuePair<string, IssuedRecord> e in Issued)
                if (e.Value.ExpUnix <= nowUnix) dead.Add(e.Key);
            foreach (string k in dead)
            {
                Issued.Remove(k);
                Revoked.Remove(k);
            }
            DateTime auditCutoff = now.AddDays(-AuditRetentionDays);
            Audit.RemoveAll(a => a.AtUtc < auditCutoff);
        }

        private static string GetStr(JsonElement root, string name)
        {
            JsonElement el;
            if (root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty(name, out el) &&
                el.ValueKind == JsonValueKind.String)
                return el.GetString();
            return null;
        }

        private static long GetLong(JsonElement root, string name)
        {
            JsonElement el;
            long v;
            if (root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty(name, out el) &&
                el.ValueKind == JsonValueKind.Number &&
                el.TryGetInt64(out v))
                return v;
            return 0;
        }

        private static string Error(string message)
        {
            return JsonSerializer.Serialize(
                new Dictionary<string, object> { ["error"] = message });
        }

        // RandomNumberGenerator.GetBytes(int) is not in netstandard2.1,
        // which BasisNetworkServer also targets; use the instance API.
        private static byte[] RandomBytes(int count)
        {
            byte[] bytes = new byte[count];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                rng.GetBytes(bytes);
            return bytes;
        }

        internal static string Base64UrlEncode(byte[] bytes)
        {
            return Convert.ToBase64String(bytes)
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        internal static byte[] Base64UrlDecode(string text)
        {
            string s = text.Replace('-', '+').Replace('_', '/');
            switch (s.Length % 4)
            {
                case 2: s += "=="; break;
                case 3: s += "="; break;
            }
            return Convert.FromBase64String(s);
        }

        /// <summary>did:key with an Ed25519 public key:
        /// did:key:z + base58btc(0xed 0x01 || 32-byte key).</summary>
        internal static bool TryDecodeDidKey(string did, out byte[] publicKey)
        {
            publicKey = null;
            if (string.IsNullOrWhiteSpace(did)) return false;
            did = did.Trim();
            if (!did.StartsWith("did:key:z", StringComparison.Ordinal)) return false;
            byte[] raw = Base58Decode(did.Substring("did:key:z".Length));
            if (raw == null || raw.Length != 34 || raw[0] != 0xed || raw[1] != 0x01)
                return false;
            publicKey = new byte[32];
            Array.Copy(raw, 2, publicKey, 0, 32);
            return true;
        }

        private static byte[] Base58Decode(string text)
        {
            const string alphabet =
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
            var bytes = new List<byte> { 0 };
            foreach (char c in text)
            {
                int carry = alphabet.IndexOf(c);
                if (carry < 0) return null;
                for (int i = 0; i < bytes.Count; i++)
                {
                    carry += 58 * bytes[i];
                    bytes[i] = (byte)(carry & 0xff);
                    carry >>= 8;
                }
                while (carry > 0)
                {
                    bytes.Add((byte)(carry & 0xff));
                    carry >>= 8;
                }
            }
            int leading = 0;
            while (leading < text.Length && text[leading] == '1') leading++;
            bytes.Reverse();
            var result = new List<byte>();
            for (int i = 0; i < leading; i++) result.Add(0);
            foreach (byte b in bytes)
                if (result.Count > leading || b != 0) result.Add(b);
            return result.ToArray();
        }
    }


    internal static class AccountServStateFile
    {
        public static string ResolvePath(string environmentName, string fileName)
        {
            string configured = Environment.GetEnvironmentVariable(environmentName);
            if (!string.IsNullOrWhiteSpace(configured))
                return configured.Trim();
            string database = AccountServService.DatabasePath;
            string directory = string.IsNullOrEmpty(database)
                ? null
                : Path.GetDirectoryName(database);
            return string.IsNullOrEmpty(directory)
                ? Path.Combine("config", fileName)
                : Path.Combine(directory, fileName);
        }

        public static void WriteAtomic(string path, string contents)
        {
            string directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);
            string temporaryPath = path + ".tmp";
            using (var stream = new FileStream(temporaryPath, FileMode.Create,
                       FileAccess.Write, FileShare.None))
            {
                byte[] bytes = new UTF8Encoding(false).GetBytes(contents);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
            RestrictPermissions(temporaryPath);
            if (File.Exists(path))
                File.Replace(temporaryPath, path, null);
            else
                File.Move(temporaryPath, path);
        }

        public static string PreserveBroken(string path)
        {
            try
            {
                string preserved = path + ".broken-" +
                    DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                if (File.Exists(preserved)) return null;
                File.Move(path, preserved);
                return preserved;
            }
            catch { return null; }
        }

        [DllImport("libc", SetLastError = true)]
        private static extern int chmod(string path, int mode);

        private static void RestrictPermissions(string path)
        {
            try
            {
                if (Environment.OSVersion.Platform == PlatformID.Unix ||
                    Environment.OSVersion.Platform == PlatformID.MacOSX)
                    chmod(path, 0x180);
            }
            catch { }
        }
    }

    /// <summary>
    /// Plain managed Ed25519 (RFC 8032) over BigInteger. Correctness is
    /// pinned by the RFC test vector in the internal e2e; speed is not a
    /// goal (issuance/presentation only). Swap for a vetted library before
    /// production use.
    /// </summary>
    internal static class Ed25519
    {
        private static readonly BigInteger Q =
            (BigInteger.One << 255) - 19;
        private static readonly BigInteger L =
            (BigInteger.One << 252) +
            BigInteger.Parse("27742317777372353535851937790883648493");
        private static readonly BigInteger D = Mod(
            -121665 * ModInverse(121666));
        private static readonly BigInteger I = ModPow(2, (Q - 1) / 4);
        private static readonly BigInteger By = Mod(4 * ModInverse(5));
        private static readonly BigInteger Bx = RecoverX(By);
        private static readonly (BigInteger, BigInteger) B = (Bx, By);

        public static byte[] PublicKeyFromSeed(byte[] seed)
        {
            BigInteger a = SecretScalar(seed, out _);
            return EncodePoint(ScalarMult(B, a));
        }

        public static byte[] Sign(byte[] seed, byte[] message)
        {
            BigInteger a = SecretScalar(seed, out byte[] prefix);
            byte[] publicKey = EncodePoint(ScalarMult(B, a));
            BigInteger r = HashToScalar(Concat(prefix, message));
            byte[] rEncoded = EncodePoint(ScalarMult(B, r));
            BigInteger k = HashToScalar(Concat(Concat(rEncoded, publicKey), message));
            BigInteger s = Mod(r + k * a, L);
            byte[] signature = new byte[64];
            Array.Copy(rEncoded, signature, 32);
            Array.Copy(EncodeInt(s), 0, signature, 32, 32);
            return signature;
        }

        public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (publicKey == null || publicKey.Length != 32 ||
                signature == null || signature.Length != 64)
                return false;
            try
            {
                var aPoint = DecodePoint(publicKey);
                byte[] rEncoded = new byte[32];
                Array.Copy(signature, rEncoded, 32);
                var rPoint = DecodePoint(rEncoded);
                byte[] sBytes = new byte[32];
                Array.Copy(signature, 32, sBytes, 0, 32);
                BigInteger s = DecodeInt(sBytes);
                if (s >= L) return false;
                BigInteger k = HashToScalar(
                    Concat(Concat(rEncoded, publicKey), message));
                var left = ScalarMult(B, s);
                var right = PointAdd(rPoint, ScalarMult(aPoint, k));
                return left.Item1 == right.Item1 && left.Item2 == right.Item2;
            }
            catch
            {
                return false;
            }
        }

        private static BigInteger SecretScalar(byte[] seed, out byte[] prefix)
        {
            byte[] h;
            using (SHA512 sha = SHA512.Create())
                h = sha.ComputeHash(seed);
            byte[] aBytes = new byte[32];
            Array.Copy(h, aBytes, 32);
            aBytes[0] &= 248;
            aBytes[31] &= 63;
            aBytes[31] |= 64;
            prefix = new byte[32];
            Array.Copy(h, 32, prefix, 0, 32);
            return DecodeInt(aBytes);
        }

        private static BigInteger HashToScalar(byte[] data)
        {
            using (SHA512 sha = SHA512.Create())
                return Mod(DecodeInt(sha.ComputeHash(data)), L);
        }

        private static (BigInteger, BigInteger) PointAdd(
            (BigInteger, BigInteger) p, (BigInteger, BigInteger) q)
        {
            BigInteger x1 = p.Item1, y1 = p.Item2, x2 = q.Item1, y2 = q.Item2;
            BigInteger t = Mod(D * x1 * x2 * y1 * y2);
            BigInteger x = Mod((x1 * y2 + x2 * y1) * ModInverse(1 + t));
            BigInteger y = Mod((y1 * y2 + x1 * x2) * ModInverse(1 - t));
            return (x, y);
        }

        private static (BigInteger, BigInteger) ScalarMult(
            (BigInteger, BigInteger) point, BigInteger scalar)
        {
            var result = (BigInteger.Zero, BigInteger.One);
            var addend = point;
            while (scalar > 0)
            {
                if (!scalar.IsEven) result = PointAdd(result, addend);
                addend = PointAdd(addend, addend);
                scalar >>= 1;
            }
            return result;
        }

        private static BigInteger RecoverX(BigInteger y)
        {
            BigInteger xx = Mod((y * y - 1) * ModInverse(D * y * y + 1));
            BigInteger x = ModPow(xx, (Q + 3) / 8);
            if (Mod(x * x - xx) != 0) x = Mod(x * I);
            if (!x.IsEven) x = Q - x;
            return x;
        }

        private static byte[] EncodePoint((BigInteger, BigInteger) point)
        {
            byte[] bytes = EncodeInt(point.Item2);
            if (!point.Item1.IsEven) bytes[31] |= 0x80;
            return bytes;
        }

        private static (BigInteger, BigInteger) DecodePoint(byte[] bytes)
        {
            byte[] yBytes = (byte[])bytes.Clone();
            bool xOdd = (yBytes[31] & 0x80) != 0;
            yBytes[31] &= 0x7f;
            BigInteger y = DecodeInt(yBytes);
            if (y >= Q) throw new FormatException("point out of range");
            BigInteger x = RecoverX(y);
            if (x.IsEven == xOdd) x = Q - x;
            // On-curve check: -x^2 + y^2 = 1 + d x^2 y^2 (mod q).
            if (Mod(-x * x + y * y - 1 - D * x * x * y * y) != 0)
                throw new FormatException("point not on curve");
            return (x, y);
        }

        private static byte[] EncodeInt(BigInteger value)
        {
            byte[] bytes = value.ToByteArray(); // little-endian, may be short
            byte[] result = new byte[32];
            Array.Copy(bytes, result, Math.Min(32, bytes.Length));
            return result;
        }

        private static BigInteger DecodeInt(byte[] bytes)
        {
            byte[] copy = new byte[bytes.Length + 1];
            Array.Copy(bytes, copy, bytes.Length);
            return new BigInteger(copy);
        }

        private static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] result = new byte[a.Length + b.Length];
            Array.Copy(a, result, a.Length);
            Array.Copy(b, 0, result, a.Length, b.Length);
            return result;
        }

        private static BigInteger Mod(BigInteger value)
        {
            return Mod(value, Q);
        }

        private static BigInteger Mod(BigInteger value, BigInteger modulus)
        {
            BigInteger r = value % modulus;
            return r < 0 ? r + modulus : r;
        }

        private static BigInteger ModPow(BigInteger b, BigInteger e)
        {
            return BigInteger.ModPow(Mod(b), e, Q);
        }

        private static BigInteger ModInverse(BigInteger value)
        {
            return BigInteger.ModPow(Mod(value), Q - 2, Q);
        }
    }
}
