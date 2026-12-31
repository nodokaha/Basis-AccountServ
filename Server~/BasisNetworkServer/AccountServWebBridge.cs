using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Basis.Network.Core;
using BasisNetworking.InitialData;

namespace BasisAccountServ
{
    /// <summary>
    /// Internal HTTP endpoint of the default-library web bridge. The public web
    /// face — the upload page and the Zipline relay — lives in the
    /// MarusansiBasisDashboard; this listener is the thin server-side half that
    /// has to run inside the Basis server process, because it drives the
    /// AccountServ challenge state (which lives here) and the
    /// SaveItem + BroadcastLibraryToAll write path.
    ///
    ///   POST /internal/challenge  JSON { account }
    ///       -> 200 { salt, nonce } from the ordinary BeginIdentifyChallenge.
    ///   POST /internal/verify     JSON { account, nonce, proof }
    ///       -> verifies the proof with CompleteIdentifyChallenge and, on
    ///          success, returns 200 { ticket, expiresInSeconds }: a
    ///          single-use upload ticket bound to the account. Authentication
    ///          is settled here, before any file moves, so a failed sign-in
    ///          never leaves an uploaded file behind in storage.
    ///   POST /internal/verify with JSON { ..., "session": true } additionally
    ///       returns { sessionToken, sessionExpiresInSeconds, account }: a
    ///       reusable web session bound to the account (default 12 hours),
    ///       so the dashboard can split sign-in from uploading. A session
    ///       never registers anything by itself; each upload still spends a
    ///       fresh single-use ticket minted against the session:
    ///   POST /internal/session/ticket  JSON { sessionToken }
    ///       -> 200 { ticket, account, expiresInSeconds } for a live
    ///          session, 401 otherwise. The bridge secret alone cannot mint
    ///          a ticket for an account; a proof or a live session is always
    ///          required.
    ///   POST /internal/session/whoami  JSON { sessionToken }
    ///       -> 200 { account, expiresInSeconds }, 401 otherwise.
    ///   POST /internal/session/logout  JSON { sessionToken }
    ///       -> 200 { ok: true }; revokes the session (idempotent).
    ///   POST /internal/add        JSON { ticket, account, mode, url,
    ///                                    bundlePassword (optional) }
    ///       -> consumes the ticket (it must be unused, unexpired and bound
    ///          to the same account), then registers the URL through the
    ///          same SaveItem + BroadcastLibraryToAll path the built-in
    ///          admin request uses.
    ///
    /// Every request must carry the shared secret in the X-Bridge-Secret
    /// header; it is compared in constant time and a missing or wrong secret
    /// is a 401. The listener is never meant to be exposed publicly — bind it
    /// to loopback or to the container network between the dashboard and the
    /// game server only.
    ///
    /// The URL is taken as given: the dashboard only ever passes back the URL
    /// its Zipline relay returned, and only the dashboard holds the secret, so
    /// arbitrary URLs cannot be registered through this route by anyone else.
    ///
    /// Configuration (environment variables only):
    ///   ACCOUNTSERV_WEB_ENABLED          default false
    ///   ACCOUNTSERV_WEB_PORT             default 18080
    ///   ACCOUNTSERV_WEB_BIND             default 127.0.0.1 (internal only)
    ///   ACCOUNTSERV_WEB_INTERNAL_SECRET  required when enabled; the bridge
    ///                                    refuses to start without it
    ///   ACCOUNTSERV_WEB_TICKET_TTL_MINUTES  upload ticket lifetime in
    ///                                    minutes (default 15). The ticket is
    ///                                    issued after authentication and
    ///                                    before the file relay, so the TTL
    ///                                    only has to cover the transfer.
    ///   ACCOUNTSERV_WEB_TICKET_TTL_SECONDS  optional override of the ticket
    ///                                    lifetime in seconds (takes
    ///                                    precedence; mainly for tests)
    ///   ACCOUNTSERV_WEB_SESSION_TTL_HOURS   web session lifetime in hours
    ///                                    (default 12)
    ///   ACCOUNTSERV_WEB_SESSION_TTL_SECONDS optional override of the
    ///                                    session lifetime in seconds
    ///                                    (takes precedence; mainly for
    ///                                    tests)
    ///   ACCOUNTSERV_WEB_SESSION_STATE_PATH
    ///                                    web session state file (default
    ///                                    accountserv-web-sessions.json
    ///                                    next to the account database).
    ///                                    Only token hashes are stored, so
    ///                                    sessions survive a restart
    ///                                    without keeping usable tokens
    ///                                    on disk. Upload tickets stay in
    ///                                    memory only.
    /// </summary>
    public static class AccountServWebBridge
    {
        private const string SecretHeaderName = "X-Bridge-Secret";
        private const long MaxBodyBytes = 64 * 1024;

        private static readonly object Gate = new object();

        private static HttpListener _listener;
        private static bool _running;
        private static string _internalSecret = string.Empty;
        private static TimeSpan _ticketTtl = TimeSpan.FromMinutes(15);
        private static TimeSpan _sessionTtl = TimeSpan.FromHours(12);

        /// <summary>An issued upload ticket. The dictionary key is the ticket
        /// value itself; tickets are removed when consumed or expired.</summary>
        private sealed class UploadTicket
        {
            public string Account;
            public DateTime ExpiresUtc;
        }

        private static readonly Dictionary<string, UploadTicket> Tickets =
            new Dictionary<string, UploadTicket>();

        /// <summary>A web session issued after a successful verification.
        /// The dictionary key is the SHA-256 hash of the session token;
        /// sessions are stored in the session state file and reloaded at
        /// startup, so a server restart does not sign everyone out.</summary>
        private sealed class WebSession
        {
            public string Account;
            // How this session authenticated: "password",
            // "authentik-oidc" or "authentik-oidc+mfa". Equivalence
            // issuance tiers scope and roles by this value.
            public string Amr;
            public DateTime ExpiresUtc;
        }

        private static readonly Dictionary<string, WebSession> Sessions =
            new Dictionary<string, WebSession>();

        private static bool _sessionsLoaded;
        private static string _sessionStatePath;

        public static void StartIfEnabled()
        {
            if (!ReadBool("ACCOUNTSERV_WEB_ENABLED", false))
                return;

            int port = ReadInt("ACCOUNTSERV_WEB_PORT", 18080);
            if (port < 1 || port > 65535)
            {
                BNL.LogError("[AccountServ] Web bridge not started: ACCOUNTSERV_WEB_PORT is out of range.");
                return;
            }

            string bind = Environment.GetEnvironmentVariable("ACCOUNTSERV_WEB_BIND");
            if (string.IsNullOrWhiteSpace(bind)) bind = "127.0.0.1";
            bind = bind.Trim();

            _internalSecret = Environment.GetEnvironmentVariable("ACCOUNTSERV_WEB_INTERNAL_SECRET") ?? string.Empty;
            if (string.IsNullOrEmpty(_internalSecret))
            {
                // Fail closed: an internal endpoint without its shared secret
                // must never come up.
                BNL.LogError("[AccountServ] Web bridge not started: ACCOUNTSERV_WEB_INTERNAL_SECRET is not set.");
                return;
            }

            _ticketTtl = ReadTicketTtl();
            _sessionTtl = ReadSessionTtl();
            lock (Gate) EnsureSessionsLoadedLocked();
            AccountServEquivalence.InitializeFromEnv();

            lock (Gate)
            {
                if (_running) return;
                try
                {
                    _listener = new HttpListener();
                    _listener.Prefixes.Add("http://" + bind + ":" + port + "/");
                    _listener.Start();
                    _running = true;
                }
                catch (Exception exception)
                {
                    BNL.LogError("[AccountServ] Web bridge failed to start: " + exception.Message);
                    _listener = null;
                    return;
                }
            }

            BNL.Log("[AccountServ] Web bridge (internal) listening on http://" + bind + ":" + port +
                    "/ (upload ticket TTL " + (long)_ticketTtl.TotalSeconds +
                    "s, session TTL " + (long)_sessionTtl.TotalSeconds + "s).");
            Task.Run(AcceptLoop);
        }

        public static void Stop()
        {
            HttpListener listener;
            lock (Gate)
            {
                if (!_running) return;
                _running = false;
                listener = _listener;
                _listener = null;
                Tickets.Clear();
            }

            try
            {
                if (listener != null)
                {
                    listener.Stop();
                    listener.Close();
                }
            }
            catch
            {
                // Shutdown is best-effort; the process is going away anyway.
            }
            BNL.Log("[AccountServ] Web bridge stopped.");
        }

        private static async Task AcceptLoop()
        {
            while (true)
            {
                HttpListenerContext context;
                try
                {
                    HttpListener listener;
                    lock (Gate) listener = _listener;
                    if (listener == null) return;
                    context = await listener.GetContextAsync().ConfigureAwait(false);
                }
                catch
                {
                    // Listener was stopped while waiting.
                    return;
                }

                HttpListenerContext captured = context;
                Task.Run(() => HandleRequest(captured));
            }
        }

        private static void HandleRequest(HttpListenerContext context)
        {
            try
            {
                HttpListenerRequest request = context.Request;
                string path = request.Url == null ? "/" : request.Url.AbsolutePath;

                bool isChallenge = request.HttpMethod == "POST" && path == "/internal/challenge";
                bool isVerify = request.HttpMethod == "POST" && path == "/internal/verify";
                bool isAdd = request.HttpMethod == "POST" && path == "/internal/add";
                bool isSessionTicket = request.HttpMethod == "POST" && path == "/internal/session/ticket";
                bool isSessionWhoami = request.HttpMethod == "POST" && path == "/internal/session/whoami";
                bool isSessionLogout = request.HttpMethod == "POST" && path == "/internal/session/logout";
                bool isAccountSearch = request.HttpMethod == "POST" && path == "/internal/accounts/search";
                bool isFriendList = request.HttpMethod == "POST" && path == "/internal/friends/list";
                bool isFriendAdd = request.HttpMethod == "POST" && path == "/internal/friends/add";
                bool isFriendRemove = request.HttpMethod == "POST" && path == "/internal/friends/remove";
                bool isEquivalence = request.HttpMethod == "POST" &&
                    AccountServEquivalence.IsEquivalencePath(path);
                // Public federation metadata: no secret, read-only. The
                // dashboard re-serves these on its public face.
                if (request.HttpMethod == "GET" && path == "/.well-known/jwks.json")
                {
                    WriteJson(context, 200, AccountServEquivalence.JwksJson());
                    return;
                }
                if (request.HttpMethod == "GET" &&
                    path == "/.well-known/basis-equivalence.json")
                {
                    WriteJson(context, 200, AccountServEquivalence.MetadataJson());
                    return;
                }
                if (!isChallenge && !isVerify && !isAdd && !isEquivalence &&
                    !isSessionTicket && !isSessionWhoami && !isSessionLogout &&
                    !isAccountSearch && !isFriendList && !isFriendAdd && !isFriendRemove)
                {
                    WriteJson(context, 404, ErrorJson("Not found."));
                    return;
                }

                if (!SecretMatches(request.Headers[SecretHeaderName]))
                {
                    // Never log the supplied value.
                    BNL.Log("[AccountServ] Web bridge: rejected a request without a valid bridge secret from " +
                            (request.RemoteEndPoint == null ? "unknown" : request.RemoteEndPoint.ToString()) + ".");
                    WriteJson(context, 401, ErrorJson("Unauthorized."));
                    return;
                }

                JsonElement root;
                if (!TryReadJsonBody(request, out root))
                {
                    WriteJson(context, 400, ErrorJson("Expected a JSON request body."));
                    return;
                }

                if (isEquivalence)
                {
                    int status;
                    string body = AccountServEquivalence.Handle(path, root, out status);
                    WriteJson(context, status, body);
                }
                else if (isChallenge)
                    HandleChallenge(context, root);
                else if (isVerify)
                    HandleVerify(context, root);
                else if (isSessionTicket)
                    HandleSessionTicket(context, root);
                else if (isSessionWhoami)
                    HandleSessionWhoami(context, root);
                else if (isSessionLogout)
                    HandleSessionLogout(context, root);
                else if (isAccountSearch)
                    HandleAccountSearch(context, root);
                else if (isFriendList)
                    HandleFriendList(context, root);
                else if (isFriendAdd)
                    HandleFriendChange(context, root, true);
                else if (isFriendRemove)
                    HandleFriendChange(context, root, false);
                else
                    HandleAdd(context, root);
            }
            catch (Exception exception)
            {
                BNL.LogError("[AccountServ] Web bridge request failed: " + exception.Message);
                try { WriteJson(context, 500, ErrorJson("Internal error.")); }
                catch { /* response already gone */ }
            }
            finally
            {
                try { context.Response.Close(); }
                catch { /* already closed */ }
            }
        }

        private static void HandleChallenge(HttpListenerContext context, JsonElement root)
        {
            string account = GetString(root, "account");
            string ownerUuid;
            if (string.IsNullOrWhiteSpace(account) ||
                !AccountServService.TryGetAccountOwnerUuid(account, out ownerUuid))
            {
                WriteJson(context, 401, ErrorJson("Invalid account or password."));
                return;
            }

            string saltBase64;
            string nonceBase64;
            string error;
            if (!AccountServService.BeginIdentifyChallenge(ownerUuid, account, out saltBase64, out nonceBase64, out error))
            {
                WriteJson(context, 401, ErrorJson(error ?? "Invalid account or password."));
                return;
            }

            var payload = new Dictionary<string, object>
            {
                ["salt"] = saltBase64,
                ["nonce"] = nonceBase64
            };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        private static void HandleVerify(HttpListenerContext context, JsonElement root)
        {
            string account = GetString(root, "account");
            string nonce = GetString(root, "nonce");
            string proof = GetString(root, "proof");

            // Authentication is settled here, before any file moves: the
            // ordinary challenge flow decides. A missing or reused nonce, a
            // wrong proof and an unknown account all land here as 401.
            string ownerUuid;
            if (string.IsNullOrWhiteSpace(account) || string.IsNullOrWhiteSpace(nonce) ||
                string.IsNullOrWhiteSpace(proof) ||
                !AccountServService.TryGetAccountOwnerUuid(account, out ownerUuid))
            {
                WriteJson(context, 401, ErrorJson("Invalid account or password."));
                return;
            }

            string authError;
            if (!AccountServService.CompleteIdentifyChallenge(ownerUuid, account, nonce, proof, out authError))
            {
                WriteJson(context, 401, ErrorJson(authError ?? "Invalid account or password."));
                return;
            }

            string ticket = IssueTicket(account);
            BNL.Log("[AccountServ] Web bridge: issued an upload ticket for account '" + account.Trim() + "'.");

            var payload = new Dictionary<string, object>
            {
                ["ticket"] = ticket,
                ["expiresInSeconds"] = (long)_ticketTtl.TotalSeconds
            };

            // Opt-in web session for the split sign-in/upload pages. The
            // session is only ever minted here, after the proof verified;
            // the bridge secret by itself cannot create one.
            JsonElement sessionFlag;
            if (root.TryGetProperty("session", out sessionFlag) &&
                sessionFlag.ValueKind == JsonValueKind.True)
            {
                string sessionToken = IssueSession(account);
                payload["sessionToken"] = sessionToken;
                payload["sessionExpiresInSeconds"] = (long)_sessionTtl.TotalSeconds;
                payload["account"] = account.Trim();
                BNL.Log("[AccountServ] Web bridge: issued a web session for account '" + account.Trim() + "'.");
            }
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }


        private static void HandleSessionTicket(HttpListenerContext context, JsonElement root)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                WriteJson(context, 401, ErrorJson("Invalid or expired session."));
                return;
            }

            string ticket = IssueTicket(account);
            var payload = new Dictionary<string, object>
            {
                ["ticket"] = ticket,
                ["account"] = account,
                ["expiresInSeconds"] = (long)_ticketTtl.TotalSeconds
            };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        private static void HandleSessionWhoami(HttpListenerContext context, JsonElement root)
        {
            string account;
            long remainingSeconds;
            string amr;
            if (!TryGetSession(GetString(root, "sessionToken"), out account, out amr, out remainingSeconds))
            {
                WriteJson(context, 401, ErrorJson("Invalid or expired session."));
                return;
            }

            var payload = new Dictionary<string, object>
            {
                ["account"] = account,
                ["amr"] = amr,
                ["expiresInSeconds"] = remainingSeconds
            };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        private static void HandleSessionLogout(HttpListenerContext context, JsonElement root)
        {
            string sessionToken = GetString(root, "sessionToken");
            if (!string.IsNullOrWhiteSpace(sessionToken))
            {
                lock (Gate)
                {
                    EnsureSessionsLoadedLocked();
                    if (Sessions.Remove(HashToken(sessionToken)))
                        SaveSessionsLocked();
                }
            }
            var payload = new Dictionary<string, object> { ["ok"] = true };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        private static void HandleAccountSearch(HttpListenerContext context, JsonElement root)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                WriteJson(context, 401, ErrorJson("Invalid or expired session."));
                return;
            }
            var names = AccountServService.SearchAccounts(GetString(root, "query"), account, 20);
            var payload = new Dictionary<string, object> { ["accounts"] = names };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        private static void HandleFriendList(HttpListenerContext context, JsonElement root)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                WriteJson(context, 401, ErrorJson("Invalid or expired session."));
                return;
            }
            var payload = new Dictionary<string, object>
            {
                ["friends"] = AccountServService.ListFriends(account)
            };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        private static void HandleFriendChange(HttpListenerContext context, JsonElement root, bool add)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                WriteJson(context, 401, ErrorJson("Invalid or expired session."));
                return;
            }
            string error;
            bool ok = add
                ? AccountServService.AddFriend(account, GetString(root, "account"), out error)
                : AccountServService.RemoveFriend(account, GetString(root, "account"), out error);
            if (!ok)
            {
                WriteJson(context, 400, ErrorJson(error ?? "Request failed."));
                return;
            }
            var payload = new Dictionary<string, object>
            {
                ["ok"] = true,
                ["friends"] = AccountServService.ListFriends(account)
            };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        internal static long SessionTtlSecondsInternal
        {
            get { return (long)_sessionTtl.TotalSeconds; }
        }

        internal static string IssueSessionInternal(string account, string amr)
        {
            return IssueSession(account, amr);
        }

        internal static bool TryGetSessionInternal(string sessionToken,
            out string account, out string amr)
        {
            long remainingSeconds;
            return TryGetSession(sessionToken, out account, out amr,
                out remainingSeconds);
        }

        private static string IssueSession(string account)
        {
            return IssueSession(account, "password");
        }

        private static string IssueSession(string account, string amr)
        {
            byte[] random = new byte[32];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                rng.GetBytes(random);
            string sessionToken = Convert.ToBase64String(random);

            lock (Gate)
            {
                EnsureSessionsLoadedLocked();
                PruneSessionsLocked();
                Sessions[HashToken(sessionToken)] = new WebSession
                {
                    Account = account.Trim(),
                    Amr = string.IsNullOrEmpty(amr) ? "password" : amr,
                    ExpiresUtc = DateTime.UtcNow.Add(_sessionTtl)
                };
                SaveSessionsLocked();
            }
            return sessionToken;
        }

        private static bool TryGetSessionAccount(string sessionToken, out string account)
        {
            long remainingSeconds;
            string amr;
            return TryGetSession(sessionToken, out account, out amr, out remainingSeconds);
        }

        private static bool TryGetSession(string sessionToken, out string account,
            out string amr, out long remainingSeconds)
        {
            account = null;
            amr = null;
            remainingSeconds = 0;
            if (string.IsNullOrWhiteSpace(sessionToken))
                return false;
            lock (Gate)
            {
                EnsureSessionsLoadedLocked();
                string tokenHash = HashToken(sessionToken);
                WebSession record;
                if (!Sessions.TryGetValue(tokenHash, out record))
                    return false;
                double remaining = (record.ExpiresUtc - DateTime.UtcNow).TotalSeconds;
                if (remaining <= 0)
                {
                    Sessions.Remove(tokenHash);
                    SaveSessionsLocked();
                    return false;
                }
                account = record.Account;
                amr = record.Amr;
                remainingSeconds = (long)remaining;
                return true;
            }
        }

        private static void PruneSessionsLocked()
        {
            DateTime now = DateTime.UtcNow;
            var expired = new List<string>();
            foreach (KeyValuePair<string, WebSession> entry in Sessions)
            {
                if (entry.Value.ExpiresUtc <= now)
                    expired.Add(entry.Key);
            }
            foreach (string key in expired)
                Sessions.Remove(key);
        }

        private static string HashToken(string sessionToken)
        {
            using (SHA256 sha = SHA256.Create())
                return Convert.ToBase64String(sha.ComputeHash(
                    Encoding.UTF8.GetBytes(sessionToken.Trim())));
        }

        private sealed class PersistedSessions
        {
            public int Version { get; set; }
            public List<PersistedSession> Sessions { get; set; } =
                new List<PersistedSession>();
        }
        private sealed class PersistedSession
        {
            public string TokenHash { get; set; }
            public string Account { get; set; }
            public string Amr { get; set; }
            public DateTime ExpiresUtc { get; set; }
        }

        private static void EnsureSessionsLoadedLocked()
        {
            if (_sessionsLoaded) return;
            _sessionsLoaded = true;
            _sessionStatePath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_WEB_SESSION_STATE_PATH",
                "accountserv-web-sessions.json");
            if (!File.Exists(_sessionStatePath)) return;
            try
            {
                PersistedSessions state =
                    JsonSerializer.Deserialize<PersistedSessions>(
                        File.ReadAllText(_sessionStatePath));
                if (state == null || state.Sessions == null) return;
                DateTime now = DateTime.UtcNow;
                foreach (PersistedSession session in state.Sessions)
                {
                    if (string.IsNullOrEmpty(session.TokenHash) ||
                        string.IsNullOrEmpty(session.Account) ||
                        session.ExpiresUtc <= now) continue;
                    Sessions[session.TokenHash] = new WebSession
                    {
                        Account = session.Account,
                        Amr = string.IsNullOrEmpty(session.Amr)
                            ? "password" : session.Amr,
                        ExpiresUtc = session.ExpiresUtc,
                    };
                }
                BNL.Log("[AccountServ] Web bridge: loaded " + Sessions.Count +
                        " web session(s) from " + _sessionStatePath + ".");
            }
            catch (Exception ex)
            {
                string preserved =
                    AccountServStateFile.PreserveBroken(_sessionStatePath);
                BNL.LogError("[AccountServ] Web bridge: session state file " +
                             _sessionStatePath + " could not be loaded (" +
                             ex.Message + "); starting with no sessions." +
                             (preserved == null
                                 ? " The file was left untouched."
                                 : " The unreadable file was moved to " +
                                   preserved + "."));
            }
        }

        private static void SaveSessionsLocked()
        {
            if (_sessionStatePath == null) return;
            try
            {
                var state = new PersistedSessions { Version = 1 };
                foreach (KeyValuePair<string, WebSession> entry in Sessions)
                    state.Sessions.Add(new PersistedSession
                    {
                        TokenHash = entry.Key,
                        Account = entry.Value.Account,
                        Amr = entry.Value.Amr,
                        ExpiresUtc = entry.Value.ExpiresUtc,
                    });
                AccountServStateFile.WriteAtomic(_sessionStatePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Web bridge: session state file " +
                             _sessionStatePath + " could not be saved: " +
                             ex.Message);
            }
        }

        internal static void ResetSessionsForTests()
        {
            lock (Gate)
            {
                Sessions.Clear();
                _sessionsLoaded = false;
                _sessionStatePath = null;
            }
        }

        private static TimeSpan ReadSessionTtl()
        {
            int seconds = ReadInt("ACCOUNTSERV_WEB_SESSION_TTL_SECONDS", 0);
            if (seconds > 0)
                return TimeSpan.FromSeconds(seconds);
            int hours = ReadInt("ACCOUNTSERV_WEB_SESSION_TTL_HOURS", 12);
            if (hours <= 0) hours = 12;
            return TimeSpan.FromHours(hours);
        }

        private static void HandleAdd(HttpListenerContext context, JsonElement root)
        {
            string ticket = GetString(root, "ticket");
            string account = GetString(root, "account");
            string url = GetString(root, "url");
            string bundlePassword = GetString(root, "bundlePassword") ?? string.Empty;

            // The ticket stands in for the proof: it is only issued after a
            // successful verification, is bound to the account, is single-use
            // and expires. Anything else is a 401, same as a failed sign-in.
            if (string.IsNullOrWhiteSpace(ticket) || string.IsNullOrWhiteSpace(account) ||
                !TicketMatches(ticket, account))
            {
                WriteJson(context, 401, ErrorJson("Invalid account or password."));
                return;
            }

            int mode;
            if (!TryGetMode(root, out mode))
            {
                WriteJson(context, 400, ErrorJson("Unknown library mode (expected 0=Avatar, 1=World, 2=Prop)."));
                return;
            }

            Uri uri;
            if (string.IsNullOrWhiteSpace(url) ||
                !Uri.TryCreate(url, UriKind.Absolute, out uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                WriteJson(context, 400, ErrorJson("A valid absolute http(s) URL is required."));
                return;
            }

            // Consume only once everything else has validated, atomically:
            // a second add with the same ticket loses the race and is a 401.
            if (!ConsumeTicket(ticket, account))
            {
                WriteJson(context, 401, ErrorJson("Invalid account or password."));
                return;
            }

            // Same write path as the built-in AddDefaultLibraryItem admin request.
            var config = new BasisDefaultLibraryConfiguration
            {
                Mode = (byte)mode,
                Url = url,
                Password = bundlePassword
            };
            string written = BasisDefaultLibraryLoader.SaveItem(Configuration.DefaultLibraryFolderName, config);
            if (string.IsNullOrEmpty(written))
            {
                WriteJson(context, 500, ErrorJson("Failed to persist the library entry."));
                return;
            }
            BasisNetworkServerLibrary.BroadcastLibraryToAll();

            string writtenName = Path.GetFileName(written);
            BNL.Log("[AccountServ] Web bridge: account '" + account.Trim() + "' added default library item mode=" + mode + " file=" + writtenName + " url=" + url);

            var payload = new Dictionary<string, object>
            {
                ["ok"] = true,
                ["url"] = url,
                ["mode"] = mode,
                ["file"] = writtenName
            };
            WriteJson(context, 200, JsonSerializer.Serialize(payload));
        }

        private static TimeSpan ReadTicketTtl()
        {
            int seconds = ReadInt("ACCOUNTSERV_WEB_TICKET_TTL_SECONDS", 0);
            if (seconds > 0)
                return TimeSpan.FromSeconds(seconds);
            int minutes = ReadInt("ACCOUNTSERV_WEB_TICKET_TTL_MINUTES", 15);
            if (minutes <= 0) minutes = 15;
            return TimeSpan.FromMinutes(minutes);
        }

        private static string IssueTicket(string account)
        {
            byte[] random = new byte[32];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                rng.GetBytes(random);
            string ticket = Convert.ToBase64String(random);

            lock (Gate)
            {
                PruneTicketsLocked();
                Tickets[ticket] = new UploadTicket
                {
                    Account = account.Trim(),
                    ExpiresUtc = DateTime.UtcNow.Add(_ticketTtl)
                };
            }
            return ticket;
        }

        /// <summary>Non-consuming check: the ticket exists, is unexpired and
        /// is bound to this account.</summary>
        private static bool TicketMatches(string ticket, string account)
        {
            lock (Gate)
            {
                UploadTicket record;
                if (!Tickets.TryGetValue(ticket, out record))
                    return false;
                if (record.ExpiresUtc <= DateTime.UtcNow)
                {
                    Tickets.Remove(ticket);
                    return false;
                }
                return string.Equals(record.Account, account.Trim(),
                    StringComparison.OrdinalIgnoreCase);
            }
        }

        /// <summary>Atomically removes the ticket if it is still valid, so it
        /// can never be spent twice.</summary>
        private static bool ConsumeTicket(string ticket, string account)
        {
            lock (Gate)
            {
                UploadTicket record;
                if (!Tickets.TryGetValue(ticket, out record))
                    return false;
                Tickets.Remove(ticket);
                if (record.ExpiresUtc <= DateTime.UtcNow)
                    return false;
                return string.Equals(record.Account, account.Trim(),
                    StringComparison.OrdinalIgnoreCase);
            }
        }

        private static void PruneTicketsLocked()
        {
            DateTime now = DateTime.UtcNow;
            var expired = new List<string>();
            foreach (KeyValuePair<string, UploadTicket> entry in Tickets)
            {
                if (entry.Value.ExpiresUtc <= now)
                    expired.Add(entry.Key);
            }
            foreach (string key in expired)
                Tickets.Remove(key);
        }

        private static bool SecretMatches(string supplied)
        {
            if (string.IsNullOrEmpty(supplied) || string.IsNullOrEmpty(_internalSecret))
                return false;

            // Hash both sides first so the constant-time comparison always
            // runs over equal-length inputs and leaks nothing about length.
            byte[] expectedHash;
            byte[] suppliedHash;
            using (SHA256 sha = SHA256.Create())
            {
                expectedHash = sha.ComputeHash(Encoding.UTF8.GetBytes(_internalSecret));
                suppliedHash = sha.ComputeHash(Encoding.UTF8.GetBytes(supplied));
            }
            return CryptographicOperations.FixedTimeEquals(expectedHash, suppliedHash);
        }

        private static bool TryReadJsonBody(HttpListenerRequest request, out JsonElement root)
        {
            root = default(JsonElement);
            try
            {
                if (request.ContentLength64 > MaxBodyBytes)
                    return false;

                byte[] body;
                using (var memory = new MemoryStream())
                {
                    byte[] buffer = new byte[16 * 1024];
                    int read;
                    while ((read = request.InputStream.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        memory.Write(buffer, 0, read);
                        if (memory.Length > MaxBodyBytes)
                            return false;
                    }
                    body = memory.ToArray();
                }
                if (body.Length == 0)
                    return false;

                using (JsonDocument document = JsonDocument.Parse(body))
                {
                    if (document.RootElement.ValueKind != JsonValueKind.Object)
                        return false;
                    root = document.RootElement.Clone();
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static string GetString(JsonElement root, string name)
        {
            JsonElement element;
            if (root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty(name, out element) &&
                element.ValueKind == JsonValueKind.String)
                return element.GetString();
            return null;
        }

        private static bool TryGetMode(JsonElement root, out int mode)
        {
            mode = -1;
            JsonElement element;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("mode", out element))
                return false;

            int parsed;
            if (element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out parsed))
            {
                mode = parsed;
            }
            else if (element.ValueKind == JsonValueKind.String &&
                     int.TryParse(element.GetString(), out parsed))
            {
                mode = parsed;
            }
            else
            {
                return false;
            }
            return mode >= 0 && mode <= 2;
        }

        private static void WriteJson(HttpListenerContext context, int statusCode, string json)
        {
            WriteText(context, statusCode, "application/json; charset=utf-8", json);
        }

        private static string ErrorJson(string message)
        {
            var payload = new Dictionary<string, object> { ["error"] = message };
            return JsonSerializer.Serialize(payload);
        }

        private static void WriteText(HttpListenerContext context, int statusCode, string contentType, string text)
        {
            byte[] bytes = new UTF8Encoding(false).GetBytes(text);
            HttpListenerResponse response = context.Response;
            response.StatusCode = statusCode;
            response.ContentType = contentType;
            response.ContentLength64 = bytes.Length;
            response.OutputStream.Write(bytes, 0, bytes.Length);
        }

        private static bool ReadBool(string environmentName, bool defaultValue)
        {
            string value = Environment.GetEnvironmentVariable(environmentName);
            bool parsed;
            if (!string.IsNullOrWhiteSpace(value) && bool.TryParse(value, out parsed))
                return parsed;
            return defaultValue;
        }

        private static int ReadInt(string environmentName, int defaultValue)
        {
            string value = Environment.GetEnvironmentVariable(environmentName);
            int parsed;
            if (!string.IsNullOrWhiteSpace(value) &&
                int.TryParse(value, System.Globalization.NumberStyles.Integer,
                    System.Globalization.CultureInfo.InvariantCulture, out parsed))
                return parsed;
            return defaultValue;
        }
    }
}
