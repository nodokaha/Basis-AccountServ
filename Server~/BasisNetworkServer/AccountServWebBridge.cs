using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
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
        private const int MaxActiveInvitesPerAccount = 20;
        private const int MaxNotificationsPerAccount = 200;
        private const int MaxReportsPerDay = 10;
        private const int MaxUpcomingEventsPerAccount = 50;

        private static readonly HashSet<string> SocialPaths = new HashSet<string>
        {
            "/internal/accounts/search",
            "/internal/friends/list",
            "/internal/friends/add",
            "/internal/friends/remove",
            "/internal/friends/presence-targets",
            "/internal/invites/create",
            "/internal/invites/list",
            "/internal/invites/revoke",
            "/internal/invites/resolve",
            "/internal/notifications/list",
            "/internal/notifications/read",
            "/internal/profile/get",
            "/internal/profile/public",
            "/internal/profile/update",
            "/internal/blocks/list",
            "/internal/blocks/add",
            "/internal/blocks/remove",
            "/internal/reports/create",
            "/internal/reports/list",
            "/internal/reports/resolve",
            "/internal/roles/get",
            "/internal/roles/list",
            "/internal/roles/set",
            "/internal/audit/list",
            "/internal/suspensions/list",
            "/internal/suspensions/set",
            "/internal/suspensions/remove",
            "/internal/library/list",
            "/internal/library/hide",
            "/internal/library/republish",
            "/internal/library/delete",
            "/internal/players/kick",
            "/internal/motd/get",
            "/internal/motd/set",
            "/internal/events/create",
            "/internal/events/list",
            "/internal/events/delete",
            "/internal/events/rsvp"
        };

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

        private sealed class Invite
        {
            public string Id;
            public string TokenHash;
            public string FromAccount;
            public string TargetAccount;
            public string WorldSlug;
            public string WorldName;
            public string Address;
            public DateTime CreatedUtc;
            public DateTime ExpiresUtc;
            public bool Revoked;
        }

        private static readonly Dictionary<string, Invite> Invites =
            new Dictionary<string, Invite>();

        private static bool _invitesLoaded;
        private static string _inviteStatePath;

        private sealed class Notification
        {
            public string Id;
            public string Account;
            public string Kind;
            public string FromAccount;
            public string Text;
            public DateTime CreatedUtc;
            public bool Read;
        }

        private static readonly List<Notification> Notifications =
            new List<Notification>();

        private static bool _notificationsLoaded;
        private static string _notificationStatePath;

        private sealed class Report
        {
            public string Id;
            public string ReporterAccount;
            public string TargetAccount;
            public string Reason;
            public DateTime CreatedUtc;
            public DateTime? ResolvedUtc;
            public string ResolvedBy;
            public string ResolutionReason;
        }

        private static readonly List<Report> Reports = new List<Report>();

        private static bool _reportsLoaded;
        private static string _reportStatePath;

        private sealed class WorldEvent
        {
            public string Id;
            public string CreatorAccount;
            public string Title;
            public string Description;
            public string WorldSlug;
            public string WorldName;
            public string Address;
            public DateTime StartsUtc;
            public DateTime CreatedUtc;
            public List<string> Participants = new List<string>();
        }

        private static readonly Dictionary<string, WorldEvent> Events =
            new Dictionary<string, WorldEvent>();

        private static bool _eventsLoaded;
        private static string _eventStatePath;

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
            lock (Gate)
            {
                EnsureSessionsLoadedLocked();
                EnsureInvitesLoadedLocked();
                EnsureNotificationsLoadedLocked();
                EnsureReportsLoadedLocked();
                EnsureEventsLoadedLocked();
            }
            AccountServPermissions.Initialize();
            AccountServLibrary.Initialize();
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
                bool isSocial = request.HttpMethod == "POST" && SocialPaths.Contains(path);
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
                    !isSocial)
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
                    RecordApprovalNotification(path, root, status);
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
                else if (isSocial)
                {
                    int status;
                    string body = HandleSocial(path, root, out status);
                    WriteJson(context, status, body);
                }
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

        private static string HandleAccountSearch(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            var names = AccountServService.SearchAccounts(GetString(root, "query"), account, 20);
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["accounts"] = names
            });
        }

        private static string HandleFriendList(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["friends"] = AccountServService.ListFriends(account)
            });
        }

        private static string HandleFriendChange(JsonElement root, bool add, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string target = GetString(root, "account");
            bool wasFriend = add && !string.IsNullOrWhiteSpace(target) &&
                AccountServService.ListFriends(account).Any(f =>
                    string.Equals(f, target.Trim(), StringComparison.OrdinalIgnoreCase));
            string error;
            bool ok = add
                ? AccountServService.AddFriend(account, target, out error)
                : AccountServService.RemoveFriend(account, target, out error);
            if (!ok)
            {
                status = 400;
                return ErrorJson(error ?? "Request failed.");
            }
            if (add && !wasFriend)
            {
                string canonicalTarget = AccountServService.ListFriends(account)
                    .FirstOrDefault(f => string.Equals(f, target.Trim(),
                        StringComparison.OrdinalIgnoreCase));
                string canonicalAccount;
                if (!AccountServService.TryGetCanonicalAccountName(account, out canonicalAccount))
                    canonicalAccount = account;
                if (canonicalTarget != null)
                {
                    AddNotification(canonicalTarget, "friend", canonicalAccount,
                        canonicalAccount + " さんがあなたをフレンドに追加しました");
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["friends"] = AccountServService.ListFriends(account)
            });
        }

        internal static string HandleSocial(string path, JsonElement root, out int status)
        {
            switch (path)
            {
                case "/internal/accounts/search":
                    return HandleAccountSearch(root, out status);
                case "/internal/friends/list":
                    return HandleFriendList(root, out status);
                case "/internal/friends/add":
                    return HandleFriendChange(root, true, out status);
                case "/internal/friends/remove":
                    return HandleFriendChange(root, false, out status);
                case "/internal/friends/presence-targets":
                    return HandlePresenceTargets(root, out status);
                case "/internal/invites/create":
                    return HandleInviteCreate(root, out status);
                case "/internal/invites/list":
                    return HandleInviteList(root, out status);
                case "/internal/invites/revoke":
                    return HandleInviteRevoke(root, out status);
                case "/internal/invites/resolve":
                    return HandleInviteResolve(root, out status);
                case "/internal/notifications/list":
                    return HandleNotificationList(root, out status);
                case "/internal/notifications/read":
                    return HandleNotificationRead(root, out status);
                case "/internal/profile/get":
                    return HandleProfileGet(root, out status);
                case "/internal/profile/public":
                    return HandleProfilePublic(root, out status);
                case "/internal/profile/update":
                    return HandleProfileUpdate(root, out status);
                case "/internal/blocks/list":
                    return HandleBlockList(root, out status);
                case "/internal/blocks/add":
                    return HandleBlockChange(root, true, out status);
                case "/internal/blocks/remove":
                    return HandleBlockChange(root, false, out status);
                case "/internal/reports/create":
                    return HandleReportCreate(root, out status);
                case "/internal/reports/list":
                    return HandleReportList(root, out status);
                case "/internal/reports/resolve":
                    return HandleReportResolve(root, out status);
                case "/internal/roles/get":
                    return HandleRoleGet(root, out status);
                case "/internal/roles/list":
                    return HandleRoleList(root, out status);
                case "/internal/roles/set":
                    return HandleRoleSet(root, out status);
                case "/internal/audit/list":
                    return HandleAuditList(root, out status);
                case "/internal/suspensions/list":
                    return HandleSuspensionList(root, out status);
                case "/internal/suspensions/set":
                    return HandleSuspensionSet(root, out status);
                case "/internal/suspensions/remove":
                    return HandleSuspensionRemove(root, out status);
                case "/internal/library/list":
                    return HandleLibraryList(root, out status);
                case "/internal/library/hide":
                    return HandleLibraryHide(root, out status);
                case "/internal/library/republish":
                    return HandleLibraryRepublish(root, out status);
                case "/internal/library/delete":
                    return HandleLibraryDelete(root, out status);
                case "/internal/players/kick":
                    return HandlePlayerKick(root, out status);
                case "/internal/motd/get":
                    return HandleMotdGet(root, out status);
                case "/internal/motd/set":
                    return HandleMotdSet(root, out status);
                case "/internal/events/create":
                    return HandleEventCreate(root, out status);
                case "/internal/events/list":
                    return HandleEventList(root, out status);
                case "/internal/events/delete":
                    return HandleEventDelete(root, out status);
                case "/internal/events/rsvp":
                    return HandleEventRsvp(root, out status);
                default:
                    status = 404;
                    return ErrorJson("Not found.");
            }
        }

        private static string HandlePresenceTargets(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            var friends = new List<object>();
            foreach (FriendPresenceTarget target in
                     AccountServService.ListFriendPresenceTargets(account))
            {
                friends.Add(new Dictionary<string, object>
                {
                    ["account"] = target.Account,
                    ["uuid"] = target.Uuid
                });
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["friends"] = friends
            });
        }

        private static string HandleInviteCreate(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }

            string worldSlug = (GetString(root, "worldSlug") ?? string.Empty).Trim();
            string worldName = (GetString(root, "worldName") ?? string.Empty).Trim();
            string address = (GetString(root, "address") ?? string.Empty).Trim();
            if (!IsValidWorldSlug(worldSlug))
            {
                status = 400;
                return ErrorJson("worldSlug must be 1-64 characters of letters, digits, underscore, or hyphen, starting with a letter or digit.");
            }
            if (!IsValidWorldName(worldName))
            {
                status = 400;
                return ErrorJson("worldName must be 1-128 characters without control characters.");
            }
            if (!IsValidWorldAddress(address))
            {
                status = 400;
                return ErrorJson("address must be in host:port form with a port between 1 and 65535.");
            }

            double ttlHours;
            if (!TryGetInviteTtlHours(root, out ttlHours))
            {
                status = 400;
                return ErrorJson("ttlHours must be a number of hours.");
            }

            string targetAccount = null;
            JsonElement targetElement;
            if (root.TryGetProperty("targetAccount", out targetElement) &&
                targetElement.ValueKind != JsonValueKind.Null)
            {
                if (targetElement.ValueKind != JsonValueKind.String)
                {
                    status = 400;
                    return ErrorJson("targetAccount must be an account name.");
                }
                string requestedTarget = targetElement.GetString();
                if (!string.IsNullOrWhiteSpace(requestedTarget))
                {
                    requestedTarget = requestedTarget.Trim();
                    foreach (string friend in AccountServService.ListFriends(account))
                    {
                        if (string.Equals(friend, requestedTarget,
                                StringComparison.OrdinalIgnoreCase))
                            targetAccount = friend;
                    }
                    if (targetAccount == null)
                    {
                        status = 400;
                        return ErrorJson("targetAccount must be one of your friends.");
                    }
                    if (AccountServService.IsBlockedBetween(account, targetAccount))
                    {
                        status = 400;
                        return ErrorJson("targetAccount cannot be invited.");
                    }
                }
            }

            string fromAccount;
            if (!AccountServService.TryGetCanonicalAccountName(account, out fromAccount))
                fromAccount = account;

            string token = NewRandomToken(32);
            Invite invite;
            lock (Gate)
            {
                EnsureInvitesLoadedLocked();
                bool pruned = PruneInvitesLocked();
                int active = 0;
                foreach (Invite existing in Invites.Values)
                {
                    if (!existing.Revoked &&
                        string.Equals(existing.FromAccount, fromAccount,
                            StringComparison.OrdinalIgnoreCase))
                        active++;
                }
                if (active >= MaxActiveInvitesPerAccount)
                {
                    if (pruned) SaveInvitesLocked();
                    status = 429;
                    return ErrorJson("Too many active invites. Revoke an invite before creating another.");
                }

                string id = NewRandomToken(16);
                while (Invites.ContainsKey(id))
                    id = NewRandomToken(16);
                DateTime now = DateTime.UtcNow;
                DateTime expires = now.AddHours(ttlHours);
                invite = new Invite
                {
                    Id = id,
                    TokenHash = HashToken(token),
                    FromAccount = fromAccount,
                    TargetAccount = targetAccount,
                    WorldSlug = worldSlug,
                    WorldName = worldName,
                    Address = address,
                    CreatedUtc = now,
                    ExpiresUtc = new DateTime(
                        expires.Ticks - expires.Ticks % TimeSpan.TicksPerSecond,
                        DateTimeKind.Utc),
                    Revoked = false
                };
                Invites[invite.Id] = invite;
                if (!SaveInvitesLocked())
                {
                    Invites.Remove(invite.Id);
                    status = 500;
                    return ErrorJson("The invite could not be saved.");
                }
            }

            BNL.Log("[AccountServ] Web bridge: account '" + fromAccount +
                    "' created an invite for world '" + worldSlug + "'" +
                    (targetAccount == null ? "." : " to account '" + targetAccount + "'."));
            if (targetAccount != null)
            {
                AddNotification(targetAccount, "invite", fromAccount,
                    fromAccount + " さんが「" + worldName + "」へ招待しました");
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["id"] = invite.Id,
                ["token"] = token,
                ["expiresUtc"] = invite.ExpiresUtc,
                ["worldSlug"] = invite.WorldSlug,
                ["worldName"] = invite.WorldName,
                ["address"] = invite.Address,
                ["targetAccount"] = invite.TargetAccount
            });
        }

        private static string HandleInviteList(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }

            var mine = new List<object>();
            var incoming = new List<object>();
            lock (Gate)
            {
                EnsureInvitesLoadedLocked();
                if (PruneInvitesLocked())
                    SaveInvitesLocked();
                foreach (Invite invite in Invites.Values
                             .Where(i => !i.Revoked)
                             .OrderBy(i => i.CreatedUtc)
                             .ThenBy(i => i.Id, StringComparer.Ordinal))
                {
                    if (string.Equals(invite.FromAccount, account,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        mine.Add(new Dictionary<string, object>
                        {
                            ["id"] = invite.Id,
                            ["worldSlug"] = invite.WorldSlug,
                            ["worldName"] = invite.WorldName,
                            ["address"] = invite.Address,
                            ["targetAccount"] = invite.TargetAccount,
                            ["expiresUtc"] = invite.ExpiresUtc
                        });
                    }
                    if (invite.TargetAccount != null &&
                        string.Equals(invite.TargetAccount, account,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        incoming.Add(new Dictionary<string, object>
                        {
                            ["id"] = invite.Id,
                            ["fromAccount"] = invite.FromAccount,
                            ["worldSlug"] = invite.WorldSlug,
                            ["worldName"] = invite.WorldName,
                            ["address"] = invite.Address,
                            ["expiresUtc"] = invite.ExpiresUtc
                        });
                    }
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["mine"] = mine,
                ["incoming"] = incoming
            });
        }

        private static string HandleInviteRevoke(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string id = (GetString(root, "id") ?? string.Empty).Trim();
            if (id.Length == 0)
            {
                status = 400;
                return ErrorJson("id is required.");
            }

            lock (Gate)
            {
                EnsureInvitesLoadedLocked();
                bool pruned = PruneInvitesLocked();
                Invite invite;
                if (!Invites.TryGetValue(id, out invite) ||
                    !string.Equals(invite.FromAccount, account,
                        StringComparison.OrdinalIgnoreCase))
                {
                    if (pruned) SaveInvitesLocked();
                    status = 404;
                    return ErrorJson("Invite not found.");
                }
                if (!invite.Revoked)
                {
                    invite.Revoked = true;
                    if (!SaveInvitesLocked())
                    {
                        invite.Revoked = false;
                        status = 500;
                        return ErrorJson("The invite could not be saved.");
                    }
                }
                else if (pruned)
                {
                    SaveInvitesLocked();
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true
            });
        }

        private static string HandleInviteResolve(JsonElement root, out int status)
        {
            string token = GetString(root, "token");
            if (string.IsNullOrWhiteSpace(token))
            {
                status = 404;
                return ErrorJson("Invite not found.");
            }

            string tokenHash = HashToken(token);
            lock (Gate)
            {
                EnsureInvitesLoadedLocked();
                if (PruneInvitesLocked())
                    SaveInvitesLocked();
                foreach (Invite invite in Invites.Values)
                {
                    if (invite.Revoked ||
                        !string.Equals(invite.TokenHash, tokenHash,
                            StringComparison.Ordinal))
                        continue;
                    status = 200;
                    return JsonSerializer.Serialize(new Dictionary<string, object>
                    {
                        ["fromAccount"] = invite.FromAccount,
                        ["worldSlug"] = invite.WorldSlug,
                        ["worldName"] = invite.WorldName,
                        ["address"] = invite.Address,
                        ["targetAccount"] = invite.TargetAccount,
                        ["expiresUtc"] = invite.ExpiresUtc
                    });
                }
            }
            status = 404;
            return ErrorJson("Invite not found.");
        }

        private static string CanonicalAccount(string account)
        {
            string canonical;
            return AccountServService.TryGetCanonicalAccountName(account, out canonical)
                ? canonical
                : account;
        }

        private static void AddNotification(string account, string kind,
            string fromAccount, string text)
        {
            if (string.IsNullOrWhiteSpace(account) || string.IsNullOrWhiteSpace(kind))
                return;
            lock (Gate)
            {
                EnsureNotificationsLoadedLocked();
                string id = NewRandomToken(16);
                while (Notifications.Any(n => n.Id == id))
                    id = NewRandomToken(16);
                Notifications.Add(new Notification
                {
                    Id = id,
                    Account = account,
                    Kind = kind,
                    FromAccount = fromAccount ?? string.Empty,
                    Text = text ?? string.Empty,
                    CreatedUtc = DateTime.UtcNow,
                    Read = false
                });
                while (Notifications.Count(n => string.Equals(n.Account, account,
                           StringComparison.OrdinalIgnoreCase)) >
                       MaxNotificationsPerAccount)
                {
                    Notifications.Remove(Notifications.First(n =>
                        string.Equals(n.Account, account,
                            StringComparison.OrdinalIgnoreCase)));
                }
                SaveNotificationsLocked();
            }
        }

        internal static void RecordApprovalNotification(string path, JsonElement root,
            int status)
        {
            if (status != 200)
                return;
            string text;
            if (path == "/internal/equiv/approve")
                text = "同等証明の承認が完了しました";
            else if (path == "/internal/oidc/link/approve")
                text = "Authentikとの対応付けが完了しました";
            else
                return;
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
                return;
            string canonical = CanonicalAccount(account);
            AddNotification(canonical, "approval", canonical, text);
        }

        private static string HandleNotificationList(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            var notifications = new List<object>();
            int unread = 0;
            lock (Gate)
            {
                EnsureNotificationsLoadedLocked();
                for (int i = Notifications.Count - 1; i >= 0; i--)
                {
                    Notification notification = Notifications[i];
                    if (!string.Equals(notification.Account, account,
                            StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!notification.Read)
                        unread++;
                    if (notifications.Count < 50)
                    {
                        notifications.Add(new Dictionary<string, object>
                        {
                            ["id"] = notification.Id,
                            ["account"] = notification.Account,
                            ["kind"] = notification.Kind,
                            ["fromAccount"] = notification.FromAccount,
                            ["text"] = notification.Text,
                            ["createdUtc"] = notification.CreatedUtc,
                            ["read"] = notification.Read
                        });
                    }
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["notifications"] = notifications,
                ["unread"] = unread
            });
        }

        private static string HandleNotificationRead(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string id = null;
            JsonElement idElement;
            if (root.TryGetProperty("id", out idElement) &&
                idElement.ValueKind != JsonValueKind.Null)
            {
                if (idElement.ValueKind != JsonValueKind.String ||
                    string.IsNullOrWhiteSpace(idElement.GetString()))
                {
                    status = 400;
                    return ErrorJson("id must be a notification id.");
                }
                id = idElement.GetString().Trim();
            }
            lock (Gate)
            {
                EnsureNotificationsLoadedLocked();
                var changed = new List<Notification>();
                bool found = id == null;
                foreach (Notification notification in Notifications)
                {
                    if (!string.Equals(notification.Account, account,
                            StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (id != null && notification.Id != id)
                        continue;
                    found = true;
                    if (!notification.Read)
                    {
                        notification.Read = true;
                        changed.Add(notification);
                    }
                }
                if (!found)
                {
                    status = 404;
                    return ErrorJson("Notification not found.");
                }
                if (changed.Count > 0 && !SaveNotificationsLocked())
                {
                    foreach (Notification notification in changed)
                        notification.Read = false;
                    status = 500;
                    return ErrorJson("The notifications could not be saved.");
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true
            });
        }

        private static Dictionary<string, object> ProfilePayload(AccountProfile profile)
        {
            return new Dictionary<string, object>
            {
                ["account"] = profile.Account,
                ["displayName"] = profile.DisplayName,
                ["bio"] = profile.Bio,
                ["avatarName"] = profile.AvatarName,
                ["visibility"] = profile.Visibility
            };
        }

        private static string HandleProfileGet(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string target = account;
            JsonElement accountElement;
            if (root.TryGetProperty("account", out accountElement) &&
                accountElement.ValueKind != JsonValueKind.Null)
            {
                if (accountElement.ValueKind != JsonValueKind.String)
                {
                    status = 400;
                    return ErrorJson("account must be an account name.");
                }
                if (!string.IsNullOrWhiteSpace(accountElement.GetString()))
                    target = accountElement.GetString().Trim();
            }
            string viewer = CanonicalAccount(account);
            string canonicalTarget;
            if (!AccountServService.TryGetCanonicalAccountName(target, out canonicalTarget))
            {
                status = 403;
                return ErrorJson("This profile is not visible.");
            }
            AccountProfile profile;
            if (!AccountServService.TryGetProfile(canonicalTarget, out profile))
            {
                status = 403;
                return ErrorJson("This profile is not visible.");
            }
            bool isSelf = string.Equals(viewer, canonicalTarget,
                StringComparison.OrdinalIgnoreCase);
            bool isFriend = AccountServService.ListFriends(viewer).Any(f =>
                    string.Equals(f, canonicalTarget, StringComparison.OrdinalIgnoreCase)) ||
                AccountServService.ListFriends(canonicalTarget).Any(f =>
                    string.Equals(f, viewer, StringComparison.OrdinalIgnoreCase));
            bool visible = isSelf || profile.Visibility == "public" ||
                (profile.Visibility == "friends" && isFriend);
            if (!visible || (!isSelf && AccountServService.IsBlockedBetween(viewer, canonicalTarget)))
            {
                status = 403;
                return ErrorJson("This profile is not visible.");
            }
            status = 200;
            return JsonSerializer.Serialize(ProfilePayload(profile));
        }

        private static string HandleProfilePublic(JsonElement root, out int status)
        {
            string target = GetString(root, "account");
            string canonicalTarget;
            if (string.IsNullOrWhiteSpace(target) ||
                !AccountServService.TryGetCanonicalAccountName(target.Trim(), out canonicalTarget))
            {
                status = 404;
                return ErrorJson("This profile is not visible.");
            }
            AccountProfile profile;
            if (!AccountServService.TryGetProfile(canonicalTarget, out profile))
            {
                status = 404;
                return ErrorJson("This profile is not visible.");
            }
            string viewer = null;
            string sessionAccount;
            if (TryGetSessionAccount(GetString(root, "sessionToken"), out sessionAccount))
                viewer = CanonicalAccount(sessionAccount);
            bool loggedIn = viewer != null;
            bool isSelf = loggedIn && string.Equals(viewer, canonicalTarget,
                StringComparison.OrdinalIgnoreCase);
            bool isFriend = loggedIn && (AccountServService.ListFriends(viewer).Any(f =>
                    string.Equals(f, canonicalTarget, StringComparison.OrdinalIgnoreCase)) ||
                AccountServService.ListFriends(canonicalTarget).Any(f =>
                    string.Equals(f, viewer, StringComparison.OrdinalIgnoreCase)));
            bool visible = isSelf || profile.Visibility == "public" ||
                (profile.Visibility == "friends" && isFriend);
            if (!visible || (loggedIn && !isSelf &&
                AccountServService.IsBlockedBetween(viewer, canonicalTarget)))
            {
                status = 404;
                return ErrorJson("This profile is not visible.");
            }
            Dictionary<string, object> payload = ProfilePayload(profile);
            payload["loggedIn"] = loggedIn;
            payload["isSelf"] = isSelf;
            payload["isFriend"] = isFriend;
            status = 200;
            return JsonSerializer.Serialize(payload);
        }

        private static bool TryGetOptionalText(JsonElement root, string name,
            string current, out string value)
        {
            value = current;
            JsonElement element;
            if (!root.TryGetProperty(name, out element))
                return true;
            if (element.ValueKind == JsonValueKind.Null)
            {
                value = string.Empty;
                return true;
            }
            if (element.ValueKind != JsonValueKind.String)
                return false;
            value = element.GetString();
            return true;
        }

        private static string HandleProfileUpdate(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            AccountProfile current;
            if (!AccountServService.TryGetProfile(account, out current))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string displayName;
            string bio;
            string avatarName;
            string visibility;
            if (!TryGetOptionalText(root, "displayName", current.DisplayName, out displayName) ||
                !TryGetOptionalText(root, "bio", current.Bio, out bio) ||
                !TryGetOptionalText(root, "avatarName", current.AvatarName, out avatarName) ||
                !TryGetOptionalText(root, "visibility", current.Visibility, out visibility))
            {
                status = 400;
                return ErrorJson("displayName, bio, avatarName and visibility must be text.");
            }
            string normalizedVisibility =
                AccountServService.NormalizeProfileVisibility(visibility);
            if (!string.Equals(normalizedVisibility, (visibility ?? string.Empty).Trim(),
                    StringComparison.OrdinalIgnoreCase) &&
                !string.Equals((visibility ?? string.Empty).Trim(), "friends",
                    StringComparison.OrdinalIgnoreCase))
            {
                status = 400;
                return ErrorJson("visibility must be public, friends or private.");
            }
            string error;
            if (!AccountServService.UpdateProfile(account, displayName, bio,
                    avatarName, normalizedVisibility, out error))
            {
                status = 400;
                return ErrorJson(error ?? "Request failed.");
            }
            AccountProfile profile;
            AccountServService.TryGetProfile(account, out profile);
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["profile"] = ProfilePayload(profile)
            });
        }

        private static string HandleBlockList(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["blocks"] = AccountServService.ListBlocks(account)
            });
        }

        private static string HandleBlockChange(JsonElement root, bool add, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string error;
            bool ok = add
                ? AccountServService.AddBlock(account, GetString(root, "account"), out error)
                : AccountServService.RemoveBlock(account, GetString(root, "account"), out error);
            if (!ok)
            {
                status = 400;
                return ErrorJson(error ?? "Request failed.");
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["blocks"] = AccountServService.ListBlocks(account)
            });
        }

        private static string HandleReportCreate(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string reporter = CanonicalAccount(account);
            string targetInput = (GetString(root, "account") ?? string.Empty).Trim();
            string target;
            if (!AccountServService.TryGetCanonicalAccountName(targetInput, out target))
            {
                status = 400;
                return ErrorJson("Account not found.");
            }
            if (string.Equals(reporter, target, StringComparison.OrdinalIgnoreCase))
            {
                status = 400;
                return ErrorJson("You cannot report yourself.");
            }
            string reason = (GetString(root, "reason") ?? string.Empty).Trim();
            if (reason.Length == 0 || !IsValidText(reason, 500, true))
            {
                status = 400;
                return ErrorJson("reason must be 1-500 characters without control characters.");
            }
            lock (Gate)
            {
                EnsureReportsLoadedLocked();
                DateTime cutoff = DateTime.UtcNow.AddDays(-1);
                int recent = Reports.Count(r =>
                    string.Equals(r.ReporterAccount, reporter,
                        StringComparison.OrdinalIgnoreCase) &&
                    r.CreatedUtc > cutoff);
                if (recent >= MaxReportsPerDay)
                {
                    status = 429;
                    return ErrorJson("Too many reports. Try again later.");
                }
                string id = NewRandomToken(16);
                while (Reports.Any(r => r.Id == id))
                    id = NewRandomToken(16);
                var report = new Report
                {
                    Id = id,
                    ReporterAccount = reporter,
                    TargetAccount = target,
                    Reason = reason,
                    CreatedUtc = DateTime.UtcNow
                };
                Reports.Add(report);
                if (!SaveReportsLocked())
                {
                    Reports.Remove(report);
                    status = 500;
                    return ErrorJson("The report could not be saved.");
                }
            }
            BNL.Log("[AccountServ] Web bridge: account '" + reporter +
                    "' reported account '" + target + "'.");
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true
            });
        }

        private static bool TryGetActor(JsonElement root, out string actor)
        {
            string input = (GetString(root, "actor") ?? string.Empty).Trim();
            return AccountServService.TryGetCanonicalAccountName(input,
                out actor);
        }

        private static bool TryGetReason(JsonElement root, out string reason)
        {
            reason = (GetString(root, "reason") ?? string.Empty).Trim();
            return reason.Length > 0 && IsValidText(reason, 500, true);
        }

        private static bool TryGetScope(JsonElement root, out string scope)
        {
            scope = (GetString(root, "scope") ?? string.Empty).Trim();
            return scope == AccountServPermissions.GlobalScope ||
                IsValidWorldSlug(scope);
        }

        private static Dictionary<string, object> ReportPayload(Report report)
        {
            return new Dictionary<string, object>
            {
                ["id"] = report.Id,
                ["reporterAccount"] = report.ReporterAccount,
                ["targetAccount"] = report.TargetAccount,
                ["reason"] = report.Reason,
                ["createdUtc"] = report.CreatedUtc,
                ["status"] = report.ResolvedUtc.HasValue
                    ? "resolved" : "open",
                ["resolvedUtc"] = report.ResolvedUtc,
                ["resolvedBy"] = report.ResolvedBy ?? string.Empty,
                ["resolutionReason"] = report.ResolutionReason ?? string.Empty
            };
        }

        private static string HandleReportList(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor) ||
                AccountServPermissions.GlobalLevel(actor) <
                    AccountServPermissions.ModeratorLevel)
            {
                status = 403;
                return ErrorJson("Only a server-wide moderator or administrator can read reports.");
            }
            var reports = new List<object>();
            lock (Gate)
            {
                EnsureReportsLoadedLocked();
                foreach (Report report in Reports
                    .OrderByDescending(r => r.CreatedUtc)
                    .Take(500))
                    reports.Add(ReportPayload(report));
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["reports"] = reports
            });
        }

        private static string HandleReportResolve(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor) ||
                AccountServPermissions.GlobalLevel(actor) <
                    AccountServPermissions.ModeratorLevel)
            {
                status = 403;
                return ErrorJson("Only a server-wide moderator or administrator can resolve reports.");
            }
            string reason;
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                return ErrorJson("reason is required (1-500 characters without control characters).");
            }
            string id = (GetString(root, "id") ?? string.Empty).Trim();
            if (id.Length == 0)
            {
                status = 400;
                return ErrorJson("id is required.");
            }
            bool alreadyResolved = false;
            string targetAccount = null;
            lock (Gate)
            {
                EnsureReportsLoadedLocked();
                Report report = Reports.FirstOrDefault(r => r.Id == id);
                if (report == null)
                {
                    status = 404;
                    return ErrorJson("Report not found.");
                }
                targetAccount = report.TargetAccount;
                if (report.ResolvedUtc.HasValue)
                {
                    alreadyResolved = true;
                }
                else
                {
                    report.ResolvedUtc = DateTime.UtcNow;
                    report.ResolvedBy = actor;
                    report.ResolutionReason = reason;
                    if (!SaveReportsLocked())
                    {
                        report.ResolvedUtc = null;
                        report.ResolvedBy = null;
                        report.ResolutionReason = null;
                        status = 500;
                        return ErrorJson("The report could not be saved.");
                    }
                }
            }
            if (!alreadyResolved)
            {
                AccountServPermissions.AppendAudit(actor, "report.resolve",
                    targetAccount, AccountServPermissions.GlobalScope,
                    reason, "report " + id);
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["id"] = id,
                ["status"] = "resolved",
                ["alreadyResolved"] = alreadyResolved
            });
        }

        private static string HandleRoleGet(JsonElement root, out int status)
        {
            string input = (GetString(root, "account") ?? string.Empty).Trim();
            string account;
            if (!AccountServService.TryGetCanonicalAccountName(input,
                    out account))
            {
                status = 404;
                return ErrorJson("Account not found.");
            }
            string globalRole;
            Dictionary<string, string> worlds;
            AccountServPermissions.GetRoles(account, out globalRole,
                out worlds);
            var worldPayload = new Dictionary<string, object>();
            foreach (KeyValuePair<string, string> entry in worlds)
                worldPayload[entry.Key] = entry.Value;
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["account"] = account,
                ["global"] = globalRole,
                ["worlds"] = worldPayload
            });
        }

        private static string HandleRoleList(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor) ||
                !AccountServPermissions.HasAnyModeratorRole(actor))
            {
                status = 403;
                return ErrorJson("Only moderators and administrators can list roles.");
            }
            var roles = new List<object>();
            foreach (AccountServPermissions.RoleEntry entry in
                AccountServPermissions.ListRoles())
            {
                roles.Add(new Dictionary<string, object>
                {
                    ["account"] = entry.Account,
                    ["scope"] = entry.Scope,
                    ["role"] = entry.Role,
                    ["source"] = entry.Source,
                    ["updatedBy"] = entry.UpdatedBy ?? string.Empty,
                    ["reason"] = entry.Reason ?? string.Empty,
                    ["updatedUtc"] = entry.UpdatedUtc
                });
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["roles"] = roles
            });
        }

        private static string HandleRoleSet(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            string targetInput =
                (GetString(root, "target") ?? string.Empty).Trim();
            string target;
            if (!AccountServService.TryGetCanonicalAccountName(targetInput,
                    out target))
            {
                status = 404;
                return ErrorJson("Account not found.");
            }
            string scope;
            if (!TryGetScope(root, out scope))
            {
                status = 400;
                return ErrorJson("scope must be \"*\" or a world slug.");
            }
            string role = (GetString(root, "role") ?? string.Empty).Trim()
                .ToLowerInvariant();
            int roleLevel;
            if (!AccountServPermissions.TryParseRole(role, out roleLevel))
            {
                status = 400;
                return ErrorJson("role must be admin, moderator or member.");
            }
            string reason;
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                return ErrorJson("reason is required (1-500 characters without control characters).");
            }
            string error;
            bool changed;
            if (!AccountServPermissions.TrySetRole(actor, target, scope,
                    role, reason, out status, out error, out changed))
                return ErrorJson(error ?? "Request failed.");
            if (changed)
            {
                string scopeText = scope == AccountServPermissions.GlobalScope
                    ? "サーバー全体" : "ワールド「" + scope + "」";
                string roleText = role == "moderator"
                    ? "モデレーター"
                    : role == "admin" ? "管理者" : "一般";
                AddNotification(target, "role", actor,
                    scopeText + "のロールが" + roleText +
                    "になりました。理由: " + reason);
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["account"] = target,
                ["scope"] = scope,
                ["role"] = role,
                ["changed"] = changed
            });
        }

        private static string HandleAuditList(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            List<AccountServPermissions.AuditEntry> entries;
            string error;
            if (!AccountServPermissions.TryListAudit(actor, out entries,
                    out status, out error))
                return ErrorJson(error ?? "Request failed.");
            var payload = new List<object>();
            foreach (AccountServPermissions.AuditEntry entry in entries)
            {
                payload.Add(new Dictionary<string, object>
                {
                    ["id"] = entry.Id,
                    ["createdUtc"] = entry.CreatedUtc,
                    ["actor"] = entry.Actor,
                    ["action"] = entry.Action,
                    ["target"] = entry.Target,
                    ["scope"] = entry.Scope,
                    ["reason"] = entry.Reason,
                    ["detail"] = entry.Detail
                });
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["entries"] = payload
            });
        }

        private static Dictionary<string, object> SuspensionPayload(
            AccountServPermissions.SuspensionEntry entry)
        {
            return new Dictionary<string, object>
            {
                ["account"] = entry.Account,
                ["scope"] = entry.Scope,
                ["createdUtc"] = entry.CreatedUtc,
                ["expiresUtc"] = entry.ExpiresUtc,
                ["createdBy"] = entry.CreatedBy,
                ["reason"] = entry.Reason
            };
        }

        private static string HandleSuspensionList(JsonElement root,
            out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor) ||
                !AccountServPermissions.HasAnyModeratorRole(actor))
            {
                status = 403;
                return ErrorJson("Only moderators and administrators can list suspensions.");
            }
            var suspensions = new List<object>();
            foreach (AccountServPermissions.SuspensionEntry entry in
                AccountServPermissions.ListSuspensions(actor))
                suspensions.Add(SuspensionPayload(entry));
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["suspensions"] = suspensions
            });
        }

        private static bool TryGetSuspensionTarget(JsonElement root,
            out string actor, out string target, out string scope,
            out string reason, out int status, out string error)
        {
            actor = null;
            target = null;
            scope = null;
            reason = null;
            status = 200;
            error = null;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                error = "Actor account not found.";
                return false;
            }
            string targetInput =
                (GetString(root, "target") ?? string.Empty).Trim();
            if (!AccountServService.TryGetCanonicalAccountName(targetInput,
                    out target))
            {
                status = 404;
                error = "Account not found.";
                return false;
            }
            if (!TryGetScope(root, out scope))
            {
                status = 400;
                error = "scope must be \"*\" or a world slug.";
                return false;
            }
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                error = "reason is required (1-500 characters without control characters).";
                return false;
            }
            return true;
        }

        private static string HandleSuspensionSet(JsonElement root,
            out int status)
        {
            string actor;
            string target;
            string scope;
            string reason;
            string error;
            if (!TryGetSuspensionTarget(root, out actor, out target,
                    out scope, out reason, out status, out error))
                return ErrorJson(error);
            JsonElement hoursElement;
            int hours;
            if (!root.TryGetProperty("hours", out hoursElement) ||
                hoursElement.ValueKind != JsonValueKind.Number ||
                !hoursElement.TryGetInt32(out hours))
            {
                status = 400;
                return ErrorJson("hours is required (0 means no expiry).");
            }
            AccountServPermissions.SuspensionEntry suspension;
            if (!AccountServPermissions.TrySetSuspension(actor, target,
                    scope, hours, reason, out status, out error,
                    out suspension))
                return ErrorJson(error ?? "Request failed.");
            string scopeText = scope == AccountServPermissions.GlobalScope
                ? "サーバー全体" : "ワールド「" + scope + "」";
            string expiryText = suspension.ExpiresUtc.HasValue
                ? suspension.ExpiresUtc.Value.ToString(
                    "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) +
                  " UTCまで"
                : "無期限";
            AddNotification(target, "suspension", actor,
                scopeText + "の利用が停止されました（" + expiryText +
                "）。理由: " + reason);
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["suspension"] = SuspensionPayload(suspension)
            });
        }

        private static string HandleSuspensionRemove(JsonElement root,
            out int status)
        {
            string actor;
            string target;
            string scope;
            string reason;
            string error;
            if (!TryGetSuspensionTarget(root, out actor, out target,
                    out scope, out reason, out status, out error))
                return ErrorJson(error);
            if (!AccountServPermissions.TryRemoveSuspension(actor, target,
                    scope, reason, out status, out error))
                return ErrorJson(error ?? "Request failed.");
            string scopeText = scope == AccountServPermissions.GlobalScope
                ? "サーバー全体" : "ワールド「" + scope + "」";
            AddNotification(target, "suspension", actor,
                scopeText + "の利用停止が解除されました。理由: " + reason);
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["account"] = target,
                ["scope"] = scope
            });
        }

        private static Dictionary<string, object> LibraryItemPayload(
            AccountServLibrary.Item item)
        {
            return new Dictionary<string, object>
            {
                ["id"] = item.Id,
                ["name"] = item.Name,
                ["mode"] = item.Mode,
                ["kind"] = item.Kind,
                ["url"] = item.Url,
                ["ownerAccount"] = item.OwnerAccount,
                ["hidden"] = item.Hidden,
                ["hiddenBy"] = item.HiddenBy ?? string.Empty,
                ["hiddenUtc"] = item.HiddenUtc,
                ["createdUtc"] = item.CreatedUtc,
                ["canHide"] = item.CanHide,
                ["canRepublish"] = item.CanRepublish,
                ["canDelete"] = item.CanDelete
            };
        }

        private static string HandleLibraryList(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            var items = new List<object>();
            foreach (AccountServLibrary.Item item in
                AccountServLibrary.ListItems(actor))
                items.Add(LibraryItemPayload(item));
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["items"] = items
            });
        }

        private static string HandleLibraryHide(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            string reason;
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                return ErrorJson("reason is required (1-500 characters without control characters).");
            }
            string id = (GetString(root, "id") ?? string.Empty).Trim();
            string error;
            AccountServLibrary.Item item;
            bool alreadyHidden;
            if (!AccountServLibrary.TryHide(actor, id, reason, out status,
                    out error, out item, out alreadyHidden))
                return ErrorJson(error ?? "Request failed.");
            if (!alreadyHidden && !string.IsNullOrEmpty(item.OwnerAccount) &&
                !string.Equals(item.OwnerAccount, actor,
                    StringComparison.OrdinalIgnoreCase))
            {
                AddNotification(item.OwnerAccount, "library", actor,
                    "ライブラリ項目「" + item.Name +
                    "」が非公開になりました。理由: " + reason);
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["alreadyHidden"] = alreadyHidden,
                ["item"] = LibraryItemPayload(item)
            });
        }

        private static bool HasLevel(string actor, int level)
        {
            if (AccountServPermissions.GlobalLevel(actor) >= level)
                return true;
            string slug = AccountServPermissions.WorldSlug;
            return !string.IsNullOrEmpty(slug) &&
                AccountServPermissions.EffectiveLevel(actor, slug) >= level;
        }

        private static string HandleLibraryRepublish(JsonElement root,
            out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            string reason;
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                return ErrorJson("reason is required (1-500 characters without control characters).");
            }
            string id = (GetString(root, "id") ?? string.Empty).Trim();
            string error;
            AccountServLibrary.Item item;
            bool alreadyPublished;
            if (!AccountServLibrary.TryRepublish(actor, id, reason,
                    out status, out error, out item, out alreadyPublished))
                return ErrorJson(error ?? "Request failed.");
            if (!alreadyPublished && !string.IsNullOrEmpty(item.OwnerAccount) &&
                !string.Equals(item.OwnerAccount, actor,
                    StringComparison.OrdinalIgnoreCase))
            {
                AddNotification(item.OwnerAccount, "library", actor,
                    "ライブラリ項目「" + item.Name +
                    "」が再公開されました。理由: " + reason);
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["alreadyPublished"] = alreadyPublished,
                ["item"] = LibraryItemPayload(item)
            });
        }

        private static string HandleLibraryDelete(JsonElement root,
            out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            string reason;
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                return ErrorJson("reason is required (1-500 characters without control characters).");
            }
            string id = (GetString(root, "id") ?? string.Empty).Trim();
            string error;
            AccountServLibrary.Item item;
            if (!AccountServLibrary.TryDelete(actor, id, reason, out status,
                    out error, out item))
                return ErrorJson(error ?? "Request failed.");
            if (!string.IsNullOrEmpty(item.OwnerAccount) &&
                !string.Equals(item.OwnerAccount, actor,
                    StringComparison.OrdinalIgnoreCase))
            {
                AddNotification(item.OwnerAccount, "library", actor,
                    "ライブラリ項目「" + item.Name +
                    "」が削除されました。理由: " + reason);
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["item"] = LibraryItemPayload(item)
            });
        }

        private static string HandlePlayerKick(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            string reason;
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                return ErrorJson("reason is required (1-500 characters without control characters).");
            }
            string uuid = (GetString(root, "uuid") ?? string.Empty).Trim();
            if (uuid.Length == 0)
            {
                status = 400;
                return ErrorJson("uuid is required.");
            }
            if (!HasLevel(actor, AccountServPermissions.ModeratorLevel))
            {
                status = 403;
                return ErrorJson("Only a moderator or administrator can kick a player.");
            }
            string ownerUuid;
            if (AccountServService.TryGetAccountOwnerUuid(actor, out ownerUuid) &&
                string.Equals(ownerUuid, uuid,
                    StringComparison.OrdinalIgnoreCase))
            {
                status = 403;
                return ErrorJson("You cannot kick yourself.");
            }
            string result = global::BasisNetworkServer.Security
                .BasisPlayerModeration.Kick(uuid, reason) ?? string.Empty;
            if (result.IndexOf("protected",
                    StringComparison.OrdinalIgnoreCase) >= 0)
            {
                status = 403;
                return ErrorJson(result);
            }
            if (result.IndexOf("kicked",
                    StringComparison.OrdinalIgnoreCase) < 0)
            {
                status = 404;
                return ErrorJson(result.Length > 0
                    ? result
                    : "Player not found.");
            }
            string scope = AccountServPermissions.WorldSlug ??
                AccountServPermissions.GlobalScope;
            AccountServPermissions.AppendAudit(actor, "player.kick", uuid,
                scope, reason, string.Empty);
            BNL.Log("[AccountServ] Web bridge: account '" + actor +
                    "' kicked player " + uuid + ".");
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["uuid"] = uuid
            });
        }

        private static string HandleMotdGet(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            if (!HasLevel(actor, AccountServPermissions.ModeratorLevel))
            {
                status = 403;
                return ErrorJson("Only a moderator or administrator can read the MOTD.");
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["motd"] = NetworkServer.Configuration?.ServerMotd ??
                    string.Empty
            });
        }

        private static string HandleMotdSet(JsonElement root, out int status)
        {
            string actor;
            if (!TryGetActor(root, out actor))
            {
                status = 403;
                return ErrorJson("Actor account not found.");
            }
            string reason;
            if (!TryGetReason(root, out reason))
            {
                status = 400;
                return ErrorJson("reason is required (1-500 characters without control characters).");
            }
            string motd = GetString(root, "motd");
            if (motd == null || motd.Length > 256 ||
                motd.Any(c => char.IsControl(c) && c != '\n' && c != '\r'))
            {
                status = 400;
                return ErrorJson("motd must be 256 characters or fewer without control characters other than line breaks.");
            }
            if (!HasLevel(actor, AccountServPermissions.AdminLevel))
            {
                status = 403;
                return ErrorJson("Only an administrator can change the MOTD.");
            }
            Configuration configuration = NetworkServer.Configuration;
            if (configuration == null)
            {
                status = 500;
                return ErrorJson("Server configuration is not available.");
            }
            string previous = configuration.ServerMotd;
            configuration.ServerMotd = motd;
            try
            {
                configuration.SaveToXml(Configuration.GetDefaultPath());
            }
            catch (Exception ex)
            {
                configuration.ServerMotd = previous;
                status = 500;
                return ErrorJson("The MOTD could not be saved: " + ex.Message);
            }
            string scope = AccountServPermissions.WorldSlug ??
                AccountServPermissions.GlobalScope;
            AccountServPermissions.AppendAudit(actor, "server.motd", scope,
                scope, reason, motd);
            BNL.Log("[AccountServ] Web bridge: account '" + actor +
                    "' changed the MOTD.");
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["motd"] = motd
            });
        }

        private static Dictionary<string, object> EventPayload(WorldEvent worldEvent)
        {
            return new Dictionary<string, object>
            {
                ["id"] = worldEvent.Id,
                ["creatorAccount"] = worldEvent.CreatorAccount,
                ["title"] = worldEvent.Title,
                ["description"] = worldEvent.Description,
                ["worldSlug"] = worldEvent.WorldSlug,
                ["worldName"] = worldEvent.WorldName,
                ["address"] = worldEvent.Address,
                ["startsUtc"] = worldEvent.StartsUtc,
                ["createdUtc"] = worldEvent.CreatedUtc,
                ["participants"] = new List<string>(worldEvent.Participants)
            };
        }

        private static bool TryGetEventStartsUtc(JsonElement root, out DateTime startsUtc)
        {
            startsUtc = default(DateTime);
            string text = GetString(root, "startsUtc");
            DateTimeOffset parsed;
            if (string.IsNullOrWhiteSpace(text) ||
                !DateTimeOffset.TryParse(text.Trim(), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out parsed))
                return false;
            DateTime utc = parsed.UtcDateTime;
            DateTime now = DateTime.UtcNow;
            if (utc <= now || utc > now.AddDays(90))
                return false;
            startsUtc = new DateTime(
                utc.Ticks - utc.Ticks % TimeSpan.TicksPerSecond,
                DateTimeKind.Utc);
            return true;
        }

        private static string HandleEventCreate(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string creator = CanonicalAccount(account);
            string title = (GetString(root, "title") ?? string.Empty).Trim();
            if (title.Length == 0 || !IsValidText(title, 128, false))
            {
                status = 400;
                return ErrorJson("title must be 1-128 characters without control characters.");
            }
            string description;
            if (!TryGetOptionalText(root, "description", string.Empty, out description))
            {
                status = 400;
                return ErrorJson("description must be text.");
            }
            description = description.Trim();
            if (!IsValidText(description, 1000, true))
            {
                status = 400;
                return ErrorJson("description must be at most 1000 characters without control characters.");
            }
            string worldSlug = (GetString(root, "worldSlug") ?? string.Empty).Trim();
            string worldName = (GetString(root, "worldName") ?? string.Empty).Trim();
            string address = (GetString(root, "address") ?? string.Empty).Trim();
            if (!IsValidWorldSlug(worldSlug))
            {
                status = 400;
                return ErrorJson("worldSlug must be 1-64 characters of letters, digits, underscore, or hyphen, starting with a letter or digit.");
            }
            if (!IsValidWorldName(worldName))
            {
                status = 400;
                return ErrorJson("worldName must be 1-128 characters without control characters.");
            }
            if (!IsValidWorldAddress(address))
            {
                status = 400;
                return ErrorJson("address must be in host:port form with a port between 1 and 65535.");
            }
            DateTime startsUtc;
            if (!TryGetEventStartsUtc(root, out startsUtc))
            {
                status = 400;
                return ErrorJson("startsUtc must be a future time within 90 days.");
            }
            WorldEvent worldEvent;
            lock (Gate)
            {
                EnsureEventsLoadedLocked();
                bool pruned = PruneEventsLocked();
                DateTime now = DateTime.UtcNow;
                int upcoming = Events.Values.Count(e =>
                    string.Equals(e.CreatorAccount, creator,
                        StringComparison.OrdinalIgnoreCase) &&
                    e.StartsUtc > now);
                if (upcoming >= MaxUpcomingEventsPerAccount)
                {
                    if (pruned) SaveEventsLocked();
                    status = 429;
                    return ErrorJson("Too many upcoming events. Delete an event before creating another.");
                }
                string id = NewRandomToken(16);
                while (Events.ContainsKey(id))
                    id = NewRandomToken(16);
                worldEvent = new WorldEvent
                {
                    Id = id,
                    CreatorAccount = creator,
                    Title = title,
                    Description = description,
                    WorldSlug = worldSlug,
                    WorldName = worldName,
                    Address = address,
                    StartsUtc = startsUtc,
                    CreatedUtc = now,
                    Participants = new List<string> { creator }
                };
                Events[worldEvent.Id] = worldEvent;
                if (!SaveEventsLocked())
                {
                    Events.Remove(worldEvent.Id);
                    status = 500;
                    return ErrorJson("The event could not be saved.");
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["event"] = EventPayload(worldEvent)
            });
        }

        private static string HandleEventList(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            var events = new List<object>();
            lock (Gate)
            {
                EnsureEventsLoadedLocked();
                if (PruneEventsLocked())
                    SaveEventsLocked();
                DateTime now = DateTime.UtcNow;
                foreach (WorldEvent worldEvent in Events.Values
                             .Where(e => e.StartsUtc > now)
                             .OrderBy(e => e.StartsUtc)
                             .ThenBy(e => e.CreatedUtc)
                             .ThenBy(e => e.Id, StringComparer.Ordinal))
                {
                    events.Add(EventPayload(worldEvent));
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["events"] = events
            });
        }

        private static string HandleEventDelete(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string id = (GetString(root, "id") ?? string.Empty).Trim();
            if (id.Length == 0)
            {
                status = 400;
                return ErrorJson("id is required.");
            }
            lock (Gate)
            {
                EnsureEventsLoadedLocked();
                bool pruned = PruneEventsLocked();
                WorldEvent worldEvent;
                if (!Events.TryGetValue(id, out worldEvent) ||
                    !string.Equals(worldEvent.CreatorAccount, account,
                        StringComparison.OrdinalIgnoreCase))
                {
                    if (pruned) SaveEventsLocked();
                    status = 404;
                    return ErrorJson("Event not found.");
                }
                Events.Remove(id);
                if (!SaveEventsLocked())
                {
                    Events[id] = worldEvent;
                    status = 500;
                    return ErrorJson("The event could not be saved.");
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true
            });
        }

        private static string HandleEventRsvp(JsonElement root, out int status)
        {
            string account;
            if (!TryGetSessionAccount(GetString(root, "sessionToken"), out account))
            {
                status = 401;
                return ErrorJson("Invalid or expired session.");
            }
            string id = (GetString(root, "id") ?? string.Empty).Trim();
            if (id.Length == 0)
            {
                status = 400;
                return ErrorJson("id is required.");
            }
            JsonElement joinElement;
            if (!root.TryGetProperty("join", out joinElement) ||
                (joinElement.ValueKind != JsonValueKind.True &&
                 joinElement.ValueKind != JsonValueKind.False))
            {
                status = 400;
                return ErrorJson("join must be true or false.");
            }
            bool join = joinElement.GetBoolean();
            string participant = CanonicalAccount(account);
            WorldEvent worldEvent;
            lock (Gate)
            {
                EnsureEventsLoadedLocked();
                bool pruned = PruneEventsLocked();
                if (!Events.TryGetValue(id, out worldEvent))
                {
                    if (pruned) SaveEventsLocked();
                    status = 404;
                    return ErrorJson("Event not found.");
                }
                if (worldEvent.StartsUtc <= DateTime.UtcNow)
                {
                    if (pruned) SaveEventsLocked();
                    status = 400;
                    return ErrorJson("This event has already started.");
                }
                var previous = new List<string>(worldEvent.Participants);
                bool present = worldEvent.Participants.Any(p =>
                    string.Equals(p, participant, StringComparison.OrdinalIgnoreCase));
                if (join && !present)
                    worldEvent.Participants.Add(participant);
                if (!join && present)
                {
                    worldEvent.Participants.RemoveAll(p =>
                        string.Equals(p, participant, StringComparison.OrdinalIgnoreCase));
                }
                if (!SaveEventsLocked())
                {
                    worldEvent.Participants = previous;
                    status = 500;
                    return ErrorJson("The event could not be saved.");
                }
            }
            status = 200;
            return JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ok"] = true,
                ["event"] = EventPayload(worldEvent)
            });
        }

        private static bool IsValidText(string value, int maxLength, bool allowNewlines)
        {
            if (value.Length > maxLength)
                return false;
            foreach (char c in value)
            {
                if (!char.IsControl(c))
                    continue;
                if (allowNewlines && (c == '\n' || c == '\r' || c == '\t'))
                    continue;
                return false;
            }
            return true;
        }

        private static string NewRandomToken(int byteCount)
        {
            byte[] random = new byte[byteCount];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                rng.GetBytes(random);
            return AccountServEquivalence.Base64UrlEncode(random);
        }

        private static bool TryGetInviteTtlHours(JsonElement root, out double ttlHours)
        {
            ttlHours = 24;
            JsonElement element;
            if (!root.TryGetProperty("ttlHours", out element) ||
                element.ValueKind == JsonValueKind.Null)
                return true;
            double parsed;
            if (element.ValueKind != JsonValueKind.Number ||
                !element.TryGetDouble(out parsed))
                return false;
            ttlHours = Math.Min(168, Math.Max(1, parsed));
            return true;
        }

        private static bool IsValidWorldSlug(string slug)
        {
            if (string.IsNullOrEmpty(slug) || slug.Length > 64)
                return false;
            if (!IsAsciiLetterOrDigit(slug[0]))
                return false;
            foreach (char c in slug)
            {
                if (!IsAsciiLetterOrDigit(c) && c != '_' && c != '-')
                    return false;
            }
            return true;
        }

        private static bool IsValidWorldName(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 128)
                return false;
            foreach (char c in name)
            {
                if (char.IsControl(c))
                    return false;
            }
            return true;
        }

        private static bool IsValidWorldAddress(string address)
        {
            if (string.IsNullOrEmpty(address) || address.Length > 259)
                return false;
            string host;
            string portText;
            if (address[0] == '[')
            {
                int close = address.IndexOf(']');
                if (close < 2 || close + 2 > address.Length ||
                    address[close + 1] != ':')
                    return false;
                host = address.Substring(1, close - 1);
                portText = address.Substring(close + 2);
                if (!IsValidIpv6Host(host))
                    return false;
            }
            else
            {
                int colon = address.LastIndexOf(':');
                if (colon <= 0 || colon == address.Length - 1)
                    return false;
                host = address.Substring(0, colon);
                portText = address.Substring(colon + 1);
                if (host.IndexOf(':') >= 0 || !IsValidHostName(host))
                    return false;
            }
            if (portText.Length == 0 || portText.Length > 5)
                return false;
            foreach (char c in portText)
            {
                if (c < '0' || c > '9')
                    return false;
            }
            int port;
            return int.TryParse(portText, out port) && port >= 1 && port <= 65535;
        }

        private static bool IsValidHostName(string host)
        {
            if (host.Length == 0 || host.Length > 253 ||
                host[0] == '.' || host[host.Length - 1] == '.')
                return false;
            foreach (string label in host.Split('.'))
            {
                if (label.Length == 0 || label.Length > 63 ||
                    label[0] == '-' || label[label.Length - 1] == '-')
                    return false;
                foreach (char c in label)
                {
                    if (!IsAsciiLetterOrDigit(c) && c != '_' && c != '-')
                        return false;
                }
            }
            return true;
        }

        private static bool IsValidIpv6Host(string host)
        {
            if (host.Length == 0 || host.Length > 45 ||
                host.IndexOf(':') < 0)
                return false;
            foreach (char c in host)
            {
                bool hex = (c >= '0' && c <= '9') ||
                           (c >= 'a' && c <= 'f') ||
                           (c >= 'A' && c <= 'F');
                if (!hex && c != ':' && c != '.')
                    return false;
            }
            return true;
        }

        private static bool IsAsciiLetterOrDigit(char c)
        {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9');
        }

        private sealed class PersistedInvites
        {
            public int Version { get; set; }
            public List<PersistedInvite> Invites { get; set; } =
                new List<PersistedInvite>();
        }

        private sealed class PersistedInvite
        {
            public string Id { get; set; }
            public string TokenHash { get; set; }
            public string FromAccount { get; set; }
            public string TargetAccount { get; set; }
            public string WorldSlug { get; set; }
            public string WorldName { get; set; }
            public string Address { get; set; }
            public DateTime CreatedUtc { get; set; }
            public DateTime ExpiresUtc { get; set; }
            public bool Revoked { get; set; }
        }

        private static void EnsureInvitesLoadedLocked()
        {
            if (_invitesLoaded) return;
            _invitesLoaded = true;
            _inviteStatePath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_WEB_INVITE_STATE_PATH",
                "accountserv-invites.json");
            if (!File.Exists(_inviteStatePath)) return;
            try
            {
                PersistedInvites state =
                    JsonSerializer.Deserialize<PersistedInvites>(
                        File.ReadAllText(_inviteStatePath));
                if (state == null || state.Invites == null) return;
                DateTime now = DateTime.UtcNow;
                bool pruned = false;
                foreach (PersistedInvite invite in state.Invites)
                {
                    if (invite == null ||
                        string.IsNullOrEmpty(invite.Id) ||
                        string.IsNullOrEmpty(invite.TokenHash) ||
                        string.IsNullOrEmpty(invite.FromAccount) ||
                        string.IsNullOrEmpty(invite.WorldSlug) ||
                        string.IsNullOrEmpty(invite.WorldName) ||
                        string.IsNullOrEmpty(invite.Address) ||
                        invite.ExpiresUtc <= now)
                    {
                        pruned = true;
                        continue;
                    }
                    Invites[invite.Id] = new Invite
                    {
                        Id = invite.Id,
                        TokenHash = invite.TokenHash,
                        FromAccount = invite.FromAccount,
                        TargetAccount = invite.TargetAccount,
                        WorldSlug = invite.WorldSlug,
                        WorldName = invite.WorldName,
                        Address = invite.Address,
                        CreatedUtc = invite.CreatedUtc,
                        ExpiresUtc = invite.ExpiresUtc,
                        Revoked = invite.Revoked
                    };
                }
                if (pruned)
                    SaveInvitesLocked();
                BNL.Log("[AccountServ] Web bridge: loaded " + Invites.Count +
                        " invite(s) from " + _inviteStatePath + ".");
            }
            catch (Exception ex)
            {
                string preserved =
                    AccountServStateFile.PreserveBroken(_inviteStatePath);
                BNL.LogError("[AccountServ] Web bridge: invite state file " +
                             _inviteStatePath + " could not be loaded (" +
                             ex.Message + "); starting with no invites." +
                             (preserved == null
                                 ? " The file was left untouched."
                                 : " The unreadable file was moved to " +
                                   preserved + "."));
            }
        }

        private static bool SaveInvitesLocked()
        {
            if (_inviteStatePath == null) return false;
            try
            {
                var state = new PersistedInvites { Version = 1 };
                foreach (Invite invite in Invites.Values
                             .OrderBy(i => i.CreatedUtc)
                             .ThenBy(i => i.Id, StringComparer.Ordinal))
                {
                    state.Invites.Add(new PersistedInvite
                    {
                        Id = invite.Id,
                        TokenHash = invite.TokenHash,
                        FromAccount = invite.FromAccount,
                        TargetAccount = invite.TargetAccount,
                        WorldSlug = invite.WorldSlug,
                        WorldName = invite.WorldName,
                        Address = invite.Address,
                        CreatedUtc = invite.CreatedUtc,
                        ExpiresUtc = invite.ExpiresUtc,
                        Revoked = invite.Revoked
                    });
                }
                AccountServStateFile.WriteAtomic(_inviteStatePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Web bridge: invite state file " +
                             _inviteStatePath + " could not be saved: " +
                             ex.Message);
                return false;
            }
        }

        private static bool PruneInvitesLocked()
        {
            DateTime now = DateTime.UtcNow;
            var expired = new List<string>();
            foreach (KeyValuePair<string, Invite> entry in Invites)
            {
                if (entry.Value.ExpiresUtc <= now)
                    expired.Add(entry.Key);
            }
            foreach (string key in expired)
                Invites.Remove(key);
            return expired.Count > 0;
        }

        private sealed class PersistedNotifications
        {
            public int Version { get; set; }
            public List<PersistedNotification> Notifications { get; set; } =
                new List<PersistedNotification>();
        }

        private sealed class PersistedNotification
        {
            public string Id { get; set; }
            public string Account { get; set; }
            public string Kind { get; set; }
            public string FromAccount { get; set; }
            public string Text { get; set; }
            public DateTime CreatedUtc { get; set; }
            public bool Read { get; set; }
        }

        private static void EnsureNotificationsLoadedLocked()
        {
            if (_notificationsLoaded) return;
            _notificationsLoaded = true;
            _notificationStatePath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_WEB_NOTIFICATION_STATE_PATH",
                "accountserv-notifications.json");
            if (!File.Exists(_notificationStatePath)) return;
            try
            {
                PersistedNotifications state =
                    JsonSerializer.Deserialize<PersistedNotifications>(
                        File.ReadAllText(_notificationStatePath));
                if (state == null || state.Notifications == null) return;
                foreach (PersistedNotification notification in state.Notifications)
                {
                    if (notification == null ||
                        string.IsNullOrEmpty(notification.Id) ||
                        string.IsNullOrEmpty(notification.Account) ||
                        string.IsNullOrEmpty(notification.Kind))
                        continue;
                    Notifications.Add(new Notification
                    {
                        Id = notification.Id,
                        Account = notification.Account,
                        Kind = notification.Kind,
                        FromAccount = notification.FromAccount ?? string.Empty,
                        Text = notification.Text ?? string.Empty,
                        CreatedUtc = notification.CreatedUtc,
                        Read = notification.Read
                    });
                }
                BNL.Log("[AccountServ] Web bridge: loaded " + Notifications.Count +
                        " notification(s) from " + _notificationStatePath + ".");
            }
            catch (Exception ex)
            {
                string preserved =
                    AccountServStateFile.PreserveBroken(_notificationStatePath);
                BNL.LogError("[AccountServ] Web bridge: notification state file " +
                             _notificationStatePath + " could not be loaded (" +
                             ex.Message + "); starting with no notifications." +
                             (preserved == null
                                 ? " The file was left untouched."
                                 : " The unreadable file was moved to " +
                                   preserved + "."));
            }
        }

        private static bool SaveNotificationsLocked()
        {
            if (_notificationStatePath == null) return false;
            try
            {
                var state = new PersistedNotifications { Version = 1 };
                foreach (Notification notification in Notifications)
                {
                    state.Notifications.Add(new PersistedNotification
                    {
                        Id = notification.Id,
                        Account = notification.Account,
                        Kind = notification.Kind,
                        FromAccount = notification.FromAccount,
                        Text = notification.Text,
                        CreatedUtc = notification.CreatedUtc,
                        Read = notification.Read
                    });
                }
                AccountServStateFile.WriteAtomic(_notificationStatePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Web bridge: notification state file " +
                             _notificationStatePath + " could not be saved: " +
                             ex.Message);
                return false;
            }
        }

        private sealed class PersistedReports
        {
            public int Version { get; set; }
            public List<PersistedReport> Reports { get; set; } =
                new List<PersistedReport>();
        }

        private sealed class PersistedReport
        {
            public string Id { get; set; }
            public string ReporterAccount { get; set; }
            public string TargetAccount { get; set; }
            public string Reason { get; set; }
            public DateTime CreatedUtc { get; set; }
            public DateTime? ResolvedUtc { get; set; }
            public string ResolvedBy { get; set; }
            public string ResolutionReason { get; set; }
        }

        private static void EnsureReportsLoadedLocked()
        {
            if (_reportsLoaded) return;
            _reportsLoaded = true;
            _reportStatePath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_WEB_REPORT_STATE_PATH",
                "accountserv-reports.json");
            if (!File.Exists(_reportStatePath)) return;
            try
            {
                PersistedReports state =
                    JsonSerializer.Deserialize<PersistedReports>(
                        File.ReadAllText(_reportStatePath));
                if (state == null || state.Reports == null) return;
                foreach (PersistedReport report in state.Reports)
                {
                    if (report == null ||
                        string.IsNullOrEmpty(report.Id) ||
                        string.IsNullOrEmpty(report.ReporterAccount) ||
                        string.IsNullOrEmpty(report.TargetAccount) ||
                        string.IsNullOrEmpty(report.Reason))
                        continue;
                    Reports.Add(new Report
                    {
                        Id = report.Id,
                        ReporterAccount = report.ReporterAccount,
                        TargetAccount = report.TargetAccount,
                        Reason = report.Reason,
                        CreatedUtc = report.CreatedUtc,
                        ResolvedUtc = report.ResolvedUtc,
                        ResolvedBy = report.ResolvedBy,
                        ResolutionReason = report.ResolutionReason
                    });
                }
                BNL.Log("[AccountServ] Web bridge: loaded " + Reports.Count +
                        " report(s) from " + _reportStatePath + ".");
            }
            catch (Exception ex)
            {
                string preserved =
                    AccountServStateFile.PreserveBroken(_reportStatePath);
                BNL.LogError("[AccountServ] Web bridge: report state file " +
                             _reportStatePath + " could not be loaded (" +
                             ex.Message + "); starting with no reports." +
                             (preserved == null
                                 ? " The file was left untouched."
                                 : " The unreadable file was moved to " +
                                   preserved + "."));
            }
        }

        private static bool SaveReportsLocked()
        {
            if (_reportStatePath == null) return false;
            try
            {
                var state = new PersistedReports { Version = 1 };
                foreach (Report report in Reports)
                {
                    state.Reports.Add(new PersistedReport
                    {
                        Id = report.Id,
                        ReporterAccount = report.ReporterAccount,
                        TargetAccount = report.TargetAccount,
                        Reason = report.Reason,
                        CreatedUtc = report.CreatedUtc,
                        ResolvedUtc = report.ResolvedUtc,
                        ResolvedBy = report.ResolvedBy,
                        ResolutionReason = report.ResolutionReason
                    });
                }
                AccountServStateFile.WriteAtomic(_reportStatePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Web bridge: report state file " +
                             _reportStatePath + " could not be saved: " +
                             ex.Message);
                return false;
            }
        }

        private sealed class PersistedEvents
        {
            public int Version { get; set; }
            public List<PersistedEvent> Events { get; set; } =
                new List<PersistedEvent>();
        }

        private sealed class PersistedEvent
        {
            public string Id { get; set; }
            public string CreatorAccount { get; set; }
            public string Title { get; set; }
            public string Description { get; set; }
            public string WorldSlug { get; set; }
            public string WorldName { get; set; }
            public string Address { get; set; }
            public DateTime StartsUtc { get; set; }
            public DateTime CreatedUtc { get; set; }
            public List<string> Participants { get; set; } = new List<string>();
        }

        private static void EnsureEventsLoadedLocked()
        {
            if (_eventsLoaded) return;
            _eventsLoaded = true;
            _eventStatePath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_WEB_EVENT_STATE_PATH",
                "accountserv-events.json");
            if (!File.Exists(_eventStatePath)) return;
            try
            {
                PersistedEvents state =
                    JsonSerializer.Deserialize<PersistedEvents>(
                        File.ReadAllText(_eventStatePath));
                if (state == null || state.Events == null) return;
                foreach (PersistedEvent worldEvent in state.Events)
                {
                    if (worldEvent == null ||
                        string.IsNullOrEmpty(worldEvent.Id) ||
                        string.IsNullOrEmpty(worldEvent.CreatorAccount) ||
                        string.IsNullOrEmpty(worldEvent.Title) ||
                        string.IsNullOrEmpty(worldEvent.WorldSlug) ||
                        string.IsNullOrEmpty(worldEvent.WorldName) ||
                        string.IsNullOrEmpty(worldEvent.Address))
                        continue;
                    Events[worldEvent.Id] = new WorldEvent
                    {
                        Id = worldEvent.Id,
                        CreatorAccount = worldEvent.CreatorAccount,
                        Title = worldEvent.Title,
                        Description = worldEvent.Description ?? string.Empty,
                        WorldSlug = worldEvent.WorldSlug,
                        WorldName = worldEvent.WorldName,
                        Address = worldEvent.Address,
                        StartsUtc = worldEvent.StartsUtc,
                        CreatedUtc = worldEvent.CreatedUtc,
                        Participants = worldEvent.Participants == null
                            ? new List<string>()
                            : new List<string>(worldEvent.Participants)
                    };
                }
                if (PruneEventsLocked())
                    SaveEventsLocked();
                BNL.Log("[AccountServ] Web bridge: loaded " + Events.Count +
                        " event(s) from " + _eventStatePath + ".");
            }
            catch (Exception ex)
            {
                string preserved =
                    AccountServStateFile.PreserveBroken(_eventStatePath);
                BNL.LogError("[AccountServ] Web bridge: event state file " +
                             _eventStatePath + " could not be loaded (" +
                             ex.Message + "); starting with no events." +
                             (preserved == null
                                 ? " The file was left untouched."
                                 : " The unreadable file was moved to " +
                                   preserved + "."));
            }
        }

        private static bool SaveEventsLocked()
        {
            if (_eventStatePath == null) return false;
            try
            {
                var state = new PersistedEvents { Version = 1 };
                foreach (WorldEvent worldEvent in Events.Values
                             .OrderBy(e => e.StartsUtc)
                             .ThenBy(e => e.Id, StringComparer.Ordinal))
                {
                    state.Events.Add(new PersistedEvent
                    {
                        Id = worldEvent.Id,
                        CreatorAccount = worldEvent.CreatorAccount,
                        Title = worldEvent.Title,
                        Description = worldEvent.Description,
                        WorldSlug = worldEvent.WorldSlug,
                        WorldName = worldEvent.WorldName,
                        Address = worldEvent.Address,
                        StartsUtc = worldEvent.StartsUtc,
                        CreatedUtc = worldEvent.CreatedUtc,
                        Participants = new List<string>(worldEvent.Participants)
                    });
                }
                AccountServStateFile.WriteAtomic(_eventStatePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Web bridge: event state file " +
                             _eventStatePath + " could not be saved: " +
                             ex.Message);
                return false;
            }
        }

        private static bool PruneEventsLocked()
        {
            DateTime cutoff = DateTime.UtcNow.AddDays(-7);
            var expired = new List<string>();
            foreach (KeyValuePair<string, WorldEvent> entry in Events)
            {
                if (entry.Value.StartsUtc < cutoff)
                    expired.Add(entry.Key);
            }
            foreach (string key in expired)
                Events.Remove(key);
            return expired.Count > 0;
        }

        internal static void ResetSocialStateForTests()
        {
            lock (Gate)
            {
                Invites.Clear();
                _invitesLoaded = false;
                _inviteStatePath = null;
                Notifications.Clear();
                _notificationsLoaded = false;
                _notificationStatePath = null;
                Reports.Clear();
                _reportsLoaded = false;
                _reportStatePath = null;
                Events.Clear();
                _eventsLoaded = false;
                _eventStatePath = null;
            }
            AccountServPermissions.ResetForTests();
            AccountServLibrary.ResetForTests();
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
                if (AccountServPermissions.IsLoginSuspended(record.Account))
                    return false;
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
            string writtenName = Path.GetFileName(written);
            AccountServLibrary.RecordUpload(writtenName, url, mode,
                CanonicalAccount(account.Trim()));
            BasisNetworkServerLibrary.BroadcastLibraryToAll();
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
