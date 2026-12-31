using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using BasisAccountServ;
using BasisPermissions;
using Xunit;

namespace BasisAccountServ.Server.Tests
{
    [Collection("AccountServSerial")]
    public sealed class AccountServInviteTests : IDisposable
    {
        private const string AliceUuid = "did:key:z6MkAliceAliceAliceAliceAliceAliceAliceAlice1";
        private const string BobUuid = "did:key:z6MkBobBobBobBobBobBobBobBobBobBobBobBobBob2";
        private const string CarolUuid = "did:key:z6MkCarolCarolCarolCarolCarolCarolCarolCarol3";

        private static readonly string[] EnvironmentNames =
        {
            "ACCOUNTSERV_WEB_SESSION_STATE_PATH",
            "ACCOUNTSERV_WEB_INVITE_STATE_PATH",
            "ACCOUNTSERV_WEB_NOTIFICATION_STATE_PATH",
        };

        private readonly string _directory;
        private readonly string _database;
        private readonly Dictionary<string, string> _savedEnvironment =
            new Dictionary<string, string>();
        private readonly string _aliceSession;
        private readonly string _bobSession;

        public AccountServInviteTests()
        {
            _directory = Path.Combine(Path.GetTempPath(),
                "accountserv-invite-tests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_directory);
            _database = Path.Combine(_directory, "accountserv.db");
            foreach (string name in EnvironmentNames)
                _savedEnvironment[name] = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable("ACCOUNTSERV_WEB_SESSION_STATE_PATH",
                Path.Combine(_directory, "accountserv-web-sessions.json"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_WEB_INVITE_STATE_PATH",
                Path.Combine(_directory, "accountserv-invites.json"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_WEB_NOTIFICATION_STATE_PATH",
                Path.Combine(_directory, "accountserv-notifications.json"));

            PermissionManager.PermissionIntegration.Manager = new FakePermissionManager();
            AccountServWebBridge.ResetSessionsForTests();
            AccountServWebBridge.ResetSocialStateForTests();
            AccountServService.Initialize(_database);
            Register(AliceUuid, "alice_01");
            Register(BobUuid, "bob_01");
            Register(CarolUuid, "carol_01");
            Assert.True(AccountServService.AddFriend("alice_01", "bob_01", out string error), error);
            _aliceSession = AccountServWebBridge.IssueSessionInternal("alice_01", "password");
            _bobSession = AccountServWebBridge.IssueSessionInternal("bob_01", "password");
        }

        public void Dispose()
        {
            AccountServWebBridge.ResetSessionsForTests();
            AccountServWebBridge.ResetSocialStateForTests();
            foreach (KeyValuePair<string, string> entry in _savedEnvironment)
                Environment.SetEnvironmentVariable(entry.Key, entry.Value);
            try { Directory.Delete(_directory, true); } catch { }
        }

        [Fact]
        public void CreateThenResolveReturnsTheInvite()
        {
            Dictionary<string, object> body = InviteBody(_aliceSession);
            body["targetAccount"] = "BOB_01";
            JsonElement created = Handle("/internal/invites/create", body, out int status);
            Assert.Equal(200, status);
            string id = created.GetProperty("id").GetString();
            string token = created.GetProperty("token").GetString();
            Assert.False(string.IsNullOrEmpty(id));
            Assert.False(string.IsNullOrEmpty(token));
            Assert.NotEqual(id, token);
            Assert.Equal("sankaku", created.GetProperty("worldSlug").GetString());
            Assert.Equal("Sankaku", created.GetProperty("worldName").GetString());
            Assert.Equal("world.example:4296", created.GetProperty("address").GetString());
            Assert.Equal("bob_01", created.GetProperty("targetAccount").GetString());
            DateTimeOffset expires = DateTimeOffset.Parse(
                created.GetProperty("expiresUtc").GetString());
            Assert.InRange(expires, DateTimeOffset.UtcNow.AddHours(23),
                DateTimeOffset.UtcNow.AddHours(25));

            string inviteFile = File.ReadAllText(
                Path.Combine(_directory, "accountserv-invites.json"));
            Assert.DoesNotContain(token, inviteFile);

            JsonElement resolved = Handle("/internal/invites/resolve",
                new Dictionary<string, object> { ["token"] = token }, out status);
            Assert.Equal(200, status);
            Assert.Equal("alice_01", resolved.GetProperty("fromAccount").GetString());
            Assert.Equal("sankaku", resolved.GetProperty("worldSlug").GetString());
            Assert.Equal("Sankaku", resolved.GetProperty("worldName").GetString());
            Assert.Equal("world.example:4296", resolved.GetProperty("address").GetString());
            Assert.Equal("bob_01", resolved.GetProperty("targetAccount").GetString());
            Assert.Equal(created.GetProperty("expiresUtc").GetString(),
                resolved.GetProperty("expiresUtc").GetString());

            JsonElement aliceList = Handle("/internal/invites/list",
                new Dictionary<string, object> { ["sessionToken"] = _aliceSession },
                out status);
            Assert.Equal(200, status);
            JsonElement mine = aliceList.GetProperty("mine");
            Assert.Equal(1, mine.GetArrayLength());
            Assert.Equal(id, mine[0].GetProperty("id").GetString());
            Assert.False(mine[0].TryGetProperty("token", out _));
            Assert.Equal(0, aliceList.GetProperty("incoming").GetArrayLength());

            JsonElement bobList = Handle("/internal/invites/list",
                new Dictionary<string, object> { ["sessionToken"] = _bobSession },
                out status);
            Assert.Equal(200, status);
            Assert.Equal(0, bobList.GetProperty("mine").GetArrayLength());
            JsonElement incoming = bobList.GetProperty("incoming");
            Assert.Equal(1, incoming.GetArrayLength());
            Assert.Equal(id, incoming[0].GetProperty("id").GetString());
            Assert.Equal("alice_01", incoming[0].GetProperty("fromAccount").GetString());
            Assert.False(incoming[0].TryGetProperty("token", out _));
        }

        [Fact]
        public void RevokedInviteNoLongerResolves()
        {
            JsonElement created = Handle("/internal/invites/create",
                InviteBody(_aliceSession), out int status);
            Assert.Equal(200, status);
            Assert.Equal(JsonValueKind.Null,
                created.GetProperty("targetAccount").ValueKind);
            string id = created.GetProperty("id").GetString();
            string token = created.GetProperty("token").GetString();

            Handle("/internal/invites/resolve",
                new Dictionary<string, object> { ["token"] = token }, out status);
            Assert.Equal(200, status);

            JsonElement revoked = Handle("/internal/invites/revoke",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["id"] = id,
                }, out status);
            Assert.Equal(200, status);
            Assert.True(revoked.GetProperty("ok").GetBoolean());

            Handle("/internal/invites/resolve",
                new Dictionary<string, object> { ["token"] = token }, out status);
            Assert.Equal(404, status);

            JsonElement list = Handle("/internal/invites/list",
                new Dictionary<string, object> { ["sessionToken"] = _aliceSession },
                out status);
            Assert.Equal(200, status);
            Assert.Equal(0, list.GetProperty("mine").GetArrayLength());

            Handle("/internal/invites/revoke",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["id"] = id,
                }, out status);
            Assert.Equal(200, status);
        }

        [Fact]
        public void OtherAccountCannotRevokeAnInvite()
        {
            JsonElement created = Handle("/internal/invites/create",
                InviteBody(_aliceSession), out int status);
            Assert.Equal(200, status);
            string id = created.GetProperty("id").GetString();
            string token = created.GetProperty("token").GetString();

            Handle("/internal/invites/revoke",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["id"] = id,
                }, out status);
            Assert.Equal(404, status);

            Handle("/internal/invites/resolve",
                new Dictionary<string, object> { ["token"] = token }, out status);
            Assert.Equal(200, status);
        }

        [Fact]
        public void InviteToANonFriendIsRejected()
        {
            foreach (string target in new[] { "carol_01", "nobody_01", "alice_01" })
            {
                Dictionary<string, object> body = InviteBody(_aliceSession);
                body["targetAccount"] = target;
                Handle("/internal/invites/create", body, out int status);
                Assert.Equal(400, status);
            }
        }

        [Fact]
        public void InvitesSurviveReinitialization()
        {
            Dictionary<string, object> body = InviteBody(_aliceSession);
            body["targetAccount"] = "bob_01";
            JsonElement created = Handle("/internal/invites/create", body, out int status);
            Assert.Equal(200, status);
            string id = created.GetProperty("id").GetString();
            string token = created.GetProperty("token").GetString();

            AccountServWebBridge.ResetSessionsForTests();
            AccountServWebBridge.ResetSocialStateForTests();
            AccountServService.Initialize(_database);

            JsonElement resolved = Handle("/internal/invites/resolve",
                new Dictionary<string, object> { ["token"] = token }, out status);
            Assert.Equal(200, status);
            Assert.Equal("alice_01", resolved.GetProperty("fromAccount").GetString());
            Assert.Equal("bob_01", resolved.GetProperty("targetAccount").GetString());

            JsonElement list = Handle("/internal/invites/list",
                new Dictionary<string, object> { ["sessionToken"] = _aliceSession },
                out status);
            Assert.Equal(200, status);
            Assert.Equal(1, list.GetProperty("mine").GetArrayLength());
            Assert.Equal(id, list.GetProperty("mine")[0].GetProperty("id").GetString());
        }

        [Fact]
        public void PresenceTargetsReturnOnlyFriends()
        {
            JsonElement presence = Handle("/internal/friends/presence-targets",
                new Dictionary<string, object> { ["sessionToken"] = _aliceSession },
                out int status);
            Assert.Equal(200, status);
            JsonElement friends = presence.GetProperty("friends");
            Assert.Equal(1, friends.GetArrayLength());
            Assert.Equal("bob_01", friends[0].GetProperty("account").GetString());
            Assert.Equal(BobUuid, friends[0].GetProperty("uuid").GetString());

            JsonElement bobPresence = Handle("/internal/friends/presence-targets",
                new Dictionary<string, object> { ["sessionToken"] = _bobSession },
                out status);
            Assert.Equal(200, status);
            Assert.Equal(0, bobPresence.GetProperty("friends").GetArrayLength());

            Handle("/internal/friends/presence-targets",
                new Dictionary<string, object> { ["sessionToken"] = "not-a-session" },
                out status);
            Assert.Equal(401, status);
        }

        [Fact]
        public void InvalidWorldFieldsAreRejectedAndTtlIsClamped()
        {
            int status;
            foreach (string address in new[]
                     {
                         "world.example", "world.example:0", "world.example:65536",
                         "bad host:4296", "world.example:abc", ":4296",
                     })
            {
                Dictionary<string, object> body = InviteBody(_aliceSession);
                body["address"] = address;
                Handle("/internal/invites/create", body, out status);
                Assert.Equal(400, status);
            }

            Dictionary<string, object> badSlug = InviteBody(_aliceSession);
            badSlug["worldSlug"] = "bad slug!";
            Handle("/internal/invites/create", badSlug, out int slugStatus);
            Assert.Equal(400, slugStatus);

            Dictionary<string, object> badName = InviteBody(_aliceSession);
            badName["worldName"] = new string('a', 129);
            Handle("/internal/invites/create", badName, out int nameStatus);
            Assert.Equal(400, nameStatus);

            Dictionary<string, object> longTtl = InviteBody(_aliceSession);
            longTtl["ttlHours"] = 9999;
            JsonElement created = Handle("/internal/invites/create", longTtl, out status);
            Assert.Equal(200, status);
            DateTimeOffset expires = DateTimeOffset.Parse(
                created.GetProperty("expiresUtc").GetString());
            Assert.InRange(expires, DateTimeOffset.UtcNow.AddHours(167),
                DateTimeOffset.UtcNow.AddHours(168).AddMinutes(1));

            Dictionary<string, object> shortTtl = InviteBody(_aliceSession);
            shortTtl["ttlHours"] = 0;
            created = Handle("/internal/invites/create", shortTtl, out status);
            Assert.Equal(200, status);
            expires = DateTimeOffset.Parse(created.GetProperty("expiresUtc").GetString());
            Assert.InRange(expires, DateTimeOffset.UtcNow.AddMinutes(59),
                DateTimeOffset.UtcNow.AddHours(1).AddMinutes(1));
        }

        [Fact]
        public void ActiveInviteLimitIsEnforced()
        {
            string firstId = null;
            int status;
            for (int i = 0; i < 20; i++)
            {
                JsonElement created = Handle("/internal/invites/create",
                    InviteBody(_aliceSession), out status);
                Assert.Equal(200, status);
                if (firstId == null)
                    firstId = created.GetProperty("id").GetString();
            }

            Handle("/internal/invites/create", InviteBody(_aliceSession), out int limitStatus);
            Assert.Equal(429, limitStatus);

            Handle("/internal/invites/revoke",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["id"] = firstId,
                }, out int revokeStatus);
            Assert.Equal(200, revokeStatus);

            Handle("/internal/invites/create", InviteBody(_aliceSession), out status);
            Assert.Equal(200, status);
        }

        [Fact]
        public void UnknownTokenAndMissingSessionAreRejected()
        {
            Handle("/internal/invites/resolve",
                new Dictionary<string, object> { ["token"] = "unknown-token" },
                out int status);
            Assert.Equal(404, status);

            Handle("/internal/invites/resolve",
                new Dictionary<string, object>(), out status);
            Assert.Equal(404, status);

            Dictionary<string, object> body = InviteBody("not-a-session");
            Handle("/internal/invites/create", body, out status);
            Assert.Equal(401, status);

            Handle("/internal/invites/list",
                new Dictionary<string, object> { ["sessionToken"] = "not-a-session" },
                out status);
            Assert.Equal(401, status);
        }

        private static void Register(string uuid, string account)
        {
            Assert.True(AccountServService.RegisterVerifier(
                uuid, account,
                Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)),
                Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                28, out string error), error);
        }

        private static Dictionary<string, object> InviteBody(string sessionToken)
        {
            return new Dictionary<string, object>
            {
                ["sessionToken"] = sessionToken,
                ["worldSlug"] = "sankaku",
                ["worldName"] = "Sankaku",
                ["address"] = "world.example:4296",
            };
        }

        private static JsonElement Handle(string path,
            Dictionary<string, object> body, out int status)
        {
            using JsonDocument document = JsonDocument.Parse(
                JsonSerializer.Serialize(body));
            string response = AccountServWebBridge.HandleSocial(
                path, document.RootElement.Clone(), out status);
            using JsonDocument parsed = JsonDocument.Parse(response);
            return parsed.RootElement.Clone();
        }
    }
}
