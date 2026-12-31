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
    public sealed class AccountServSocialTests : IDisposable
    {
        private const string AliceUuid = "did:key:z6MkAliceAliceAliceAliceAliceAliceAliceAlice1";
        private const string BobUuid = "did:key:z6MkBobBobBobBobBobBobBobBobBobBobBobBobBob2";
        private const string CarolUuid = "did:key:z6MkCarolCarolCarolCarolCarolCarolCarolCarol3";

        private static readonly string[] EnvironmentNames =
        {
            "ACCOUNTSERV_WEB_SESSION_STATE_PATH",
            "ACCOUNTSERV_WEB_INVITE_STATE_PATH",
            "ACCOUNTSERV_WEB_NOTIFICATION_STATE_PATH",
            "ACCOUNTSERV_WEB_REPORT_STATE_PATH",
            "ACCOUNTSERV_WEB_EVENT_STATE_PATH",
        };

        private readonly string _directory;
        private readonly string _database;
        private readonly Dictionary<string, string> _savedEnvironment =
            new Dictionary<string, string>();
        private readonly string _aliceSession;
        private readonly string _bobSession;
        private readonly string _carolSession;

        public AccountServSocialTests()
        {
            _directory = Path.Combine(Path.GetTempPath(),
                "accountserv-social-tests-" + Guid.NewGuid().ToString("N"));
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
            Environment.SetEnvironmentVariable("ACCOUNTSERV_WEB_REPORT_STATE_PATH",
                Path.Combine(_directory, "accountserv-reports.json"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_WEB_EVENT_STATE_PATH",
                Path.Combine(_directory, "accountserv-events.json"));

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
            _carolSession = AccountServWebBridge.IssueSessionInternal("carol_01", "password");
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
        public void FriendInviteAndApprovalNotificationsAreListedAndRead()
        {
            Handle("/internal/friends/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out int status);
            Assert.Equal(200, status);
            Handle("/internal/friends/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(200, status);

            Dictionary<string, object> invite = InviteBody(_aliceSession);
            invite["targetAccount"] = "bob_01";
            Handle("/internal/invites/create", invite, out status);
            Assert.Equal(200, status);

            using (JsonDocument document = JsonDocument.Parse(JsonSerializer.Serialize(
                       new Dictionary<string, object>
                       {
                           ["sessionToken"] = _aliceSession,
                       })))
            {
                AccountServWebBridge.RecordApprovalNotification(
                    "/internal/oidc/link/approve", document.RootElement.Clone(), 403);
                AccountServWebBridge.RecordApprovalNotification(
                    "/internal/oidc/link/approve", document.RootElement.Clone(), 200);
            }

            JsonElement aliceList = Handle("/internal/notifications/list",
                SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(2, aliceList.GetProperty("unread").GetInt32());
            JsonElement notifications = aliceList.GetProperty("notifications");
            Assert.Equal(2, notifications.GetArrayLength());
            Assert.Equal("approval", notifications[0].GetProperty("kind").GetString());
            Assert.Equal("alice_01", notifications[0].GetProperty("account").GetString());
            Assert.False(notifications[0].GetProperty("read").GetBoolean());
            Assert.Equal("friend", notifications[1].GetProperty("kind").GetString());
            Assert.Equal("bob_01", notifications[1].GetProperty("fromAccount").GetString());

            JsonElement bobList = Handle("/internal/notifications/list",
                SessionBody(_bobSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(1, bobList.GetProperty("unread").GetInt32());
            Assert.Equal("invite",
                bobList.GetProperty("notifications")[0].GetProperty("kind").GetString());
            Assert.Equal("alice_01",
                bobList.GetProperty("notifications")[0].GetProperty("fromAccount").GetString());

            string approvalId = notifications[0].GetProperty("id").GetString();
            Handle("/internal/notifications/read",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["id"] = approvalId,
                }, out status);
            Assert.Equal(200, status);
            aliceList = Handle("/internal/notifications/list",
                SessionBody(_aliceSession), out status);
            Assert.Equal(1, aliceList.GetProperty("unread").GetInt32());
            Assert.True(aliceList.GetProperty("notifications")[0]
                .GetProperty("read").GetBoolean());

            Handle("/internal/notifications/read",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["id"] = approvalId,
                }, out status);
            Assert.Equal(404, status);

            Handle("/internal/notifications/read", SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            aliceList = Handle("/internal/notifications/list",
                SessionBody(_aliceSession), out status);
            Assert.Equal(0, aliceList.GetProperty("unread").GetInt32());
        }

        [Fact]
        public void ProfileUpdateAndViewRestrictions()
        {
            JsonElement updated = Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["displayName"] = "Alice",
                    ["bio"] = "Hello from Sankaku.",
                    ["avatarName"] = "alice-avatar",
                }, out int status);
            Assert.Equal(200, status);
            Assert.True(updated.GetProperty("ok").GetBoolean());
            JsonElement profile = updated.GetProperty("profile");
            Assert.Equal("alice_01", profile.GetProperty("account").GetString());
            Assert.Equal("Alice", profile.GetProperty("displayName").GetString());
            Assert.Equal("Hello from Sankaku.", profile.GetProperty("bio").GetString());
            Assert.Equal("alice-avatar", profile.GetProperty("avatarName").GetString());

            JsonElement own = Handle("/internal/profile/get",
                SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            Assert.Equal("Alice", own.GetProperty("displayName").GetString());

            JsonElement friendView = Handle("/internal/profile/get",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(200, status);
            Assert.Equal("alice-avatar", friendView.GetProperty("avatarName").GetString());

            Handle("/internal/profile/get",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _carolSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(403, status);

            Handle("/internal/profile/get",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _carolSession,
                    ["account"] = "nobody_01",
                }, out status);
            Assert.Equal(403, status);

            Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["bio"] = new string('a', 501),
                }, out status);
            Assert.Equal(400, status);

            Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["displayName"] = new string('a', 65),
                }, out status);
            Assert.Equal(400, status);

            JsonElement partial = Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["displayName"] = "Alice Updated",
                }, out status);
            Assert.Equal(200, status);
            Assert.Equal("Alice Updated",
                partial.GetProperty("profile").GetProperty("displayName").GetString());
            Assert.Equal("Hello from Sankaku.",
                partial.GetProperty("profile").GetProperty("bio").GetString());
        }

        [Fact]
        public void PublicProfileRespectsVisibility()
        {
            Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["displayName"] = "Alice",
                    ["visibility"] = "public",
                }, out int status);
            Assert.Equal(200, status);

            JsonElement anonymous = Handle("/internal/profile/public",
                new Dictionary<string, object> { ["account"] = "alice_01" },
                out status);
            Assert.Equal(200, status);
            Assert.Equal("Alice", anonymous.GetProperty("displayName").GetString());
            Assert.False(anonymous.GetProperty("loggedIn").GetBoolean());

            JsonElement carolView = Handle("/internal/profile/public",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _carolSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(200, status);
            Assert.True(carolView.GetProperty("loggedIn").GetBoolean());
            Assert.False(carolView.GetProperty("isFriend").GetBoolean());

            Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["visibility"] = "friends",
                }, out status);
            Assert.Equal(200, status);
            Handle("/internal/profile/public",
                new Dictionary<string, object> { ["account"] = "alice_01" },
                out status);
            Assert.Equal(404, status);
            JsonElement bobView = Handle("/internal/profile/public",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(200, status);
            Assert.True(bobView.GetProperty("isFriend").GetBoolean());

            Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["visibility"] = "private",
                }, out status);
            Assert.Equal(200, status);
            Handle("/internal/profile/public",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(404, status);
            JsonElement ownView = Handle("/internal/profile/public",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(200, status);
            Assert.True(ownView.GetProperty("isSelf").GetBoolean());

            Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["visibility"] = "everyone",
                }, out status);
            Assert.Equal(400, status);
        }

        [Fact]
        public void BlockExcludesPresenceInviteAndFriendAdd()
        {
            JsonElement presence = Handle("/internal/friends/presence-targets",
                SessionBody(_aliceSession), out int status);
            Assert.Equal(200, status);
            Assert.Equal(1, presence.GetProperty("friends").GetArrayLength());

            JsonElement blocked = Handle("/internal/blocks/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(200, status);
            Assert.Equal("alice_01",
                blocked.GetProperty("blocks")[0].GetString());

            JsonElement blockList = Handle("/internal/blocks/list",
                SessionBody(_bobSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(1, blockList.GetProperty("blocks").GetArrayLength());

            presence = Handle("/internal/friends/presence-targets",
                SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(0, presence.GetProperty("friends").GetArrayLength());

            Dictionary<string, object> invite = InviteBody(_aliceSession);
            invite["targetAccount"] = "bob_01";
            Handle("/internal/invites/create", invite, out status);
            Assert.Equal(400, status);

            Handle("/internal/blocks/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "carol_01",
                }, out status);
            Assert.Equal(200, status);
            Handle("/internal/friends/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _carolSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(400, status);
            Handle("/internal/friends/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "carol_01",
                }, out status);
            Assert.Equal(400, status);

            Handle("/internal/blocks/remove",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out status);
            Assert.Equal(200, status);
            presence = Handle("/internal/friends/presence-targets",
                SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(1, presence.GetProperty("friends").GetArrayLength());

            Handle("/internal/invites/create", invite, out status);
            Assert.Equal(200, status);
        }

        [Fact]
        public void ReportIsSavedAndRateLimited()
        {
            Handle("/internal/reports/create",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "bob_01",
                    ["reason"] = "spam in the world chat",
                }, out int status);
            Assert.Equal(200, status);

            string reportFile = File.ReadAllText(
                Path.Combine(_directory, "accountserv-reports.json"));
            Assert.Contains("alice_01", reportFile);
            Assert.Contains("bob_01", reportFile);
            Assert.Contains("spam in the world chat", reportFile);

            Handle("/internal/reports/create",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "alice_01",
                    ["reason"] = "self",
                }, out status);
            Assert.Equal(400, status);

            Handle("/internal/reports/create",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "nobody_01",
                    ["reason"] = "ghost",
                }, out status);
            Assert.Equal(400, status);

            Handle("/internal/reports/create",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "bob_01",
                    ["reason"] = new string('a', 501),
                }, out status);
            Assert.Equal(400, status);

            for (int i = 0; i < 9; i++)
            {
                Handle("/internal/reports/create",
                    new Dictionary<string, object>
                    {
                        ["sessionToken"] = _aliceSession,
                        ["account"] = "bob_01",
                        ["reason"] = "report " + i,
                    }, out status);
                Assert.Equal(200, status);
            }
            Handle("/internal/reports/create",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "bob_01",
                    ["reason"] = "one too many",
                }, out status);
            Assert.Equal(429, status);
        }

        [Fact]
        public void EventCreateRsvpAndDeletePermissions()
        {
            JsonElement created = Handle("/internal/events/create",
                EventBody(_aliceSession, DateTimeOffset.UtcNow.AddDays(2)), out int status);
            Assert.Equal(200, status);
            JsonElement worldEvent = created.GetProperty("event");
            string id = worldEvent.GetProperty("id").GetString();
            Assert.Equal("alice_01", worldEvent.GetProperty("creatorAccount").GetString());
            Assert.Equal("Weekend Meetup", worldEvent.GetProperty("title").GetString());
            Assert.Equal(1, worldEvent.GetProperty("participants").GetArrayLength());
            Assert.Equal("alice_01",
                worldEvent.GetProperty("participants")[0].GetString());

            JsonElement list = Handle("/internal/events/list",
                SessionBody(_bobSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(1, list.GetProperty("events").GetArrayLength());
            Assert.Equal(id, list.GetProperty("events")[0].GetProperty("id").GetString());

            JsonElement rsvp = Handle("/internal/events/rsvp",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["id"] = id,
                    ["join"] = true,
                }, out status);
            Assert.Equal(200, status);
            Assert.Equal(2, rsvp.GetProperty("event")
                .GetProperty("participants").GetArrayLength());

            rsvp = Handle("/internal/events/rsvp",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["id"] = id,
                    ["join"] = true,
                }, out status);
            Assert.Equal(200, status);
            Assert.Equal(2, rsvp.GetProperty("event")
                .GetProperty("participants").GetArrayLength());

            rsvp = Handle("/internal/events/rsvp",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["id"] = id,
                    ["join"] = false,
                }, out status);
            Assert.Equal(200, status);
            Assert.Equal(1, rsvp.GetProperty("event")
                .GetProperty("participants").GetArrayLength());

            Handle("/internal/events/delete",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["id"] = id,
                }, out status);
            Assert.Equal(404, status);

            Handle("/internal/events/delete",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["id"] = id,
                }, out status);
            Assert.Equal(200, status);

            list = Handle("/internal/events/list", SessionBody(_bobSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(0, list.GetProperty("events").GetArrayLength());

            Handle("/internal/events/create",
                EventBody(_aliceSession, DateTimeOffset.UtcNow.AddHours(-1)), out status);
            Assert.Equal(400, status);
            Handle("/internal/events/create",
                EventBody(_aliceSession, DateTimeOffset.UtcNow.AddDays(91)), out status);
            Assert.Equal(400, status);

            Dictionary<string, object> badAddress =
                EventBody(_aliceSession, DateTimeOffset.UtcNow.AddDays(1));
            badAddress["address"] = "world.example";
            Handle("/internal/events/create", badAddress, out status);
            Assert.Equal(400, status);

            Dictionary<string, object> badTitle =
                EventBody(_aliceSession, DateTimeOffset.UtcNow.AddDays(1));
            badTitle["title"] = "";
            Handle("/internal/events/create", badTitle, out status);
            Assert.Equal(400, status);
        }

        [Fact]
        public void SocialStateSurvivesReinitialization()
        {
            Handle("/internal/friends/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _bobSession,
                    ["account"] = "alice_01",
                }, out int status);
            Assert.Equal(200, status);
            JsonElement created = Handle("/internal/events/create",
                EventBody(_aliceSession, DateTimeOffset.UtcNow.AddDays(3)), out status);
            Assert.Equal(200, status);
            string eventId = created.GetProperty("event").GetProperty("id").GetString();
            Handle("/internal/profile/update",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["displayName"] = "Alice",
                }, out status);
            Assert.Equal(200, status);
            Handle("/internal/blocks/add",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = _aliceSession,
                    ["account"] = "carol_01",
                }, out status);
            Assert.Equal(200, status);

            AccountServWebBridge.ResetSessionsForTests();
            AccountServWebBridge.ResetSocialStateForTests();
            AccountServService.Initialize(_database);

            JsonElement notifications = Handle("/internal/notifications/list",
                SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(1, notifications.GetProperty("unread").GetInt32());
            Assert.Equal("friend", notifications.GetProperty("notifications")[0]
                .GetProperty("kind").GetString());

            JsonElement events = Handle("/internal/events/list",
                SessionBody(_bobSession), out status);
            Assert.Equal(200, status);
            Assert.Equal(eventId, events.GetProperty("events")[0]
                .GetProperty("id").GetString());

            JsonElement profile = Handle("/internal/profile/get",
                SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            Assert.Equal("Alice", profile.GetProperty("displayName").GetString());

            JsonElement blocks = Handle("/internal/blocks/list",
                SessionBody(_aliceSession), out status);
            Assert.Equal(200, status);
            Assert.Equal("carol_01", blocks.GetProperty("blocks")[0].GetString());
        }

        private static void Register(string uuid, string account)
        {
            Assert.True(AccountServService.RegisterVerifier(
                uuid, account,
                Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)),
                Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                28, out string error), error);
        }

        private static Dictionary<string, object> SessionBody(string sessionToken)
        {
            return new Dictionary<string, object>
            {
                ["sessionToken"] = sessionToken,
            };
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

        private static Dictionary<string, object> EventBody(string sessionToken,
            DateTimeOffset startsUtc)
        {
            return new Dictionary<string, object>
            {
                ["sessionToken"] = sessionToken,
                ["title"] = "Weekend Meetup",
                ["description"] = "Meet at the plaza.",
                ["worldSlug"] = "sankaku",
                ["worldName"] = "Sankaku",
                ["address"] = "world.example:4296",
                ["startsUtc"] = startsUtc.ToString("o"),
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
