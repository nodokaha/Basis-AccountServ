using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BasisAccountServ;
using BasisPermissions;
using Xunit;

namespace BasisAccountServ.Server.Tests
{
    [Collection("AccountServSerial")]
    public sealed class AccountServPermissionTests : IDisposable
    {
        private const string AdminUuid = "did:key:z6MkAdminAdminAdminAdminAdminAdminAdminAdmin1";
        private const string ModUuid = "did:key:z6MkModModModModModModModModModModModModMod2";
        private const string AliceUuid = "did:key:z6MkAliceAliceAliceAliceAliceAliceAliceAlice1";
        private const string BobUuid = "did:key:z6MkBobBobBobBobBobBobBobBobBobBobBobBobBob2";
        private const string CarolUuid = "did:key:z6MkCarolCarolCarolCarolCarolCarolCarolCarol3";
        private const string Password = "correct horse battery staple";

        private static readonly string[] EnvironmentNames =
        {
            "ACCOUNTSERV_WEB_SESSION_STATE_PATH",
            "ACCOUNTSERV_WEB_INVITE_STATE_PATH",
            "ACCOUNTSERV_WEB_NOTIFICATION_STATE_PATH",
            "ACCOUNTSERV_WEB_REPORT_STATE_PATH",
            "ACCOUNTSERV_WEB_EVENT_STATE_PATH",
            "ACCOUNTSERV_PERMISSION_STATE_PATH",
            "ACCOUNTSERV_AUDIT_STATE_PATH",
            "ACCOUNTSERV_ADMIN_ACCOUNTS",
            "ACCOUNTSERV_WORLD_SLUG",
            "ACCOUNTSERV_LIBRARY_FOLDER",
            "ACCOUNTSERV_LIBRARY_STATE_PATH",
        };

        private readonly string _directory;
        private readonly string _database;
        private readonly Configuration _savedConfiguration;
        private readonly string _savedConfigurationPath;
        private readonly Dictionary<string, string> _savedEnvironment =
            new Dictionary<string, string>();

        public AccountServPermissionTests()
        {
            _directory = Path.Combine(Path.GetTempPath(),
                "accountserv-permission-tests-" + Guid.NewGuid().ToString("N"));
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
            Environment.SetEnvironmentVariable("ACCOUNTSERV_PERMISSION_STATE_PATH",
                Path.Combine(_directory, "accountserv-permissions.json"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_AUDIT_STATE_PATH",
                Path.Combine(_directory, "accountserv-audit.jsonl"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_ADMIN_ACCOUNTS",
                "admin_01");
            Environment.SetEnvironmentVariable("ACCOUNTSERV_WORLD_SLUG",
                "sankaku");
            Environment.SetEnvironmentVariable("ACCOUNTSERV_LIBRARY_FOLDER",
                Path.Combine(_directory, "defaultlibrary"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_LIBRARY_STATE_PATH",
                Path.Combine(_directory, "accountserv-library.json"));
            BasisNetworking.InitialData.BasisDefaultLibraryLoader
                .LoadedItems.Clear();
            _savedConfiguration = NetworkServer.Configuration;
            _savedConfigurationPath = Configuration.DefaultPathForTests;
            NetworkServer.Configuration = new Configuration
            {
                ServerMotd = "welcome"
            };
            Configuration.DefaultPathForTests =
                Path.Combine(_directory, "config.xml");
            BasisNetworkServer.Security.BasisPlayerModeration
                .ResetForTests();

            PermissionManager.PermissionIntegration.Manager = new FakePermissionManager();
            AccountServWebBridge.ResetSessionsForTests();
            AccountServWebBridge.ResetSocialStateForTests();
            AccountServService.Initialize(_database);
            Register(AdminUuid, "admin_01");
            Register(ModUuid, "mod_01");
            Register(AliceUuid, "alice_01");
            Register(BobUuid, "bob_01");
            Register(CarolUuid, "carol_01");
        }

        public void Dispose()
        {
            AccountServWebBridge.ResetSessionsForTests();
            AccountServWebBridge.ResetSocialStateForTests();
            NetworkServer.Configuration = _savedConfiguration;
            Configuration.DefaultPathForTests = _savedConfigurationPath;
            BasisNetworkServer.Security.BasisPlayerModeration
                .ResetForTests();
            foreach (KeyValuePair<string, string> entry in _savedEnvironment)
                Environment.SetEnvironmentVariable(entry.Key, entry.Value);
            try { Directory.Delete(_directory, true); } catch { }
        }

        [Fact]
        public void EnvironmentAdminGrantsModeratorAndNotifies()
        {
            JsonElement admin = Handle("/internal/roles/get",
                Body("account", "admin_01"), out int status);
            Assert.Equal(200, status);
            Assert.Equal("admin", admin.GetProperty("global").GetString());

            Handle("/internal/roles/set", RoleBody("admin_01", "mod_01",
                "*", "moderator", null), out status);
            Assert.Equal(400, status);

            Handle("/internal/roles/set", RoleBody("admin_01", "mod_01",
                "*", "admin", "promote"), out status);
            Assert.Equal(403, status);

            JsonElement granted = Handle("/internal/roles/set",
                RoleBody("admin_01", "mod_01", "*", "moderator", "daily work"),
                out status);
            Assert.Equal(200, status);
            Assert.True(granted.GetProperty("changed").GetBoolean());

            JsonElement mod = Handle("/internal/roles/get",
                Body("account", "mod_01"), out status);
            Assert.Equal("moderator", mod.GetProperty("global").GetString());

            Handle("/internal/roles/set", RoleBody("mod_01", "alice_01",
                "*", "moderator", "promote"), out status);
            Assert.Equal(403, status);

            JsonElement list = Handle("/internal/roles/list",
                Body("actor", "mod_01"), out status);
            Assert.Equal(200, status);
            Assert.Contains(list.GetProperty("roles").EnumerateArray(),
                role => role.GetProperty("account").GetString() == "admin_01" &&
                        role.GetProperty("source").GetString() == "environment");

            Handle("/internal/roles/list", Body("actor", "alice_01"),
                out status);
            Assert.Equal(403, status);

            string modSession = AccountServWebBridge.IssueSessionInternal(
                "mod_01", "password");
            JsonElement notifications = Handle("/internal/notifications/list",
                Body("sessionToken", modSession), out status);
            Assert.Equal(200, status);
            Assert.Equal("role", notifications.GetProperty("notifications")[0]
                .GetProperty("kind").GetString());
        }

        [Fact]
        public void WorldModeratorIsScopedToThatWorld()
        {
            GrantGlobalModerator();
            Handle("/internal/roles/set", RoleBody("admin_01", "alice_01",
                "sankaku", "moderator", "world work"), out int status);
            Assert.Equal(200, status);

            JsonElement alice = Handle("/internal/roles/get",
                Body("account", "alice_01"), out status);
            Assert.Equal("member", alice.GetProperty("global").GetString());
            Assert.Equal("moderator", alice.GetProperty("worlds")
                .GetProperty("sankaku").GetString());

            Handle("/internal/suspensions/set", SuspensionBody("alice_01",
                "bob_01", "sankaku", 1, "spam"), out status);
            Assert.Equal(200, status);

            Handle("/internal/suspensions/set", SuspensionBody("alice_01",
                "carol_01", "*", 1, "spam"), out status);
            Assert.Equal(403, status);

            Handle("/internal/suspensions/set", SuspensionBody("alice_01",
                "carol_01", "otherworld", 1, "spam"), out status);
            Assert.Equal(403, status);

            Handle("/internal/suspensions/set", SuspensionBody("alice_01",
                "mod_01", "sankaku", 1, "spam"), out status);
            Assert.Equal(403, status);

            Handle("/internal/reports/list", Body("actor", "alice_01"),
                out status);
            Assert.Equal(403, status);

            Handle("/internal/suspensions/set", SuspensionBody("mod_01",
                "carol_01", "otherworld", 24, "spam"), out status);
            Assert.Equal(200, status);

            JsonElement suspensions = Handle("/internal/suspensions/list",
                Body("actor", "alice_01"), out status);
            Assert.Equal(200, status);
            Assert.Single(suspensions.GetProperty("suspensions")
                .EnumerateArray());
        }

        [Fact]
        public void OwnAndLastAdministratorCannotBeRemoved()
        {
            Handle("/internal/roles/set", RoleBody("admin_01", "admin_01",
                "*", "member", "step down"), out int status);
            Assert.Equal(403, status);

            Handle("/internal/roles/set", RoleBody("admin_01", "admin_01",
                "*", "moderator", "step down"), out status);
            Assert.Equal(403, status);

            Environment.SetEnvironmentVariable("ACCOUNTSERV_ADMIN_ACCOUNTS",
                "admin_01,mod_01");
            AccountServWebBridge.ResetSocialStateForTests();
            Handle("/internal/roles/set", RoleBody("admin_01", "mod_01",
                "*", "member", "remove"), out status);
            Assert.Equal(403, status);

            Environment.SetEnvironmentVariable("ACCOUNTSERV_ADMIN_ACCOUNTS",
                null);
            File.WriteAllText(
                Environment.GetEnvironmentVariable(
                    "ACCOUNTSERV_PERMISSION_STATE_PATH"),
                "{\"Version\":1,\"Roles\":[{\"Account\":\"alice_01\"," +
                "\"Scope\":\"*\",\"Role\":\"admin\"}],\"Suspensions\":[]}");
            AccountServWebBridge.ResetSocialStateForTests();
            JsonElement alice = Handle("/internal/roles/get",
                Body("account", "alice_01"), out status);
            Assert.Equal("admin", alice.GetProperty("global").GetString());
            Handle("/internal/roles/set", RoleBody("alice_01", "alice_01",
                "*", "member", "step down"), out status);
            Assert.Equal(403, status);
        }

        [Fact]
        public void SuspensionBlocksIdentifyUntilItExpires()
        {
            DateTime now = new DateTime(2027, 1, 1, 0, 0, 0,
                DateTimeKind.Utc);
            AccountServPermissions.ClockForTests = () => now;
            AccountServService.Logout(BobUuid);

            Handle("/internal/suspensions/set", SuspensionBody("admin_01",
                "bob_01", "*", 1, null), out int status);
            Assert.Equal(400, status);

            JsonElement suspended = Handle("/internal/suspensions/set",
                SuspensionBody("admin_01", "bob_01", "*", 1, "spam"),
                out status);
            Assert.Equal(200, status);
            Assert.False(suspended.GetProperty("suspension")
                .GetProperty("expiresUtc").ValueKind == JsonValueKind.Null);

            Assert.False(Login(BobUuid, "bob_01", out string error));
            Assert.Contains("suspended", error);

            now = now.AddHours(2);
            JsonElement suspensions = Handle("/internal/suspensions/list",
                Body("actor", "admin_01"), out status);
            Assert.Equal(200, status);
            Assert.Empty(suspensions.GetProperty("suspensions")
                .EnumerateArray());
            Assert.True(Login(BobUuid, "bob_01", out error), error);
        }

        [Fact]
        public void WorldSuspensionBlocksOnlyThatWorldServer()
        {
            AccountServService.Logout(AliceUuid);
            AccountServService.Logout(CarolUuid);
            Handle("/internal/suspensions/set", SuspensionBody("admin_01",
                "alice_01", "sankaku", 0, "spam"), out int status);
            Assert.Equal(200, status);
            Handle("/internal/suspensions/set", SuspensionBody("admin_01",
                "carol_01", "otherworld", 0, "spam"), out status);
            Assert.Equal(200, status);

            Assert.False(Login(AliceUuid, "alice_01", out string error));
            Assert.Contains("suspended", error);
            Assert.True(Login(CarolUuid, "carol_01", out error), error);

            Handle("/internal/suspensions/remove", new Dictionary<string, object>
            {
                ["actor"] = "admin_01",
                ["target"] = "alice_01",
                ["scope"] = "sankaku",
            }, out status);
            Assert.Equal(400, status);

            Handle("/internal/suspensions/remove", new Dictionary<string, object>
            {
                ["actor"] = "admin_01",
                ["target"] = "alice_01",
                ["scope"] = "sankaku",
                ["reason"] = "appeal accepted",
            }, out status);
            Assert.Equal(200, status);
            Assert.True(Login(AliceUuid, "alice_01", out error), error);
        }

        [Fact]
        public void ReportsResolveAndAuditIsScoped()
        {
            GrantGlobalModerator();
            string bobSession = AccountServWebBridge.IssueSessionInternal(
                "bob_01", "password");
            Handle("/internal/reports/create", new Dictionary<string, object>
            {
                ["sessionToken"] = bobSession,
                ["account"] = "alice_01",
                ["reason"] = "spam in chat",
            }, out int status);
            Assert.Equal(200, status);

            Handle("/internal/reports/list", Body("actor", "alice_01"),
                out status);
            Assert.Equal(403, status);

            JsonElement reports = Handle("/internal/reports/list",
                Body("actor", "mod_01"), out status);
            Assert.Equal(200, status);
            JsonElement report = reports.GetProperty("reports")[0];
            Assert.Equal("open", report.GetProperty("status").GetString());
            string id = report.GetProperty("id").GetString();

            Handle("/internal/reports/resolve", new Dictionary<string, object>
            {
                ["actor"] = "mod_01",
                ["id"] = id,
            }, out status);
            Assert.Equal(400, status);

            JsonElement resolved = Handle("/internal/reports/resolve",
                new Dictionary<string, object>
                {
                    ["actor"] = "mod_01",
                    ["id"] = id,
                    ["reason"] = "warned",
                }, out status);
            Assert.Equal(200, status);
            Assert.False(resolved.GetProperty("alreadyResolved").GetBoolean());

            reports = Handle("/internal/reports/list",
                Body("actor", "mod_01"), out status);
            Assert.Equal("resolved", reports.GetProperty("reports")[0]
                .GetProperty("status").GetString());

            JsonElement adminAudit = Handle("/internal/audit/list",
                Body("actor", "admin_01"), out status);
            Assert.Equal(200, status);
            Assert.Contains(adminAudit.GetProperty("entries").EnumerateArray(),
                entry => entry.GetProperty("action").GetString() ==
                         "report.resolve");
            Assert.Contains(adminAudit.GetProperty("entries").EnumerateArray(),
                entry => entry.GetProperty("action").GetString() ==
                         "role.grant");

            JsonElement modAudit = Handle("/internal/audit/list",
                Body("actor", "mod_01"), out status);
            Assert.Equal(200, status);
            Assert.All(modAudit.GetProperty("entries").EnumerateArray(),
                entry => Assert.Equal("mod_01",
                    entry.GetProperty("actor").GetString()));

            Handle("/internal/audit/list", Body("actor", "alice_01"),
                out status);
            Assert.Equal(403, status);
        }

        [Fact]
        public void LedgerAndAuditSurviveRestartAndExpire()
        {
            GrantGlobalModerator();
            Handle("/internal/suspensions/set", SuspensionBody("admin_01",
                "bob_01", "*", 0, "spam"), out int status);
            Assert.Equal(200, status);

            AccountServWebBridge.ResetSessionsForTests();
            AccountServWebBridge.ResetSocialStateForTests();
            AccountServService.Initialize(_database);

            JsonElement mod = Handle("/internal/roles/get",
                Body("account", "mod_01"), out status);
            Assert.Equal("moderator", mod.GetProperty("global").GetString());
            JsonElement suspensions = Handle("/internal/suspensions/list",
                Body("actor", "admin_01"), out status);
            Assert.Single(suspensions.GetProperty("suspensions")
                .EnumerateArray());
            Assert.True(AccountServPermissions.IsLoginSuspended("bob_01"));

            DateTime past = DateTime.UtcNow.AddDays(-100);
            AccountServPermissions.ClockForTests = () => past;
            AccountServPermissions.AppendAudit("admin_01", "role.grant",
                "carol_01", "*", "old", string.Empty);
            AccountServPermissions.ClockForTests = null;
            JsonElement audit = Handle("/internal/audit/list",
                Body("actor", "admin_01"), out status);
            Assert.Equal(200, status);
            Assert.DoesNotContain(audit.GetProperty("entries")
                .EnumerateArray(),
                entry => entry.GetProperty("target").GetString() ==
                         "carol_01");
        }

        [Fact]
        public void LibraryHideRespectsOwnerAndModerator()
        {
            GrantGlobalModerator();
            string folder = Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_LIBRARY_FOLDER");
            Directory.CreateDirectory(folder);
            WriteLibraryItem(folder, "avatar_alice.xml",
                "https://example.invalid/alice.bee", 0);
            WriteLibraryItem(folder, "world_unknown.xml",
                "https://example.invalid/unknown.bee", 1);
            WriteLibraryItem(folder, "prop_bob.xml",
                "https://example.invalid/bob.bee", 2);
            AccountServLibrary.RecordUpload("avatar_alice.xml",
                "https://example.invalid/alice.bee", 0, "alice_01");
            AccountServLibrary.RecordUpload("prop_bob.xml",
                "https://example.invalid/bob.bee", 2, "bob_01");

            JsonElement list = Handle("/internal/library/list",
                Body("actor", "bob_01"), out int status);
            Assert.Equal(200, status);
            JsonElement[] items = list.GetProperty("items")
                .EnumerateArray().ToArray();
            Assert.Equal(3, items.Length);
            JsonElement unknown = items.Single(item =>
                item.GetProperty("id").GetString() == "world_unknown.xml");
            Assert.Equal(JsonValueKind.Null,
                unknown.GetProperty("ownerAccount").ValueKind);
            Assert.False(unknown.GetProperty("canHide").GetBoolean());
            Assert.True(items.Single(item =>
                    item.GetProperty("id").GetString() == "prop_bob.xml")
                .GetProperty("canHide").GetBoolean());
            Assert.False(items.Single(item =>
                    item.GetProperty("id").GetString() == "avatar_alice.xml")
                .GetProperty("canHide").GetBoolean());

            Handle("/internal/library/hide", LibraryActionBody("bob_01",
                "avatar_alice.xml", "not mine"), out status);
            Assert.Equal(403, status);
            Handle("/internal/library/hide", LibraryActionBody("bob_01",
                "world_unknown.xml", "unknown owner"), out status);
            Assert.Equal(403, status);
            Handle("/internal/library/hide", LibraryActionBody("alice_01",
                "avatar_alice.xml", null), out status);
            Assert.Equal(400, status);

            JsonElement hidden = Handle("/internal/library/hide",
                LibraryActionBody("alice_01", "avatar_alice.xml", "my item"),
                out status);
            Assert.Equal(200, status);
            Assert.True(hidden.GetProperty("item")
                .GetProperty("hidden").GetBoolean());
            Assert.False(File.Exists(Path.Combine(folder,
                "avatar_alice.xml")));
            Assert.True(File.Exists(Path.Combine(folder, "hidden",
                "avatar_alice.xml")));
            Assert.DoesNotContain(
                BasisNetworking.InitialData.BasisDefaultLibraryLoader
                    .LoadedItems,
                item => item.Url.Contains("alice.bee"));

            list = Handle("/internal/library/list",
                Body("actor", "bob_01"), out status);
            Assert.DoesNotContain(list.GetProperty("items")
                .EnumerateArray(),
                item => item.GetProperty("id").GetString() ==
                        "avatar_alice.xml");
            list = Handle("/internal/library/list",
                Body("actor", "alice_01"), out status);
            Assert.Contains(list.GetProperty("items").EnumerateArray(),
                item => item.GetProperty("id").GetString() ==
                        "avatar_alice.xml" &&
                        item.GetProperty("hidden").GetBoolean());

            Handle("/internal/library/hide", LibraryActionBody("mod_01",
                "world_unknown.xml", "no owner on record"), out status);
            Assert.Equal(200, status);
            Handle("/internal/library/hide", LibraryActionBody("mod_01",
                "prop_bob.xml", "rule violation"), out status);
            Assert.Equal(200, status);

            string bobSession = AccountServWebBridge.IssueSessionInternal(
                "bob_01", "password");
            JsonElement notifications = Handle("/internal/notifications/list",
                Body("sessionToken", bobSession), out status);
            Assert.Equal("library", notifications
                .GetProperty("notifications")[0]
                .GetProperty("kind").GetString());

            JsonElement audit = Handle("/internal/audit/list",
                Body("actor", "admin_01"), out status);
            Assert.Contains(audit.GetProperty("entries").EnumerateArray(),
                entry => entry.GetProperty("action").GetString() ==
                         "library.hide");
        }

        [Fact]
        public void RoleChangesSyncToWorldGroups()
        {
            var manager = PermissionManager.PermissionIntegration.Manager;
            GrantGlobalModerator();
            Assert.True(manager.IsInGroup(ModUuid, "moderator"));
            Assert.False(manager.IsInGroup(ModUuid, "admin"));

            Handle("/internal/roles/set", RoleBody("admin_01", "mod_01",
                "*", "member", "step down"), out int status);
            Assert.Equal(200, status);
            Assert.False(manager.IsInGroup(ModUuid, "moderator"));
            Assert.False(manager.IsInGroup(ModUuid, "admin"));
        }

        [Fact]
        public void WorldGroupsImportIntoLedgerAtStartup()
        {
            var manager = PermissionManager.PermissionIntegration.Manager;
            manager.AddUserToGroup(AliceUuid, "admin");
            manager.AddUserToGroup(BobUuid, "moderator");

            AccountServPermissions.Initialize();

            JsonElement alice = Handle("/internal/roles/get",
                Body("account", "alice_01"), out int status);
            Assert.Equal(200, status);
            Assert.Equal("admin", alice.GetProperty("worlds")
                .GetProperty("sankaku").GetString());
            JsonElement bob = Handle("/internal/roles/get",
                Body("account", "bob_01"), out status);
            Assert.Equal("moderator", bob.GetProperty("worlds")
                .GetProperty("sankaku").GetString());
            Assert.True(manager.IsInGroup(AliceUuid, "admin"));
            Assert.False(manager.IsInGroup(AliceUuid, "moderator"));
        }

        [Fact]
        public void HigherRoleWinsWhenLedgerAndWorldDisagree()
        {
            var manager = PermissionManager.PermissionIntegration.Manager;
            Handle("/internal/roles/set", RoleBody("admin_01", "alice_01",
                "sankaku", "moderator", "daily work"), out int status);
            Assert.Equal(200, status);
            manager.AddUserToGroup(AliceUuid, "admin");

            AccountServPermissions.Initialize();

            JsonElement alice = Handle("/internal/roles/get",
                Body("account", "alice_01"), out status);
            Assert.Equal("admin", alice.GetProperty("worlds")
                .GetProperty("sankaku").GetString());
            Assert.True(manager.IsInGroup(AliceUuid, "admin"));
        }

        [Fact]
        public void ImportedRoleLowersWhenWorldGroupIsRemoved()
        {
            var manager = PermissionManager.PermissionIntegration.Manager;
            manager.AddUserToGroup(AliceUuid, "moderator");
            AccountServPermissions.Initialize();
            manager.RemoveUserFromGroup(AliceUuid, "moderator");

            AccountServPermissions.Initialize();

            JsonElement alice = Handle("/internal/roles/get",
                Body("account", "alice_01"), out int status);
            Assert.Equal(200, status);
            Assert.False(alice.GetProperty("worlds")
                .TryGetProperty("sankaku", out JsonElement _));
            Assert.False(manager.IsInGroup(AliceUuid, "moderator"));
        }

        [Fact]
        public void KickRequiresModeratorAndRefusesSelf()
        {
            GrantGlobalModerator();
            var moderation =
                BasisNetworkServer.Security.BasisPlayerModeration.Kicks;

            Handle("/internal/players/kick", KickBody("alice_01", BobUuid,
                "spam"), out int status);
            Assert.Equal(403, status);
            Assert.Empty(moderation);

            Handle("/internal/players/kick", KickBody("mod_01", BobUuid,
                null), out status);
            Assert.Equal(400, status);
            Assert.Empty(moderation);

            Handle("/internal/players/kick", KickBody("mod_01", ModUuid,
                "self"), out status);
            Assert.Equal(403, status);
            Assert.Empty(moderation);

            JsonElement kicked = Handle("/internal/players/kick",
                KickBody("mod_01", BobUuid, "spam"), out status);
            Assert.Equal(200, status);
            Assert.True(kicked.GetProperty("ok").GetBoolean());
            Assert.Equal(BobUuid, kicked.GetProperty("uuid").GetString());
            Assert.Single(moderation);
            Assert.Equal(BobUuid, moderation[0].Uuid);
            Assert.Equal("spam", moderation[0].Reason);

            JsonElement audit = Handle("/internal/audit/list",
                Body("actor", "admin_01"), out status);
            Assert.Contains(audit.GetProperty("entries").EnumerateArray(),
                entry => entry.GetProperty("action").GetString() ==
                         "player.kick" &&
                         entry.GetProperty("target").GetString() == BobUuid);

            BasisNetworkServer.Security.BasisPlayerModeration
                .KickHandlerForTests = (uuid, reason) => "Player not found.";
            JsonElement missing = Handle("/internal/players/kick",
                KickBody("mod_01", CarolUuid, "spam"), out status);
            Assert.Equal(404, status);
            Assert.Equal("Player not found.",
                missing.GetProperty("error").GetString());

            BasisNetworkServer.Security.BasisPlayerModeration
                .KickHandlerForTests = (uuid, reason) =>
                    "That player is protected.";
            Handle("/internal/players/kick", KickBody("mod_01", CarolUuid,
                "spam"), out status);
            Assert.Equal(403, status);
        }

        [Fact]
        public void MotdReadsForModeratorAndWritesForAdministrator()
        {
            GrantGlobalModerator();

            Handle("/internal/motd/get", Body("actor", "alice_01"),
                out int status);
            Assert.Equal(403, status);

            JsonElement current = Handle("/internal/motd/get",
                Body("actor", "mod_01"), out status);
            Assert.Equal(200, status);
            Assert.Equal("welcome", current.GetProperty("motd").GetString());

            Handle("/internal/motd/set", MotdBody("mod_01", "hello",
                "update"), out status);
            Assert.Equal(403, status);
            Assert.Equal("welcome", NetworkServer.Configuration.ServerMotd);

            Handle("/internal/motd/set", MotdBody("admin_01",
                new string('a', 257), "update"), out status);
            Assert.Equal(400, status);
            Assert.Equal("welcome", NetworkServer.Configuration.ServerMotd);

            Handle("/internal/motd/set", MotdBody("admin_01",
                "hello\tworld", "update"), out status);
            Assert.Equal(400, status);

            JsonElement updated = Handle("/internal/motd/set",
                MotdBody("admin_01", "hello\nworld", "update"), out status);
            Assert.Equal(200, status);
            Assert.True(updated.GetProperty("ok").GetBoolean());
            Assert.Equal("hello\nworld",
                updated.GetProperty("motd").GetString());
            Assert.Equal("hello\nworld",
                NetworkServer.Configuration.ServerMotd);
            Assert.Equal("hello\nworld", File.ReadAllText(
                Configuration.DefaultPathForTests));

            current = Handle("/internal/motd/get", Body("actor", "mod_01"),
                out status);
            Assert.Equal("hello\nworld",
                current.GetProperty("motd").GetString());

            JsonElement audit = Handle("/internal/audit/list",
                Body("actor", "admin_01"), out status);
            Assert.Contains(audit.GetProperty("entries").EnumerateArray(),
                entry => entry.GetProperty("action").GetString() ==
                         "server.motd" &&
                         entry.GetProperty("detail").GetString() ==
                         "hello\nworld");
        }

        [Fact]
        public void LibraryRepublishRestoresHiddenItemForOwner()
        {
            string folder = Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_LIBRARY_FOLDER");
            Directory.CreateDirectory(folder);
            WriteLibraryItem(folder, "avatar_alice.xml",
                "https://example.invalid/alice.bee", 0);
            AccountServLibrary.RecordUpload("avatar_alice.xml",
                "https://example.invalid/alice.bee", 0, "alice_01");
            Handle("/internal/library/hide", LibraryActionBody("alice_01",
                "avatar_alice.xml", "my item"), out int status);
            Assert.Equal(200, status);

            JsonElement list = Handle("/internal/library/list",
                Body("actor", "alice_01"), out status);
            JsonElement hidden = list.GetProperty("items")
                .EnumerateArray().Single();
            Assert.True(hidden.GetProperty("canRepublish").GetBoolean());
            Assert.True(hidden.GetProperty("canDelete").GetBoolean());
            Assert.False(hidden.GetProperty("canHide").GetBoolean());

            Handle("/internal/library/republish",
                LibraryActionBody("bob_01", "avatar_alice.xml", "not mine"),
                out status);
            Assert.Equal(403, status);
            Assert.True(File.Exists(Path.Combine(folder, "hidden",
                "avatar_alice.xml")));

            JsonElement republished = Handle("/internal/library/republish",
                LibraryActionBody("alice_01", "avatar_alice.xml", "back"),
                out status);
            Assert.Equal(200, status);
            Assert.False(republished.GetProperty("alreadyPublished")
                .GetBoolean());
            Assert.False(republished.GetProperty("item")
                .GetProperty("hidden").GetBoolean());
            Assert.True(republished.GetProperty("item")
                .GetProperty("canHide").GetBoolean());
            Assert.False(republished.GetProperty("item")
                .GetProperty("canRepublish").GetBoolean());
            Assert.True(File.Exists(Path.Combine(folder,
                "avatar_alice.xml")));
            Assert.False(File.Exists(Path.Combine(folder, "hidden",
                "avatar_alice.xml")));
            Assert.Contains(
                BasisNetworking.InitialData.BasisDefaultLibraryLoader
                    .LoadedItems,
                item => item.Url.Contains("alice.bee"));

            republished = Handle("/internal/library/republish",
                LibraryActionBody("alice_01", "avatar_alice.xml", "again"),
                out status);
            Assert.Equal(200, status);
            Assert.True(republished.GetProperty("alreadyPublished")
                .GetBoolean());
            Assert.Single(
                BasisNetworking.InitialData.BasisDefaultLibraryLoader
                    .LoadedItems,
                item => item.Url.Contains("alice.bee"));

            JsonElement audit = Handle("/internal/audit/list",
                Body("actor", "admin_01"), out status);
            Assert.Contains(audit.GetProperty("entries").EnumerateArray(),
                entry => entry.GetProperty("action").GetString() ==
                         "library.republish");
        }

        [Fact]
        public void LibraryDeleteNeedsHiddenItemAndOwner()
        {
            string folder = Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_LIBRARY_FOLDER");
            Directory.CreateDirectory(folder);
            WriteLibraryItem(folder, "prop_bob.xml",
                "https://example.invalid/bob.bee", 2);
            AccountServLibrary.RecordUpload("prop_bob.xml",
                "https://example.invalid/bob.bee", 2, "bob_01");

            Handle("/internal/library/delete",
                LibraryActionBody("bob_01", "prop_bob.xml", "remove"),
                out int status);
            Assert.Equal(409, status);
            Assert.True(File.Exists(Path.Combine(folder, "prop_bob.xml")));

            Handle("/internal/library/hide", LibraryActionBody("bob_01",
                "prop_bob.xml", "my item"), out status);
            Assert.Equal(200, status);

            Handle("/internal/library/delete",
                LibraryActionBody("alice_01", "prop_bob.xml", "not mine"),
                out status);
            Assert.Equal(403, status);
            Assert.True(File.Exists(Path.Combine(folder, "hidden",
                "prop_bob.xml")));

            JsonElement deleted = Handle("/internal/library/delete",
                LibraryActionBody("bob_01", "prop_bob.xml", "remove"),
                out status);
            Assert.Equal(200, status);
            Assert.True(deleted.GetProperty("ok").GetBoolean());
            Assert.False(File.Exists(Path.Combine(folder, "prop_bob.xml")));
            Assert.False(File.Exists(Path.Combine(folder, "hidden",
                "prop_bob.xml")));
            Assert.Empty(Directory.GetFiles(Path.Combine(folder, "hidden")));

            JsonElement list = Handle("/internal/library/list",
                Body("actor", "bob_01"), out status);
            Assert.Empty(list.GetProperty("items").EnumerateArray());
            string state = File.ReadAllText(Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_LIBRARY_STATE_PATH"));
            Assert.DoesNotContain("prop_bob.xml", state);

            Handle("/internal/library/delete",
                LibraryActionBody("bob_01", "prop_bob.xml", "again"),
                out status);
            Assert.Equal(404, status);

            JsonElement audit = Handle("/internal/audit/list",
                Body("actor", "admin_01"), out status);
            Assert.Contains(audit.GetProperty("entries").EnumerateArray(),
                entry => entry.GetProperty("action").GetString() ==
                         "library.delete");
        }

        private static Dictionary<string, object> KickBody(string actor,
            string uuid, string reason)
        {
            var body = new Dictionary<string, object>
            {
                ["actor"] = actor,
                ["uuid"] = uuid,
            };
            if (reason != null)
                body["reason"] = reason;
            return body;
        }

        private static Dictionary<string, object> MotdBody(string actor,
            string motd, string reason)
        {
            return new Dictionary<string, object>
            {
                ["actor"] = actor,
                ["motd"] = motd,
                ["reason"] = reason,
            };
        }

        private static void WriteLibraryItem(string folder, string fileName,
            string url, int mode)
        {
            var config =
                new BasisNetworking.InitialData.BasisDefaultLibraryConfiguration
                {
                    Mode = (byte)mode,
                    Url = url,
                    Password = string.Empty
                };
            var serializer = new System.Xml.Serialization.XmlSerializer(
                typeof(BasisNetworking.InitialData
                    .BasisDefaultLibraryConfiguration));
            using (var writer = new StreamWriter(
                Path.Combine(folder, fileName)))
                serializer.Serialize(writer, config);
            BasisNetworking.InitialData.BasisDefaultLibraryLoader
                .LoadedItems.Add(config);
        }

        private static Dictionary<string, object> LibraryActionBody(
            string actor, string id, string reason)
        {
            var body = new Dictionary<string, object>
            {
                ["actor"] = actor,
                ["id"] = id,
            };
            if (reason != null)
                body["reason"] = reason;
            return body;
        }

        private void GrantGlobalModerator()
        {
            Handle("/internal/roles/set", RoleBody("admin_01", "mod_01",
                "*", "moderator", "daily work"), out int status);
            Assert.Equal(200, status);
        }

        private static Dictionary<string, object> Body(string name, string value)
        {
            return new Dictionary<string, object> { [name] = value };
        }

        private static Dictionary<string, object> RoleBody(string actor,
            string target, string scope, string role, string reason)
        {
            var body = new Dictionary<string, object>
            {
                ["actor"] = actor,
                ["target"] = target,
                ["scope"] = scope,
                ["role"] = role,
            };
            if (reason != null)
                body["reason"] = reason;
            return body;
        }

        private static Dictionary<string, object> SuspensionBody(string actor,
            string target, string scope, int hours, string reason)
        {
            var body = new Dictionary<string, object>
            {
                ["actor"] = actor,
                ["target"] = target,
                ["scope"] = scope,
                ["hours"] = hours,
            };
            if (reason != null)
                body["reason"] = reason;
            return body;
        }

        private static void Register(string uuid, string account)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            Derive(Password, salt, out byte[] storedKey, out _);
            Assert.True(AccountServService.RegisterVerifier(
                uuid, account, Convert.ToBase64String(salt),
                Convert.ToBase64String(storedKey), Password.Length,
                out string error), error);
        }

        private static bool Login(string uuid, string account, out string error)
        {
            if (!AccountServService.BeginIdentifyChallenge(uuid, account,
                    out string salt, out string nonce, out error))
                return false;
            return AccountServService.CompleteIdentifyChallenge(
                uuid, account, nonce, Proof(salt, account, nonce), out error);
        }

        private static void Derive(string password, byte[] salt,
            out byte[] storedKey, out byte[] clientKey)
        {
            byte[] salted = Rfc2898DeriveBytes.Pbkdf2(password, salt, 210000,
                HashAlgorithmName.SHA256, 32);
            using (var hmac = new HMACSHA256(salted))
                clientKey = hmac.ComputeHash(Encoding.UTF8.GetBytes("Client Key"));
            storedKey = SHA256.HashData(clientKey);
        }

        private static string Proof(string saltBase64, string account,
            string nonceBase64)
        {
            Derive(Password, Convert.FromBase64String(saltBase64),
                out byte[] storedKey, out byte[] clientKey);
            byte[] input = Encoding.UTF8.GetBytes(
                account.Trim().ToLowerInvariant() +
                AccountServService.ProofSeparator + nonceBase64);
            byte[] signature;
            using (var hmac = new HMACSHA256(storedKey))
                signature = hmac.ComputeHash(input);
            byte[] proof = new byte[32];
            for (int i = 0; i < 32; i++)
                proof[i] = (byte)(clientKey[i] ^ signature[i]);
            return Convert.ToBase64String(proof);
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
