using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Basis.Network.Core;
using BasisPermissions;

namespace BasisAccountServ
{
    internal static class AccountServPermissions
    {
        internal const string GlobalScope = "*";
        internal const int MemberLevel = 0;
        internal const int ModeratorLevel = 1;
        internal const int AdminLevel = 2;

        private static readonly object Gate = new object();
        private static readonly List<RoleEntry> Roles = new List<RoleEntry>();
        private static readonly List<SuspensionEntry> Suspensions =
            new List<SuspensionEntry>();
        private static readonly List<AuditEntry> Audit = new List<AuditEntry>();
        private static readonly HashSet<string> EnvironmentAdmins =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private static bool _loaded;
        private static bool _auditLoaded;
        private static string _statePath;
        private static string _auditPath;
        private static string _worldSlug;

        internal static Func<DateTime> ClockForTests;

        internal sealed class RoleEntry
        {
            public string Account;
            public string Scope;
            public string Role;
            public string Source;
            public string UpdatedBy;
            public string Reason;
            public DateTime? UpdatedUtc;
        }

        internal sealed class SuspensionEntry
        {
            public string Account;
            public string Scope;
            public DateTime CreatedUtc;
            public DateTime? ExpiresUtc;
            public string CreatedBy;
            public string Reason;
        }

        internal sealed class AuditEntry
        {
            public string Id;
            public DateTime CreatedUtc;
            public string Actor;
            public string Action;
            public string Target;
            public string Scope;
            public string Reason;
            public string Detail;
        }

        private sealed class PersistedState
        {
            public int Version { get; set; }
            public List<PersistedRole> Roles { get; set; } =
                new List<PersistedRole>();
            public List<PersistedSuspension> Suspensions { get; set; } =
                new List<PersistedSuspension>();
        }

        private sealed class PersistedRole
        {
            public string Account { get; set; }
            public string Scope { get; set; }
            public string Role { get; set; }
            public string Source { get; set; }
            public string UpdatedBy { get; set; }
            public string Reason { get; set; }
            public DateTime? UpdatedUtc { get; set; }
        }

        private sealed class PersistedSuspension
        {
            public string Account { get; set; }
            public string Scope { get; set; }
            public DateTime CreatedUtc { get; set; }
            public DateTime? ExpiresUtc { get; set; }
            public string CreatedBy { get; set; }
            public string Reason { get; set; }
        }

        private sealed class PersistedAuditEntry
        {
            public string Id { get; set; }
            public DateTime CreatedUtc { get; set; }
            public string Actor { get; set; }
            public string Action { get; set; }
            public string Target { get; set; }
            public string Scope { get; set; }
            public string Reason { get; set; }
            public string Detail { get; set; }
        }

        internal static void Initialize()
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                EnsureAuditLoadedLocked();
                PruneExpiredSuspensionsLocked();
                SyncWithWorldLocked();
            }
        }

        internal static void ResetForTests()
        {
            lock (Gate)
            {
                Roles.Clear();
                Suspensions.Clear();
                Audit.Clear();
                EnvironmentAdmins.Clear();
                _loaded = false;
                _auditLoaded = false;
                _statePath = null;
                _auditPath = null;
                _worldSlug = null;
                ClockForTests = null;
            }
        }

        internal static string WorldSlug
        {
            get
            {
                lock (Gate)
                {
                    EnsureLoadedLocked();
                    return _worldSlug;
                }
            }
        }

        internal static string RoleName(int level)
        {
            if (level >= AdminLevel) return "admin";
            if (level >= ModeratorLevel) return "moderator";
            return "member";
        }

        internal static bool TryParseRole(string role, out int level)
        {
            level = MemberLevel;
            string normalized = (role ?? string.Empty).Trim().ToLowerInvariant();
            if (normalized == "member") { level = MemberLevel; return true; }
            if (normalized == "moderator") { level = ModeratorLevel; return true; }
            if (normalized == "admin") { level = AdminLevel; return true; }
            return false;
        }

        internal static int GlobalLevel(string account)
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                return GlobalLevelLocked(account);
            }
        }

        internal static int EffectiveLevel(string account, string scope)
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                return EffectiveLevelLocked(account, scope);
            }
        }

        internal static bool HasAnyModeratorRole(string account)
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                if (GlobalLevelLocked(account) >= ModeratorLevel)
                    return true;
                return Roles.Any(r => SameAccount(r.Account, account) &&
                    LevelOf(r.Role) >= ModeratorLevel);
            }
        }

        internal static void GetRoles(string account, out string globalRole,
            out Dictionary<string, string> worlds)
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                globalRole = RoleName(GlobalLevelLocked(account));
                worlds = new Dictionary<string, string>();
                foreach (RoleEntry entry in Roles
                    .Where(r => SameAccount(r.Account, account) &&
                                r.Scope != GlobalScope)
                    .OrderBy(r => r.Scope, StringComparer.Ordinal))
                    worlds[entry.Scope] = entry.Role;
            }
        }

        internal static List<RoleEntry> ListRoles()
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                var result = new List<RoleEntry>();
                foreach (string admin in EnvironmentAdmins
                    .OrderBy(a => a, StringComparer.OrdinalIgnoreCase))
                {
                    result.Add(new RoleEntry
                    {
                        Account = admin,
                        Scope = GlobalScope,
                        Role = "admin",
                        Source = "environment",
                        UpdatedBy = string.Empty,
                        Reason = string.Empty,
                        UpdatedUtc = null
                    });
                }
                foreach (RoleEntry entry in Roles
                    .OrderBy(r => r.Scope, StringComparer.Ordinal)
                    .ThenBy(r => r.Account, StringComparer.OrdinalIgnoreCase))
                {
                    if (entry.Scope == GlobalScope &&
                        EnvironmentAdmins.Contains(entry.Account))
                        continue;
                    result.Add(CopyRole(entry));
                }
                return result;
            }
        }

        internal static bool TrySetRole(string actor, string target,
            string scope, string role, string reason,
            out int status, out string error, out bool changed)
        {
            status = 200;
            error = null;
            changed = false;
            int roleLevel;
            if (!TryParseRole(role, out roleLevel))
            {
                status = 400;
                error = "role must be admin, moderator or member.";
                return false;
            }
            string normalizedRole = RoleName(roleLevel);
            lock (Gate)
            {
                EnsureLoadedLocked();
                int actorLevel = EffectiveLevelLocked(actor, scope);
                if (actorLevel < AdminLevel)
                {
                    status = 403;
                    error = "Only an administrator of this scope can change roles.";
                    return false;
                }
                if (roleLevel >= actorLevel)
                {
                    status = 403;
                    error = "You cannot grant a role at or above your own.";
                    return false;
                }
                RoleEntry current = FindRoleLocked(target, scope);
                string currentRole = scope == GlobalScope
                    ? RoleName(GlobalLevelLocked(target))
                    : (current == null ? "member" : current.Role);
                if (SameAccount(actor, target) &&
                    LevelOf(currentRole) >= AdminLevel &&
                    roleLevel < AdminLevel &&
                    (scope == GlobalScope ||
                     (current != null && LevelOf(current.Role) >= AdminLevel)))
                {
                    status = 403;
                    error = "You cannot remove your own administrator role.";
                    return false;
                }
                if (scope == GlobalScope && roleLevel < AdminLevel &&
                    EnvironmentAdmins.Contains(target))
                {
                    status = 403;
                    error = "This administrator is set by ACCOUNTSERV_ADMIN_ACCOUNTS. Remove the account from that setting and restart the server.";
                    return false;
                }
                if (scope == GlobalScope && roleLevel < AdminLevel &&
                    LevelOf(currentRole) >= AdminLevel &&
                    CountGlobalAdminsLocked() <= 1)
                {
                    status = 403;
                    error = "The last server-wide administrator cannot be removed.";
                    return false;
                }
                if (currentRole == normalizedRole &&
                    (scope != GlobalScope || current != null ||
                     normalizedRole == "member"))
                    return true;
                List<RoleEntry> before = Roles.Select(CopyRole).ToList();
                if (roleLevel == MemberLevel)
                {
                    if (current != null)
                        Roles.Remove(current);
                }
                else if (current != null)
                {
                    current.Role = normalizedRole;
                    current.UpdatedBy = actor;
                    current.Reason = reason;
                    current.UpdatedUtc = Now();
                }
                else
                {
                    Roles.Add(new RoleEntry
                    {
                        Account = target,
                        Scope = scope,
                        Role = normalizedRole,
                        Source = "ledger",
                        UpdatedBy = actor,
                        Reason = reason,
                        UpdatedUtc = Now()
                    });
                }
                if (!SaveStateLocked())
                {
                    Roles.Clear();
                    Roles.AddRange(before);
                    status = 500;
                    error = "The role could not be saved.";
                    return false;
                }
                changed = true;
                AppendAuditLocked(actor,
                    roleLevel == MemberLevel ? "role.revoke" : "role.grant",
                    target, scope, reason,
                    currentRole + " -> " + normalizedRole);
                if (scope == GlobalScope || scope == _worldSlug)
                    SyncAccountToWorldLocked(target);
                return true;
            }
        }

        internal static bool TrySetSuspension(string actor, string target,
            string scope, int hours, string reason,
            out int status, out string error, out SuspensionEntry suspension)
        {
            status = 200;
            error = null;
            suspension = null;
            if (hours < 0 || hours > 24 * 366)
            {
                status = 400;
                error = "hours must be 0 (no expiry) or a positive number of hours.";
                return false;
            }
            lock (Gate)
            {
                EnsureLoadedLocked();
                PruneExpiredSuspensionsLocked();
                if (!CanSuspendLocked(actor, target, scope, out status, out error))
                    return false;
                List<SuspensionEntry> before =
                    Suspensions.Select(CopySuspension).ToList();
                SuspensionEntry current = FindSuspensionLocked(target, scope);
                DateTime now = Now();
                var entry = new SuspensionEntry
                {
                    Account = target,
                    Scope = scope,
                    CreatedUtc = now,
                    ExpiresUtc = hours == 0
                        ? (DateTime?)null
                        : now.AddHours(hours),
                    CreatedBy = actor,
                    Reason = reason
                };
                if (current != null)
                    Suspensions.Remove(current);
                Suspensions.Add(entry);
                if (!SaveStateLocked())
                {
                    Suspensions.Clear();
                    Suspensions.AddRange(before);
                    status = 500;
                    error = "The suspension could not be saved.";
                    return false;
                }
                suspension = CopySuspension(entry);
                AppendAuditLocked(actor, "suspension.set", target, scope,
                    reason, hours == 0
                        ? "no expiry"
                        : hours + " hour(s), until " +
                          entry.ExpiresUtc.Value.ToString("o"));
                return true;
            }
        }

        internal static bool TryRemoveSuspension(string actor, string target,
            string scope, string reason,
            out int status, out string error)
        {
            status = 200;
            error = null;
            lock (Gate)
            {
                EnsureLoadedLocked();
                PruneExpiredSuspensionsLocked();
                if (!CanSuspendLocked(actor, target, scope, out status, out error))
                    return false;
                SuspensionEntry current = FindSuspensionLocked(target, scope);
                if (current == null)
                {
                    status = 404;
                    error = "Suspension not found.";
                    return false;
                }
                List<SuspensionEntry> before =
                    Suspensions.Select(CopySuspension).ToList();
                Suspensions.Remove(current);
                if (!SaveStateLocked())
                {
                    Suspensions.Clear();
                    Suspensions.AddRange(before);
                    status = 500;
                    error = "The suspension could not be saved.";
                    return false;
                }
                AppendAuditLocked(actor, "suspension.remove", target, scope,
                    reason, string.Empty);
                return true;
            }
        }

        internal static List<SuspensionEntry> ListSuspensions(string actor)
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                PruneExpiredSuspensionsLocked();
                bool seesAll = GlobalLevelLocked(actor) >= ModeratorLevel;
                return Suspensions
                    .Where(s => seesAll ||
                        EffectiveLevelLocked(actor, s.Scope) >= ModeratorLevel)
                    .OrderBy(s => s.Scope, StringComparer.Ordinal)
                    .ThenBy(s => s.Account, StringComparer.OrdinalIgnoreCase)
                    .Select(CopySuspension)
                    .ToList();
            }
        }

        internal static bool IsLoginSuspended(string account)
        {
            if (string.IsNullOrWhiteSpace(account))
                return false;
            lock (Gate)
            {
                EnsureLoadedLocked();
                PruneExpiredSuspensionsLocked();
                if (FindSuspensionLocked(account, GlobalScope) != null)
                    return true;
                return !string.IsNullOrEmpty(_worldSlug) &&
                    FindSuspensionLocked(account, _worldSlug) != null;
            }
        }

        internal static void AppendAudit(string actor, string action,
            string target, string scope, string reason, string detail)
        {
            lock (Gate)
                AppendAuditLocked(actor, action, target, scope, reason, detail);
        }

        internal static bool TryListAudit(string actor,
            out List<AuditEntry> entries, out int status, out string error)
        {
            entries = null;
            status = 200;
            error = null;
            lock (Gate)
            {
                EnsureLoadedLocked();
                EnsureAuditLoadedLocked();
                PruneAuditLocked();
                bool seesAll = GlobalLevelLocked(actor) >= AdminLevel;
                bool seesOwn = seesAll ||
                    GlobalLevelLocked(actor) >= ModeratorLevel ||
                    Roles.Any(r => SameAccount(r.Account, actor) &&
                        LevelOf(r.Role) >= ModeratorLevel);
                if (!seesOwn)
                {
                    status = 403;
                    error = "Only moderators and administrators can read the audit log.";
                    return false;
                }
                entries = Audit
                    .Where(e => seesAll || SameAccount(e.Actor, actor))
                    .OrderByDescending(e => e.CreatedUtc)
                    .Take(500)
                    .Select(CopyAudit)
                    .ToList();
                return true;
            }
        }

        internal static void SyncFromWorld(string uuid)
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                if (!SyncEnabledLocked())
                    return;
                string account = FindAccountByUuidLocked(uuid);
                if (account == null)
                    return;
                ImportAccountFromWorldLocked(account);
                SyncAccountToWorldLocked(account);
            }
        }

        private static bool SyncEnabledLocked()
        {
            if (string.IsNullOrEmpty(_worldSlug))
                return false;
            string setting = Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_PERMISSIONS_XML_SYNC");
            return !string.Equals((setting ?? string.Empty).Trim(), "0",
                StringComparison.Ordinal);
        }

        private static void SyncWithWorldLocked()
        {
            if (!SyncEnabledLocked())
                return;
            foreach (string account in AccountServService.ListAccounts())
                ImportAccountFromWorldLocked(account);
            foreach (string account in AccountServService.ListAccounts())
                SyncAccountToWorldLocked(account);
        }

        private static string FindAccountByUuidLocked(string uuid)
        {
            if (string.IsNullOrWhiteSpace(uuid))
                return null;
            foreach (string account in AccountServService.ListAccounts())
            {
                string ownerUuid;
                if (AccountServService.TryGetAccountOwnerUuid(account,
                        out ownerUuid) &&
                    string.Equals(ownerUuid, uuid.Trim(),
                        StringComparison.OrdinalIgnoreCase))
                    return account;
            }
            return null;
        }

        private static int WorldLevelLocked(string uuid)
        {
            var manager = PermissionManager.PermissionIntegration.Manager;
            if (manager.IsInGroup(uuid, "admin"))
                return AdminLevel;
            if (manager.IsInGroup(uuid, "moderator"))
                return ModeratorLevel;
            return MemberLevel;
        }

        private static void ImportAccountFromWorldLocked(string account)
        {
            string uuid;
            if (!AccountServService.TryGetAccountOwnerUuid(account, out uuid) ||
                string.IsNullOrWhiteSpace(uuid))
                return;
            int worldLevel = WorldLevelLocked(uuid);
            RoleEntry current = FindRoleLocked(account, _worldSlug);
            int currentLevel = current == null
                ? MemberLevel
                : LevelOf(current.Role);
            if (worldLevel == currentLevel)
                return;
            if (worldLevel < currentLevel &&
                (current == null || current.Source != "permissions.xml"))
                return;
            List<RoleEntry> before = Roles.Select(CopyRole).ToList();
            if (worldLevel == MemberLevel)
            {
                Roles.Remove(current);
            }
            else if (current != null)
            {
                current.Role = RoleName(worldLevel);
                current.Source = "permissions.xml";
                current.UpdatedBy = "permissions.xml";
                current.Reason = "Imported from permissions.xml.";
                current.UpdatedUtc = Now();
            }
            else
            {
                Roles.Add(new RoleEntry
                {
                    Account = account,
                    Scope = _worldSlug,
                    Role = RoleName(worldLevel),
                    Source = "permissions.xml",
                    UpdatedBy = "permissions.xml",
                    Reason = "Imported from permissions.xml.",
                    UpdatedUtc = Now()
                });
            }
            if (!SaveStateLocked())
            {
                Roles.Clear();
                Roles.AddRange(before);
                BNL.LogError("[AccountServ] Permissions: imported role for " +
                             account + " could not be saved.");
                return;
            }
            AppendAuditLocked("permissions.xml", "role.sync.import",
                account, _worldSlug, "Imported from permissions.xml.",
                RoleName(currentLevel) + " -> " + RoleName(worldLevel));
        }

        private static void SyncAccountToWorldLocked(string account)
        {
            if (!SyncEnabledLocked())
                return;
            string uuid;
            if (!AccountServService.TryGetAccountOwnerUuid(account, out uuid) ||
                string.IsNullOrWhiteSpace(uuid))
                return;
            int level = LedgerLevelLocked(account);
            var manager = PermissionManager.PermissionIntegration.Manager;
            if (level >= AdminLevel)
            {
                manager.AddUserToGroup(uuid, "admin");
                manager.RemoveUserFromGroup(uuid, "moderator");
            }
            else if (level >= ModeratorLevel)
            {
                manager.RemoveUserFromGroup(uuid, "admin");
                manager.AddUserToGroup(uuid, "moderator");
            }
            else
            {
                manager.RemoveUserFromGroup(uuid, "admin");
                manager.RemoveUserFromGroup(uuid, "moderator");
            }
        }

        private static int LedgerLevelLocked(string account)
        {
            RoleEntry global = FindRoleLocked(account, GlobalScope);
            RoleEntry world = FindRoleLocked(account, _worldSlug);
            return Math.Max(
                global == null ? MemberLevel : LevelOf(global.Role),
                world == null ? MemberLevel : LevelOf(world.Role));
        }

        private static bool CanSuspendLocked(string actor, string target,
            string scope, out int status, out string error)
        {
            status = 200;
            error = null;
            if (scope == GlobalScope)
            {
                if (GlobalLevelLocked(actor) < AdminLevel)
                {
                    status = 403;
                    error = "Only a server-wide administrator can suspend an account everywhere.";
                    return false;
                }
            }
            else if (EffectiveLevelLocked(actor, scope) < ModeratorLevel)
            {
                status = 403;
                error = "Only a moderator or administrator of this world can suspend accounts in it.";
                return false;
            }
            if (SameAccount(actor, target))
            {
                status = 400;
                error = "You cannot suspend yourself.";
                return false;
            }
            if (EffectiveLevelLocked(target, scope) >=
                EffectiveLevelLocked(actor, scope))
            {
                status = 403;
                error = "You cannot suspend an account with a role at or above your own in this scope.";
                return false;
            }
            return true;
        }

        private static DateTime Now()
        {
            return ClockForTests != null ? ClockForTests() : DateTime.UtcNow;
        }

        private static bool SameAccount(string first, string second)
        {
            return string.Equals((first ?? string.Empty).Trim(),
                (second ?? string.Empty).Trim(),
                StringComparison.OrdinalIgnoreCase);
        }

        private static int LevelOf(string role)
        {
            int level;
            return TryParseRole(role, out level) ? level : MemberLevel;
        }

        private static RoleEntry FindRoleLocked(string account, string scope)
        {
            return Roles.FirstOrDefault(r => SameAccount(r.Account, account) &&
                string.Equals(r.Scope, scope, StringComparison.Ordinal));
        }

        private static SuspensionEntry FindSuspensionLocked(string account,
            string scope)
        {
            return Suspensions.FirstOrDefault(s =>
                SameAccount(s.Account, account) &&
                string.Equals(s.Scope, scope, StringComparison.Ordinal));
        }

        private static int GlobalLevelLocked(string account)
        {
            if (!string.IsNullOrWhiteSpace(account) &&
                EnvironmentAdmins.Contains(account.Trim()))
                return AdminLevel;
            RoleEntry entry = FindRoleLocked(account, GlobalScope);
            return entry == null ? MemberLevel : LevelOf(entry.Role);
        }

        private static int EffectiveLevelLocked(string account, string scope)
        {
            int global = GlobalLevelLocked(account);
            if (string.IsNullOrEmpty(scope) || scope == GlobalScope)
                return global;
            RoleEntry entry = FindRoleLocked(account, scope);
            int world = entry == null ? MemberLevel : LevelOf(entry.Role);
            return Math.Max(global, world);
        }

        private static int CountGlobalAdminsLocked()
        {
            var accounts = new HashSet<string>(EnvironmentAdmins,
                StringComparer.OrdinalIgnoreCase);
            foreach (RoleEntry entry in Roles)
            {
                if (entry.Scope == GlobalScope &&
                    LevelOf(entry.Role) >= AdminLevel)
                    accounts.Add(entry.Account);
            }
            return accounts.Count;
        }

        private static void PruneExpiredSuspensionsLocked()
        {
            DateTime now = Now();
            int removed = Suspensions.RemoveAll(s =>
                s.ExpiresUtc.HasValue && s.ExpiresUtc.Value <= now);
            if (removed > 0)
                SaveStateLocked();
        }

        private static void EnsureLoadedLocked()
        {
            if (_loaded) return;
            _loaded = true;
            _statePath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_PERMISSION_STATE_PATH",
                "accountserv-permissions.json");
            string admins = Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_ADMIN_ACCOUNTS");
            if (!string.IsNullOrWhiteSpace(admins))
            {
                foreach (string name in admins.Split(','))
                {
                    string trimmed = name.Trim();
                    if (trimmed.Length > 0)
                        EnvironmentAdmins.Add(trimmed);
                }
            }
            string worldSlug = Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_WORLD_SLUG");
            _worldSlug = string.IsNullOrWhiteSpace(worldSlug)
                ? null
                : worldSlug.Trim();
            if (!File.Exists(_statePath)) return;
            try
            {
                PersistedState state = JsonSerializer.Deserialize<PersistedState>(
                    File.ReadAllText(_statePath));
                if (state == null) return;
                if (state.Roles != null)
                {
                    foreach (PersistedRole role in state.Roles)
                    {
                        int level;
                        if (role == null ||
                            string.IsNullOrWhiteSpace(role.Account) ||
                            string.IsNullOrWhiteSpace(role.Scope) ||
                            !TryParseRole(role.Role, out level) ||
                            level == MemberLevel)
                            continue;
                        if (FindRoleLocked(role.Account, role.Scope.Trim()) != null)
                            continue;
                        Roles.Add(new RoleEntry
                        {
                            Account = role.Account.Trim(),
                            Scope = role.Scope.Trim(),
                            Role = RoleName(level),
                            Source = string.IsNullOrWhiteSpace(role.Source)
                                ? "ledger"
                                : role.Source.Trim(),
                            UpdatedBy = role.UpdatedBy ?? string.Empty,
                            Reason = role.Reason ?? string.Empty,
                            UpdatedUtc = role.UpdatedUtc
                        });
                    }
                }
                if (state.Suspensions != null)
                {
                    foreach (PersistedSuspension suspension in state.Suspensions)
                    {
                        if (suspension == null ||
                            string.IsNullOrWhiteSpace(suspension.Account) ||
                            string.IsNullOrWhiteSpace(suspension.Scope))
                            continue;
                        if (FindSuspensionLocked(suspension.Account,
                                suspension.Scope.Trim()) != null)
                            continue;
                        Suspensions.Add(new SuspensionEntry
                        {
                            Account = suspension.Account.Trim(),
                            Scope = suspension.Scope.Trim(),
                            CreatedUtc = suspension.CreatedUtc,
                            ExpiresUtc = suspension.ExpiresUtc,
                            CreatedBy = suspension.CreatedBy ?? string.Empty,
                            Reason = suspension.Reason ?? string.Empty
                        });
                    }
                }
                BNL.Log("[AccountServ] Permissions: loaded " + Roles.Count +
                        " role(s) and " + Suspensions.Count +
                        " suspension(s) from " + _statePath + ".");
            }
            catch (Exception ex)
            {
                Roles.Clear();
                Suspensions.Clear();
                string preserved =
                    AccountServStateFile.PreserveBroken(_statePath);
                BNL.LogError("[AccountServ] Permissions: state file " +
                             _statePath + " could not be loaded (" +
                             ex.Message + "); starting with no stored roles." +
                             (preserved == null
                                 ? " The file was left untouched."
                                 : " The unreadable file was moved to " +
                                   preserved + "."));
            }
        }

        private static bool SaveStateLocked()
        {
            if (_statePath == null) return false;
            try
            {
                var state = new PersistedState { Version = 1 };
                foreach (RoleEntry entry in Roles)
                {
                    state.Roles.Add(new PersistedRole
                    {
                        Account = entry.Account,
                        Scope = entry.Scope,
                        Role = entry.Role,
                        Source = entry.Source,
                        UpdatedBy = entry.UpdatedBy,
                        Reason = entry.Reason,
                        UpdatedUtc = entry.UpdatedUtc
                    });
                }
                foreach (SuspensionEntry entry in Suspensions)
                {
                    state.Suspensions.Add(new PersistedSuspension
                    {
                        Account = entry.Account,
                        Scope = entry.Scope,
                        CreatedUtc = entry.CreatedUtc,
                        ExpiresUtc = entry.ExpiresUtc,
                        CreatedBy = entry.CreatedBy,
                        Reason = entry.Reason
                    });
                }
                AccountServStateFile.WriteAtomic(_statePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Permissions: state file " +
                             _statePath + " could not be saved: " +
                             ex.Message);
                return false;
            }
        }

        private static void EnsureAuditLoadedLocked()
        {
            if (_auditLoaded) return;
            _auditLoaded = true;
            _auditPath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_AUDIT_STATE_PATH",
                "accountserv-audit.jsonl");
            if (!File.Exists(_auditPath)) return;
            try
            {
                foreach (string line in File.ReadAllLines(_auditPath))
                {
                    if (string.IsNullOrWhiteSpace(line))
                        continue;
                    PersistedAuditEntry entry;
                    try
                    {
                        entry = JsonSerializer.Deserialize<PersistedAuditEntry>(line);
                    }
                    catch
                    {
                        continue;
                    }
                    if (entry == null || string.IsNullOrEmpty(entry.Id) ||
                        string.IsNullOrEmpty(entry.Actor) ||
                        string.IsNullOrEmpty(entry.Action))
                        continue;
                    Audit.Add(new AuditEntry
                    {
                        Id = entry.Id,
                        CreatedUtc = entry.CreatedUtc,
                        Actor = entry.Actor,
                        Action = entry.Action,
                        Target = entry.Target ?? string.Empty,
                        Scope = entry.Scope ?? string.Empty,
                        Reason = entry.Reason ?? string.Empty,
                        Detail = entry.Detail ?? string.Empty
                    });
                }
                PruneAuditLocked();
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Permissions: audit file " +
                             _auditPath + " could not be loaded (" +
                             ex.Message + ").");
            }
        }

        private static void AppendAuditLocked(string actor, string action,
            string target, string scope, string reason, string detail)
        {
            EnsureLoadedLocked();
            EnsureAuditLoadedLocked();
            var entry = new AuditEntry
            {
                Id = NewId(),
                CreatedUtc = Now(),
                Actor = actor ?? string.Empty,
                Action = action ?? string.Empty,
                Target = target ?? string.Empty,
                Scope = scope ?? string.Empty,
                Reason = reason ?? string.Empty,
                Detail = detail ?? string.Empty
            };
            Audit.Add(entry);
            try
            {
                string directory = Path.GetDirectoryName(_auditPath);
                if (!string.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);
                string line = JsonSerializer.Serialize(new PersistedAuditEntry
                {
                    Id = entry.Id,
                    CreatedUtc = entry.CreatedUtc,
                    Actor = entry.Actor,
                    Action = entry.Action,
                    Target = entry.Target,
                    Scope = entry.Scope,
                    Reason = entry.Reason,
                    Detail = entry.Detail
                });
                File.AppendAllText(_auditPath, line + "\n",
                    new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Permissions: audit file " +
                             _auditPath + " could not be appended: " +
                             ex.Message);
            }
            PruneAuditLocked();
        }

        private static void PruneAuditLocked()
        {
            DateTime cutoff = Now().AddDays(-90);
            int removed = Audit.RemoveAll(e => e.CreatedUtc <= cutoff);
            if (removed == 0 || _auditPath == null)
                return;
            try
            {
                var builder = new StringBuilder();
                foreach (AuditEntry entry in Audit
                    .OrderBy(e => e.CreatedUtc))
                {
                    builder.Append(JsonSerializer.Serialize(
                        new PersistedAuditEntry
                        {
                            Id = entry.Id,
                            CreatedUtc = entry.CreatedUtc,
                            Actor = entry.Actor,
                            Action = entry.Action,
                            Target = entry.Target,
                            Scope = entry.Scope,
                            Reason = entry.Reason,
                            Detail = entry.Detail
                        }));
                    builder.Append("\n");
                }
                AccountServStateFile.WriteAtomic(_auditPath,
                    builder.ToString());
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Permissions: audit file " +
                             _auditPath + " could not be pruned: " +
                             ex.Message);
            }
        }

        private static string NewId()
        {
            byte[] random = new byte[16];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                rng.GetBytes(random);
            return AccountServEquivalence.Base64UrlEncode(random);
        }

        private static RoleEntry CopyRole(RoleEntry entry)
        {
            return new RoleEntry
            {
                Account = entry.Account,
                Scope = entry.Scope,
                Role = entry.Role,
                Source = entry.Source,
                UpdatedBy = entry.UpdatedBy,
                Reason = entry.Reason,
                UpdatedUtc = entry.UpdatedUtc
            };
        }

        private static SuspensionEntry CopySuspension(SuspensionEntry entry)
        {
            return new SuspensionEntry
            {
                Account = entry.Account,
                Scope = entry.Scope,
                CreatedUtc = entry.CreatedUtc,
                ExpiresUtc = entry.ExpiresUtc,
                CreatedBy = entry.CreatedBy,
                Reason = entry.Reason
            };
        }

        private static AuditEntry CopyAudit(AuditEntry entry)
        {
            return new AuditEntry
            {
                Id = entry.Id,
                CreatedUtc = entry.CreatedUtc,
                Actor = entry.Actor,
                Action = entry.Action,
                Target = entry.Target,
                Scope = entry.Scope,
                Reason = entry.Reason,
                Detail = entry.Detail
            };
        }
    }
}
