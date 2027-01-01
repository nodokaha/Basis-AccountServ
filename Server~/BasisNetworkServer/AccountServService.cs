using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text;
using Basis.Network.Core;
using BasisPermissions;

namespace BasisAccountServ
{
    /// <summary>
    /// Minimal account backend. Callers must supply the UUID obtained from Basis'
    /// authenticated peer identity API; never pass a UUID received from a client.
    /// </summary>
    public static class AccountServService
    {
        private const int SaltSize = 16;
        private const int HashSize = 32;
        private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(15);

        /// <summary>
        /// Separator between the normalized account name and the nonce in the proof input.
        /// This is the two characters backslash and 'n' (not a newline) and MUST match
        /// AccountServClientProtocol.ProofSeparator, otherwise every Identify fails.
        /// </summary>
        internal const string ProofSeparator = "\\n";
        private static readonly object Gate = new object();
        private static readonly Dictionary<string, AccountRecord> Accounts =
            new Dictionary<string, AccountRecord>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, SessionRecord> Sessions =
            new Dictionary<string, SessionRecord>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, FailureRecord> Failures =
            new Dictionary<string, FailureRecord>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, ChallengeRecord> Challenges =
            new Dictionary<string, ChallengeRecord>(StringComparer.OrdinalIgnoreCase);

        private static string _databasePath = "config/accountserv.db";

        internal static string DatabasePath
        {
            get { return _databasePath; }
        }
        private static int _minimumPasswordLength = 12;
        private static int _maximumFailedLogins = 5;
        private static int _lockoutSeconds = 300;
        private static int _sessionLifetimeMinutes = 1440;
        private static int _maximumAccountsPerIdentity = 1;
        private static bool _initialized;

        public static void Initialize(
            string databasePath,
            int minimumPasswordLength = 12,
            int maximumFailedLogins = 5,
            int lockoutSeconds = 300,
            int sessionLifetimeMinutes = 1440,
            int maximumAccountsPerIdentity = 1)
        {
            if (string.IsNullOrWhiteSpace(databasePath))
                throw new ArgumentException("Database path is required.", nameof(databasePath));

            lock (Gate)
            {
                _databasePath = databasePath;
                _minimumPasswordLength = Math.Max(8, minimumPasswordLength);
                _maximumFailedLogins = Math.Max(1, maximumFailedLogins);
                _lockoutSeconds = Math.Max(1, lockoutSeconds);
                _sessionLifetimeMinutes = Math.Max(1, sessionLifetimeMinutes);
                _maximumAccountsPerIdentity = Math.Max(1, maximumAccountsPerIdentity);

                Accounts.Clear();
                Sessions.Clear();
                Failures.Clear();
                Challenges.Clear();

                string directory = Path.GetDirectoryName(_databasePath);
                if (!string.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);

                if (File.Exists(_databasePath))
                {
                    string json = File.ReadAllText(_databasePath);
                    AccountDatabase database = JsonSerializer.Deserialize<AccountDatabase>(json);
                    if (database != null && database.Accounts != null)
                    {
                        foreach (AccountRecord account in database.Accounts)
                        {
                            if (account == null || string.IsNullOrWhiteSpace(account.Name))
                                continue;
                            if (account.Friends == null)
                                account.Friends = new List<string>();
                            if (account.Blocks == null)
                                account.Blocks = new List<string>();
                            if (account.DisplayName == null)
                                account.DisplayName = string.Empty;
                            if (account.Bio == null)
                                account.Bio = string.Empty;
                            if (account.AvatarName == null)
                                account.AvatarName = string.Empty;
                            Accounts[NormalizeName(account.Name)] = account;
                        }
                    }
                }

                _initialized = true;
            }
        }

        /// <summary>
        /// Registers a client-generated SCRAM-style stored key. The password itself never crosses
        /// the network; the client derives the stored key from its password and random salt.
        /// </summary>
        public static bool RegisterVerifier(
            string authenticatedUuid,
            string accountName,
            string saltBase64,
            string storedKeyBase64,
            int claimedPasswordLength,
            out string error)
        {
            error = null;
            if (!IsValidIdentity(authenticatedUuid)) { error = "A verified Basis identity is required."; return false; }
            if (!IsValidAccountName(accountName)) { error = "Account name must be 3-24 ASCII characters (letters, digits, underscore, or hyphen)."; return false; }
            if (claimedPasswordLength < _minimumPasswordLength || claimedPasswordLength > 256)
            {
                error = "Password length must be within the configured minimum and 256 characters.";
                return false;
            }

            byte[] salt;
            byte[] verifier;
            try
            {
                salt = Convert.FromBase64String(saltBase64 ?? string.Empty);
                verifier = Convert.FromBase64String(storedKeyBase64 ?? string.Empty);
            }
            catch
            {
                error = "Invalid registration verifier.";
                return false;
            }
            if (salt.Length != SaltSize || verifier.Length != HashSize)
            {
                error = "Invalid registration verifier.";
                return false;
            }

            lock (Gate)
            {
                EnsureInitialized();
                string key = NormalizeName(accountName);
                if (Accounts.ContainsKey(key)) { error = "Account name is already registered."; return false; }
                if (CountAccountsOwnedBy_NoLock(authenticatedUuid.Trim()) >= _maximumAccountsPerIdentity)
                {
                    error = "This Basis identity has reached the maximum number of accounts.";
                    return false;
                }

                if (!TryAddAccount_NoLock(key, new AccountRecord
                {
                    Name = accountName.Trim(),
                    OwnerUuid = authenticatedUuid.Trim(),
                    Salt = Convert.ToBase64String(salt),
                    PasswordHash = Convert.ToBase64String(verifier),
                    CredentialVersion = 2,
                    CreatedUtc = DateTime.UtcNow
                }, out error))
                    return false;
                Sessions[authenticatedUuid.Trim()] = NewSession(accountName);
                return true;
            }
        }

        /// <summary>
        /// Starts a one-time challenge for password identification. The server returns only
        /// the stored salt and a random nonce; it never asks the client to transmit its password.
        /// </summary>
        public static bool BeginIdentifyChallenge(
            string authenticatedUuid,
            string accountName,
            out string saltBase64,
            out string nonceBase64,
            out string error)
        {
            saltBase64 = null;
            nonceBase64 = null;
            error = null;
            if (!IsValidIdentity(authenticatedUuid) || string.IsNullOrWhiteSpace(accountName))
            {
                error = "Invalid account or password.";
                return false;
            }

            lock (Gate)
            {
                EnsureInitialized();
                PruneExpired_NoLock();
                string uuid = authenticatedUuid.Trim();
                if (IsLocked_NoLock(uuid))
                {
                    error = "Login temporarily locked. Try again later.";
                    return false;
                }

                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account) ||
                    !string.Equals(account.OwnerUuid, uuid, StringComparison.OrdinalIgnoreCase))
                {
                    RecordFailure_NoLock(uuid);
                    error = "Invalid account or password.";
                    return false;
                }

                if (!UpgradeLegacyCredential_NoLock(account))
                {
                    error = "Stored account credentials are invalid. Contact the server administrator.";
                    return false;
                }

                if (AccountServPermissions.IsLoginSuspended(account.Name))
                {
                    error = "This account is suspended.";
                    return false;
                }

                byte[] nonce = new byte[32];
                using (RandomNumberGenerator random = RandomNumberGenerator.Create())
                    random.GetBytes(nonce);

                nonceBase64 = Convert.ToBase64String(nonce);
                saltBase64 = account.Salt;
                Challenges[uuid] = new ChallengeRecord
                {
                    AccountName = NormalizeName(accountName),
                    Nonce = nonceBase64,
                    ExpiresUtc = DateTime.UtcNow.AddMinutes(1)
                };
                return true;
            }
        }

        /// <summary>
        /// Verifies a SCRAM-style client proof derived from the client's PBKDF2 credential. Each challenge is
        /// single-use and expires after one minute.
        /// </summary>
        public static bool CompleteIdentifyChallenge(
            string authenticatedUuid,
            string accountName,
            string nonceBase64,
            string proofBase64,
            out string error)
        {
            error = null;
            if (!IsValidIdentity(authenticatedUuid) || string.IsNullOrWhiteSpace(accountName))
            {
                error = "Invalid account or password.";
                return false;
            }

            lock (Gate)
            {
                EnsureInitialized();
                string uuid = authenticatedUuid.Trim();
                if (IsLocked_NoLock(uuid))
                {
                    Challenges.Remove(uuid);
                    error = "Login temporarily locked. Try again later.";
                    return false;
                }

                if (!Challenges.TryGetValue(uuid, out ChallengeRecord challenge))
                {
                    error = "Login challenge expired. Please try again.";
                    return false;
                }
                Challenges.Remove(uuid);

                if (challenge.ExpiresUtc <= DateTime.UtcNow ||
                    !string.Equals(challenge.AccountName, NormalizeName(accountName), StringComparison.Ordinal) ||
                    !string.Equals(challenge.Nonce, nonceBase64, StringComparison.Ordinal) ||
                    !Accounts.TryGetValue(challenge.AccountName, out AccountRecord account) ||
                    !string.Equals(account.OwnerUuid, uuid, StringComparison.OrdinalIgnoreCase))
                {
                    RecordFailure_NoLock(uuid);
                    error = "Invalid account or password.";
                    return false;
                }

                byte[] storedKey;
                byte[] suppliedProof;
                byte[] nonce;
                try
                {
                    storedKey = Convert.FromBase64String(account.PasswordHash);
                    suppliedProof = Convert.FromBase64String(proofBase64 ?? string.Empty);
                    nonce = Convert.FromBase64String(nonceBase64 ?? string.Empty);
                }
                catch
                {
                    RecordFailure_NoLock(uuid);
                    error = "Invalid account or password.";
                    return false;
                }

                if (storedKey.Length != HashSize || suppliedProof.Length != HashSize || nonce.Length != 32)
                {
                    RecordFailure_NoLock(uuid);
                    error = "Invalid account or password.";
                    return false;
                }

                byte[] proofInput = Encoding.UTF8.GetBytes(challenge.AccountName + ProofSeparator + challenge.Nonce);
                byte[] signature;
                using (var hmac = new HMACSHA256(storedKey))
                    signature = hmac.ComputeHash(proofInput);

                byte[] clientKey = new byte[HashSize];
                for (int i = 0; i < HashSize; i++)
                    clientKey[i] = (byte)(suppliedProof[i] ^ signature[i]);

                byte[] computedStoredKey;
                using (SHA256 sha = SHA256.Create())
                    computedStoredKey = sha.ComputeHash(clientKey);

                if (!CryptographicOperations.FixedTimeEquals(computedStoredKey, storedKey))
                {
                    RecordFailure_NoLock(uuid);
                    error = "Invalid account or password.";
                    return false;
                }

                if (AccountServPermissions.IsLoginSuspended(account.Name))
                {
                    error = "This account is suspended.";
                    return false;
                }

                Failures.Remove(uuid);
                Sessions[uuid] = NewSession(account.Name);
                return true;
            }
        }

        public static bool IsIdentified(string authenticatedUuid)
        {
            if (!IsValidIdentity(authenticatedUuid)) return false;
            lock (Gate)
            {
                EnsureInitialized();
                string uuid = authenticatedUuid.Trim();
                if (!Sessions.TryGetValue(uuid, out SessionRecord session))
                    return false;
                if (session.ExpiresUtc <= DateTime.UtcNow)
                {
                    Sessions.Remove(uuid);
                    return false;
                }
                return !AccountServPermissions.IsLoginSuspended(
                    session.AccountName);
            }
        }

        public static string GetIdentifiedAccount(string authenticatedUuid)
        {
            if (!IsValidIdentity(authenticatedUuid)) return null;
            lock (Gate)
            {
                string uuid = authenticatedUuid.Trim();
                if (!Sessions.TryGetValue(uuid, out SessionRecord session))
                    return null;
                if (session.ExpiresUtc <= DateTime.UtcNow)
                {
                    Sessions.Remove(uuid);
                    return null;
                }
                if (AccountServPermissions.IsLoginSuspended(
                        session.AccountName))
                    return null;
                return session.AccountName;
            }
        }

        public static void Logout(string authenticatedUuid)
        {
            if (string.IsNullOrWhiteSpace(authenticatedUuid)) return;
            lock (Gate) Sessions.Remove(authenticatedUuid.Trim());
        }

        /// <summary>
        /// Operator role changes are only allowed to a UUID already in Basis' admin group.
        /// Roles are stored in Basis' existing permission manager, not a parallel ACL.
        /// </summary>
        public static bool SetOperatorRole(string actorUuid, string targetUuid, string role, out string error)
        {
            error = null;
            if (!IsValidIdentity(actorUuid) || !IsValidTargetIdentity(targetUuid))
            {
                error = "Verified actor and target identities are required.";
                return false;
            }
            actorUuid = actorUuid.Trim();
            targetUuid = targetUuid.Trim();

            lock (Gate)
            {
                EnsureInitialized();
                if (!PermissionManager.PermissionIntegration.Manager.IsInGroup(actorUuid, "admin"))
                {
                    error = "Only existing Basis administrators can manage AccountServ roles.";
                    return false;
                }

                string normalizedRole = (role ?? "").Trim().ToLowerInvariant();
                if (string.Equals(actorUuid, targetUuid, StringComparison.OrdinalIgnoreCase) &&
                    normalizedRole != "admin")
                {
                    error = "Administrators cannot remove their own admin role. Ask another administrator.";
                    return false;
                }

                if (normalizedRole == "admin")
                    PermissionManager.PermissionIntegration.Manager.AddUserToGroup(targetUuid, "admin");
                else if (normalizedRole == "moderator")
                {
                    PermissionManager.PermissionIntegration.Manager.RemoveUserFromGroup(targetUuid, "admin");
                    PermissionManager.PermissionIntegration.Manager.AddUserToGroup(targetUuid, "moderator");
                }
                else if (normalizedRole == "none")
                {
                    PermissionManager.PermissionIntegration.Manager.RemoveUserFromGroup(targetUuid, "admin");
                    PermissionManager.PermissionIntegration.Manager.RemoveUserFromGroup(targetUuid, "moderator");
                }
                else
                {
                    error = "Role must be admin, moderator, or none.";
                    return false;
                }
                BNL.Log("[AccountServ] Audit: " + actorUuid + " set role of " + targetUuid + " to " + normalizedRole + ".");
                return true;
            }
        }

        public static IReadOnlyCollection<string> ListAccounts()
        {
            lock (Gate)
            {
                EnsureInitialized();
                return Accounts.Values.Select(a => a.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray();
            }
        }

public static IReadOnlyCollection<string> SearchAccounts(string query, string excludeAccount, int limit)
        {
            if (string.IsNullOrWhiteSpace(query) || query.Trim().Length < 2)
                return Array.Empty<string>();
            string needle = NormalizeName(query);
            string exclude = string.IsNullOrWhiteSpace(excludeAccount) ? null : NormalizeName(excludeAccount);
            lock (Gate)
            {
                EnsureInitialized();
                return Accounts.Values
                    .Where(a => NormalizeName(a.Name).Contains(needle))
                    .Where(a => exclude == null || NormalizeName(a.Name) != exclude)
                    .Select(a => a.Name)
                    .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                    .Take(Math.Clamp(limit, 1, 20))
                    .ToArray();
            }
        }

        public static IReadOnlyCollection<string> ListFriends(string accountName)
        {
            lock (Gate)
            {
                EnsureInitialized();
                if (string.IsNullOrWhiteSpace(accountName) ||
                    !Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account) ||
                    account.Friends == null)
                    return Array.Empty<string>();
                return account.Friends
                    .Where(f => Accounts.ContainsKey(NormalizeName(f)))
                    .Select(f => Accounts[NormalizeName(f)].Name)
                    .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
            }
        }

        public static bool TryGetCanonicalAccountName(string accountName, out string canonicalName)
        {
            canonicalName = null;
            if (string.IsNullOrWhiteSpace(accountName)) return false;
            lock (Gate)
            {
                EnsureInitialized();
                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                    return false;
                canonicalName = account.Name;
                return true;
            }
        }

        public static IReadOnlyCollection<FriendPresenceTarget> ListFriendPresenceTargets(string accountName)
        {
            lock (Gate)
            {
                EnsureInitialized();
                if (string.IsNullOrWhiteSpace(accountName) ||
                    !Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account) ||
                    account.Friends == null)
                    return Array.Empty<FriendPresenceTarget>();
                return account.Friends
                    .Where(f => Accounts.ContainsKey(NormalizeName(f)))
                    .Select(f => Accounts[NormalizeName(f)])
                    .Where(f => !string.IsNullOrWhiteSpace(f.OwnerUuid))
                    .Where(f => !IsBlockedBetween_NoLock(account, f))
                    .GroupBy(f => NormalizeName(f.Name))
                    .Select(g => g.First())
                    .Select(f => new FriendPresenceTarget { Account = f.Name, Uuid = f.OwnerUuid })
                    .OrderBy(t => t.Account, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
            }
        }

        public static bool AddFriend(string accountName, string friendName, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(accountName) || string.IsNullOrWhiteSpace(friendName))
            {
                error = "Account name is required.";
                return false;
            }
            if (NormalizeName(accountName) == NormalizeName(friendName))
            {
                error = "You cannot add yourself.";
                return false;
            }
            lock (Gate)
            {
                EnsureInitialized();
                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                {
                    error = "Account not found.";
                    return false;
                }
                if (!Accounts.TryGetValue(NormalizeName(friendName), out AccountRecord friend))
                {
                    error = "Account not found.";
                    return false;
                }
                if (IsBlockedBetween_NoLock(account, friend))
                {
                    error = "This account cannot be added.";
                    return false;
                }
                if (account.Friends == null) account.Friends = new List<string>();
                if (account.Friends.Any(f => NormalizeName(f) == NormalizeName(friend.Name)))
                    return true;
                account.Friends.Add(friend.Name);
                try
                {
                    Save_NoLock();
                    return true;
                }
                catch (Exception exception)
                {
                    account.Friends.Remove(friend.Name);
                    BNL.LogError("[AccountServ] Failed to save the account database: " + exception.Message);
                    error = "The account database could not be saved. Contact the server administrator.";
                    return false;
                }
            }
        }

        public static bool RemoveFriend(string accountName, string friendName, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(accountName) || string.IsNullOrWhiteSpace(friendName))
            {
                error = "Account name is required.";
                return false;
            }
            lock (Gate)
            {
                EnsureInitialized();
                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                {
                    error = "Account not found.";
                    return false;
                }
                if (account.Friends == null) account.Friends = new List<string>();
                string existing = account.Friends.FirstOrDefault(
                    f => NormalizeName(f) == NormalizeName(friendName));
                if (existing == null)
                    return true;
                account.Friends.Remove(existing);
                try
                {
                    Save_NoLock();
                    return true;
                }
                catch (Exception exception)
                {
                    account.Friends.Add(existing);
                    BNL.LogError("[AccountServ] Failed to save the account database: " + exception.Message);
                    error = "The account database could not be saved. Contact the server administrator.";
                    return false;
                }
            }
        }

        public static bool TryGetProfile(string accountName, out AccountProfile profile)
        {
            profile = null;
            if (string.IsNullOrWhiteSpace(accountName)) return false;
            lock (Gate)
            {
                EnsureInitialized();
                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                    return false;
                profile = new AccountProfile
                {
                    Account = account.Name,
                    DisplayName = account.DisplayName ?? string.Empty,
                    Bio = account.Bio ?? string.Empty,
                    AvatarName = account.AvatarName ?? string.Empty,
                    Visibility = NormalizeProfileVisibility(account.ProfileVisibility)
                };
                return true;
            }
        }

        public static string NormalizeProfileVisibility(string visibility)
        {
            string value = (visibility ?? string.Empty).Trim().ToLowerInvariant();
            return value == "public" || value == "private" ? value : "friends";
        }

        public static bool UpdateProfile(string accountName, string displayName,
            string bio, string avatarName, string visibility, out string error)
        {
            error = null;
            displayName = (displayName ?? string.Empty).Trim();
            bio = (bio ?? string.Empty).Trim();
            avatarName = (avatarName ?? string.Empty).Trim();
            visibility = NormalizeProfileVisibility(visibility);
            if (!IsValidProfileText(displayName, 64, false))
            {
                error = "Display name must be at most 64 characters without control characters.";
                return false;
            }
            if (!IsValidProfileText(bio, 500, true))
            {
                error = "Bio must be at most 500 characters without control characters.";
                return false;
            }
            if (!IsValidProfileText(avatarName, 128, false))
            {
                error = "Avatar name must be at most 128 characters without control characters.";
                return false;
            }
            lock (Gate)
            {
                EnsureInitialized();
                if (string.IsNullOrWhiteSpace(accountName) ||
                    !Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                {
                    error = "Account not found.";
                    return false;
                }
                string oldDisplayName = account.DisplayName;
                string oldBio = account.Bio;
                string oldAvatarName = account.AvatarName;
                string oldVisibility = account.ProfileVisibility;
                account.DisplayName = displayName;
                account.Bio = bio;
                account.AvatarName = avatarName;
                account.ProfileVisibility = visibility;
                try
                {
                    Save_NoLock();
                    return true;
                }
                catch (Exception exception)
                {
                    account.DisplayName = oldDisplayName;
                    account.Bio = oldBio;
                    account.AvatarName = oldAvatarName;
                    account.ProfileVisibility = oldVisibility;
                    BNL.LogError("[AccountServ] Failed to save the account database: " + exception.Message);
                    error = "The account database could not be saved. Contact the server administrator.";
                    return false;
                }
            }
        }

        public static IReadOnlyCollection<string> ListBlocks(string accountName)
        {
            lock (Gate)
            {
                EnsureInitialized();
                if (string.IsNullOrWhiteSpace(accountName) ||
                    !Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account) ||
                    account.Blocks == null)
                    return Array.Empty<string>();
                return account.Blocks
                    .Where(b => Accounts.ContainsKey(NormalizeName(b)))
                    .Select(b => Accounts[NormalizeName(b)].Name)
                    .GroupBy(b => NormalizeName(b))
                    .Select(g => g.First())
                    .OrderBy(b => b, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
            }
        }

        public static bool AddBlock(string accountName, string blockedName, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(accountName) || string.IsNullOrWhiteSpace(blockedName))
            {
                error = "Account name is required.";
                return false;
            }
            if (NormalizeName(accountName) == NormalizeName(blockedName))
            {
                error = "You cannot block yourself.";
                return false;
            }
            lock (Gate)
            {
                EnsureInitialized();
                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                {
                    error = "Account not found.";
                    return false;
                }
                if (!Accounts.TryGetValue(NormalizeName(blockedName), out AccountRecord blocked))
                {
                    error = "Account not found.";
                    return false;
                }
                if (account.Blocks == null) account.Blocks = new List<string>();
                if (account.Blocks.Any(b => NormalizeName(b) == NormalizeName(blocked.Name)))
                    return true;
                account.Blocks.Add(blocked.Name);
                try
                {
                    Save_NoLock();
                    return true;
                }
                catch (Exception exception)
                {
                    account.Blocks.Remove(blocked.Name);
                    BNL.LogError("[AccountServ] Failed to save the account database: " + exception.Message);
                    error = "The account database could not be saved. Contact the server administrator.";
                    return false;
                }
            }
        }

        public static bool RemoveBlock(string accountName, string blockedName, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(accountName) || string.IsNullOrWhiteSpace(blockedName))
            {
                error = "Account name is required.";
                return false;
            }
            lock (Gate)
            {
                EnsureInitialized();
                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                {
                    error = "Account not found.";
                    return false;
                }
                if (account.Blocks == null) account.Blocks = new List<string>();
                string existing = account.Blocks.FirstOrDefault(
                    b => NormalizeName(b) == NormalizeName(blockedName));
                if (existing == null)
                    return true;
                account.Blocks.Remove(existing);
                try
                {
                    Save_NoLock();
                    return true;
                }
                catch (Exception exception)
                {
                    account.Blocks.Add(existing);
                    BNL.LogError("[AccountServ] Failed to save the account database: " + exception.Message);
                    error = "The account database could not be saved. Contact the server administrator.";
                    return false;
                }
            }
        }

        public static bool IsBlockedBetween(string firstAccount, string secondAccount)
        {
            if (string.IsNullOrWhiteSpace(firstAccount) ||
                string.IsNullOrWhiteSpace(secondAccount))
                return false;
            lock (Gate)
            {
                EnsureInitialized();
                AccountRecord first;
                AccountRecord second;
                if (!Accounts.TryGetValue(NormalizeName(firstAccount), out first) ||
                    !Accounts.TryGetValue(NormalizeName(secondAccount), out second))
                    return false;
                return IsBlockedBetween_NoLock(first, second);
            }
        }

        private static bool IsBlockedBetween_NoLock(AccountRecord first, AccountRecord second)
        {
            return (first.Blocks != null &&
                    first.Blocks.Any(b => NormalizeName(b) == NormalizeName(second.Name))) ||
                   (second.Blocks != null &&
                    second.Blocks.Any(b => NormalizeName(b) == NormalizeName(first.Name)));
        }

        private static bool IsValidProfileText(string value, int maxLength, bool allowNewlines)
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

        /// <summary>
        /// Resolves the Basis identity that owns an account. Server-side flows that start
        /// from an account name instead of an authenticated peer (such as the web upload
        /// bridge) use this to drive the ordinary challenge flow for that identity, so web
        /// sign-in gets the same single-use challenges, lockouts and credential upgrades
        /// as a Basis client instead of a parallel password check.
        /// </summary>
        public static bool TryGetAccountOwnerUuid(string accountName, out string ownerUuid)
        {
            ownerUuid = null;
            if (string.IsNullOrWhiteSpace(accountName)) return false;
            lock (Gate)
            {
                EnsureInitialized();
                if (!Accounts.TryGetValue(NormalizeName(accountName), out AccountRecord account))
                    return false;
                ownerUuid = account.OwnerUuid;
                return true;
            }
        }

        private static SessionRecord NewSession(string accountName) => new SessionRecord
        {
            AccountName = accountName,
            ExpiresUtc = DateTime.UtcNow.AddMinutes(_sessionLifetimeMinutes)
        };

        private static bool UpgradeLegacyCredential_NoLock(AccountRecord account)
        {
            if (account.CredentialVersion >= 2) return true;
            try
            {
                byte[] legacyPbkdf2 = Convert.FromBase64String(account.PasswordHash ?? string.Empty);
                if (legacyPbkdf2.Length != HashSize) return false;
                byte[] clientKey;
                using (var hmac = new HMACSHA256(legacyPbkdf2))
                    clientKey = hmac.ComputeHash(Encoding.UTF8.GetBytes("Client Key"));
                byte[] storedKey;
                using (SHA256 sha = SHA256.Create())
                    storedKey = sha.ComputeHash(clientKey);
                account.PasswordHash = Convert.ToBase64String(storedKey);
                account.CredentialVersion = 2;
                Save_NoLock();
                Array.Clear(clientKey, 0, clientKey.Length);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool IsLocked_NoLock(string uuid)
        {
            if (!Failures.TryGetValue(uuid, out FailureRecord failure)) return false;
            if (failure.LockedUntilUtc == default(DateTime)) return false;
            if (failure.LockedUntilUtc <= DateTime.UtcNow)
            {
                Failures.Remove(uuid);
                return false;
            }
            return true;
        }

        private static void RecordFailure_NoLock(string uuid)
        {
            DateTime now = DateTime.UtcNow;
            if (!Failures.TryGetValue(uuid, out FailureRecord failure) ||
                (failure.LockedUntilUtc == default(DateTime) && now - failure.LastFailureUtc > FailureWindow))
                failure = new FailureRecord();
            failure.Count++;
            failure.LastFailureUtc = now;
            if (failure.Count >= _maximumFailedLogins)
                failure.LockedUntilUtc = now.AddSeconds(_lockoutSeconds);
            Failures[uuid] = failure;
        }

        private static void PruneExpired_NoLock()
        {
            DateTime now = DateTime.UtcNow;
            RemoveWhere(Sessions, session => session.ExpiresUtc <= now);
            RemoveWhere(Challenges, challenge => challenge.ExpiresUtc <= now);
            RemoveWhere(Failures, failure => failure.LockedUntilUtc == default(DateTime)
                ? now - failure.LastFailureUtc > FailureWindow
                : failure.LockedUntilUtc <= now);
        }

        private static void RemoveWhere<T>(Dictionary<string, T> table, Func<T, bool> isExpired)
        {
            List<string> expired = null;
            foreach (KeyValuePair<string, T> entry in table)
            {
                if (!isExpired(entry.Value)) continue;
                if (expired == null) expired = new List<string>();
                expired.Add(entry.Key);
            }
            if (expired == null) return;
            foreach (string key in expired) table.Remove(key);
        }

        private static bool TryAddAccount_NoLock(string key, AccountRecord record, out string error)
        {
            error = null;
            Accounts.Add(key, record);
            try
            {
                Save_NoLock();
                return true;
            }
            catch (Exception exception)
            {
                Accounts.Remove(key);
                BNL.LogError("[AccountServ] Failed to save the account database: " + exception.Message);
                error = "The account database could not be saved. Contact the server administrator.";
                return false;
            }
        }

        private static void Save_NoLock()
        {
            var database = new AccountDatabase { Accounts = Accounts.Values.ToList() };
            string json = JsonSerializer.Serialize(database, new JsonSerializerOptions { WriteIndented = true });
            string temporaryPath = _databasePath + ".tmp";
            using (var stream = new FileStream(temporaryPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] bytes = new UTF8Encoding(false).GetBytes(json);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true); // fsync so a crash cannot leave a truncated database
            }
            if (File.Exists(_databasePath))
                File.Replace(temporaryPath, _databasePath, null);
            else
                File.Move(temporaryPath, _databasePath);
        }

        private static void EnsureInitialized()
        {
            if (!_initialized) throw new InvalidOperationException("AccountServService.Initialize must be called first.");
        }

        private static bool IsValidIdentity(string uuid) => !string.IsNullOrWhiteSpace(uuid) && uuid.Trim().Length <= 128;

        /// <summary>
        /// Role targets are typed in by an operator, so reject anything that cannot be a Basis
        /// DID/UUID string instead of creating junk permission-group entries.
        /// </summary>
        private static bool IsValidTargetIdentity(string uuid)
        {
            if (!IsValidIdentity(uuid)) return false;
            foreach (char c in uuid.Trim())
            {
                bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                               (c >= '0' && c <= '9') || c == ':' || c == '_' || c == '-' || c == '.';
                if (!allowed) return false;
            }
            return true;
        }

        private static int CountAccountsOwnedBy_NoLock(string uuid)
        {
            int count = 0;
            foreach (AccountRecord account in Accounts.Values)
            {
                if (string.Equals(account.OwnerUuid, uuid, StringComparison.OrdinalIgnoreCase))
                    count++;
            }
            return count;
        }

        private static bool IsValidAccountName(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return false;
            name = name.Trim();
            if (name.Length < 3 || name.Length > 24) return false;
            foreach (char c in name)
            {
                // ASCII only: Unicode letters allow look-alike (homoglyph) account names.
                bool ascii = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
                if (!(ascii || c == '_' || c == '-')) return false;
            }
            return true;
        }

        private static string NormalizeName(string name) => name.Trim().ToLowerInvariant();

        private sealed class AccountDatabase
        {
            public AccountDatabase() { }
            public List<AccountRecord> Accounts { get; set; } = new List<AccountRecord>();
        }

        private sealed class AccountRecord
        {
            public AccountRecord() { }
            public string Name { get; set; }
            public string OwnerUuid { get; set; }
            public string Salt { get; set; }
            public string PasswordHash { get; set; }
            public int CredentialVersion { get; set; }
            public DateTime CreatedUtc { get; set; }
            public List<string> Friends { get; set; } = new List<string>();
            public string DisplayName { get; set; } = string.Empty;
            public string Bio { get; set; } = string.Empty;
            public string AvatarName { get; set; } = string.Empty;
            public string ProfileVisibility { get; set; } = "friends";
            public List<string> Blocks { get; set; } = new List<string>();
        }

        private sealed class SessionRecord
        {
            public string AccountName { get; set; }
            public DateTime ExpiresUtc { get; set; }
        }

        private sealed class FailureRecord
        {
            public int Count { get; set; }
            public DateTime LastFailureUtc { get; set; }
            public DateTime LockedUntilUtc { get; set; }
        }

        private sealed class ChallengeRecord
        {
            public string AccountName { get; set; }
            public string Nonce { get; set; }
            public DateTime ExpiresUtc { get; set; }
        }
    }

    public sealed class FriendPresenceTarget
    {
        public string Account { get; set; }
        public string Uuid { get; set; }
    }

    public sealed class AccountProfile
    {
        public string Account { get; set; }
        public string DisplayName { get; set; }
        public string Bio { get; set; }
        public string AvatarName { get; set; }
        public string Visibility { get; set; }
    }
}
