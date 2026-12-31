using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BasisAccountServ;
using BasisPermissions;
using Xunit;

namespace BasisAccountServ.Server.Tests
{
    [Collection("AccountServSerial")]
    public sealed class AccountServPersistenceTests : IDisposable
    {
        private const string OwnerUuid = "did:key:z6MkOwnerOwnerOwnerOwnerOwnerOwnerOwnerOwner1";
        private const string Account = "alice_01";
        private const string Subject = "authentik-subject-1";
        private const string Issuer = "https://issuer.example";
        private const string Audience = "sankaku";
        private const string OidcIssuer = "https://authentik.example/application/o/accountserv/";
        private const string OidcAudience = "accountserv-client";

        private static readonly string[] EnvironmentNames =
        {
            "ACCOUNTSERV_EQUIV_STATE_PATH",
            "ACCOUNTSERV_EQUIV_SIGNING_KEY_PATH",
            "ACCOUNTSERV_EQUIV_SIGNING_SEED",
            "ACCOUNTSERV_EQUIV_ISSUER",
            "ACCOUNTSERV_EQUIV_AUDIENCE",
            "ACCOUNTSERV_OIDC_ISSUER",
            "ACCOUNTSERV_OIDC_AUDIENCE",
            "ACCOUNTSERV_OIDC_JWKS_URL",
            "ACCOUNTSERV_OIDC_JWKS_JSON",
            "ACCOUNTSERV_WEB_SESSION_STATE_PATH",
        };

        private readonly string _directory;
        private readonly Dictionary<string, string> _savedEnvironment =
            new Dictionary<string, string>();
        private readonly byte[] _oidcSeed = new byte[32];
        private readonly byte[] _presentedSeed = new byte[32];

        public AccountServPersistenceTests()
        {
            _directory = Path.Combine(Path.GetTempPath(),
                "accountserv-persistence-tests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_directory);
            foreach (string name in EnvironmentNames)
                _savedEnvironment[name] = Environment.GetEnvironmentVariable(name);

            for (int i = 0; i < 32; i++)
            {
                _oidcSeed[i] = (byte)(i + 1);
                _presentedSeed[i] = (byte)(100 + i);
            }

            Environment.SetEnvironmentVariable("ACCOUNTSERV_EQUIV_STATE_PATH",
                Path.Combine(_directory, "accountserv-equiv.json"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_EQUIV_SIGNING_KEY_PATH",
                Path.Combine(_directory, "accountserv-equiv-signing.key"));
            Environment.SetEnvironmentVariable("ACCOUNTSERV_EQUIV_SIGNING_SEED", null);
            Environment.SetEnvironmentVariable("ACCOUNTSERV_EQUIV_ISSUER", Issuer);
            Environment.SetEnvironmentVariable("ACCOUNTSERV_EQUIV_AUDIENCE", Audience);
            Environment.SetEnvironmentVariable("ACCOUNTSERV_OIDC_ISSUER", OidcIssuer);
            Environment.SetEnvironmentVariable("ACCOUNTSERV_OIDC_AUDIENCE", OidcAudience);
            Environment.SetEnvironmentVariable("ACCOUNTSERV_OIDC_JWKS_URL", null);
            Environment.SetEnvironmentVariable("ACCOUNTSERV_OIDC_JWKS_JSON",
                "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"oidc-test\",\"x\":\"" +
                AccountServEquivalence.Base64UrlEncode(
                    Ed25519.PublicKeyFromSeed(_oidcSeed)) + "\"}]}");
            Environment.SetEnvironmentVariable("ACCOUNTSERV_WEB_SESSION_STATE_PATH",
                Path.Combine(_directory, "accountserv-web-sessions.json"));

            PermissionManager.PermissionIntegration.Manager = new FakePermissionManager();
            AccountServService.Initialize(Path.Combine(_directory, "accountserv.db"));
            RegisterAccount();
            RestartServerState();
        }

        public void Dispose()
        {
            AccountServEquivalence.ResetStateForTests();
            AccountServWebBridge.ResetSessionsForTests();
            foreach (KeyValuePair<string, string> entry in _savedEnvironment)
                Environment.SetEnvironmentVariable(entry.Key, entry.Value);
            try { Directory.Delete(_directory, true); } catch { }
        }

        [Fact]
        public void LinkIssuanceRevocationKeyAndSessionSurviveRestart()
        {
            string sessionToken = LinkAccountAndGetSession();
            string credential = IssueCredential(sessionToken, out string jti);
            string jwksBefore = AccountServEquivalence.JwksJson();
            Assert.True(File.Exists(Path.Combine(_directory, "accountserv-equiv.json")));
            Assert.True(File.Exists(Path.Combine(_directory, "accountserv-equiv-signing.key")));
            string sessionFile = File.ReadAllText(
                Path.Combine(_directory, "accountserv-web-sessions.json"));
            Assert.DoesNotContain(sessionToken, sessionFile);
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                UnixFileMode mode = File.GetUnixFileMode(Path.Combine(
                    _directory, "accountserv-equiv-signing.key"));
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
            }

            RestartServerState();

            Assert.Equal(jwksBefore, AccountServEquivalence.JwksJson());
            Assert.True(AccountServWebBridge.TryGetSessionInternal(
                sessionToken, out string sessionAccount, out _));
            Assert.Equal(Account, sessionAccount);

            JsonElement linked = Handle("/internal/oidc/verify",
                new Dictionary<string, object> { ["idToken"] = IdToken() },
                out int status);
            Assert.Equal(200, status);
            Assert.Equal("linked", linked.GetProperty("status").GetString());
            Assert.Equal(Account, linked.GetProperty("account").GetString());

            JsonElement audit = Handle("/internal/equiv/audit",
                new Dictionary<string, object> { ["sessionToken"] = sessionToken },
                out status);
            Assert.Equal(200, status);
            Assert.Contains("link", audit.GetRawText());
            Assert.Contains("issue", audit.GetRawText());

            JsonElement sessions = Handle("/internal/equiv/sessions",
                new Dictionary<string, object> { ["sessionToken"] = sessionToken },
                out status);
            Assert.Equal(200, status);
            Assert.Equal(1, sessions.GetProperty("sessions").GetArrayLength());
            Assert.Equal(jti, sessions.GetProperty("sessions")[0]
                .GetProperty("jti").GetString());

            PresentCredential(credential);

            JsonElement revoked = Handle("/internal/equiv/revoke",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = sessionToken,
                    ["jti"] = jti,
                }, out status);
            Assert.Equal(200, status);
            Assert.True(revoked.GetProperty("ok").GetBoolean());

            RestartServerState();

            JsonElement sessionsAfter = Handle("/internal/equiv/sessions",
                new Dictionary<string, object> { ["sessionToken"] = sessionToken },
                out status);
            Assert.Equal(200, status);
            Assert.Equal(0, sessionsAfter.GetProperty("sessions").GetArrayLength());

            JsonElement challenge = Handle("/internal/equiv/present/challenge",
                new Dictionary<string, object> { ["credential"] = credential },
                out status);
            Assert.Equal(401, status);
            Assert.Contains("revoked", challenge.GetProperty("error").GetString());
        }

        private void RestartServerState()
        {
            AccountServEquivalence.ResetStateForTests();
            AccountServWebBridge.ResetSessionsForTests();
            AccountServService.Initialize(Path.Combine(_directory, "accountserv.db"));
            AccountServEquivalence.InitializeFromEnv();
        }

        private void RegisterAccount()
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] salted = Rfc2898DeriveBytes.Pbkdf2(
                "correct horse battery staple", salt, 210000,
                HashAlgorithmName.SHA256, 32);
            byte[] clientKey;
            using (var hmac = new HMACSHA256(salted))
                clientKey = hmac.ComputeHash(Encoding.UTF8.GetBytes("Client Key"));
            byte[] storedKey = SHA256.HashData(clientKey);
            Assert.True(AccountServService.RegisterVerifier(
                OwnerUuid, Account, Convert.ToBase64String(salt),
                Convert.ToBase64String(storedKey), 28, out string error), error);
        }

        private string LinkAccountAndGetSession()
        {
            string passwordSession =
                AccountServWebBridge.IssueSessionInternal(Account, "password");
            JsonElement pending = Handle("/internal/oidc/verify",
                new Dictionary<string, object> { ["idToken"] = IdToken() },
                out int status);
            Assert.Equal(200, status);
            Assert.Equal("link-pending", pending.GetProperty("status").GetString());

            JsonElement approved = Handle("/internal/oidc/link/approve",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = passwordSession,
                    ["linkId"] = pending.GetProperty("linkId").GetString(),
                    ["code"] = pending.GetProperty("code").GetString(),
                }, out status);
            Assert.Equal(200, status);
            Assert.True(approved.GetProperty("ok").GetBoolean());

            JsonElement linked = Handle("/internal/oidc/verify",
                new Dictionary<string, object> { ["idToken"] = IdToken() },
                out status);
            Assert.Equal(200, status);
            Assert.Equal("linked", linked.GetProperty("status").GetString());
            return linked.GetProperty("sessionToken").GetString();
        }

        private string IssueCredential(string sessionToken, out string jti)
        {
            JsonElement request = Handle("/internal/equiv/request",
                new Dictionary<string, object>
                {
                    ["account"] = Account,
                    ["presentedDid"] = PresentedDid(),
                    ["scope"] = "identified upload",
                }, out int status);
            Assert.Equal(200, status);
            string requestId = request.GetProperty("requestId").GetString();
            string code = request.GetProperty("code").GetString();

            JsonElement approved = Handle("/internal/equiv/approve",
                new Dictionary<string, object>
                {
                    ["sessionToken"] = sessionToken,
                    ["requestId"] = requestId,
                    ["code"] = code,
                }, out status);
            Assert.Equal(200, status);
            jti = approved.GetProperty("jti").GetString();

            JsonElement claimed = Handle("/internal/equiv/claim",
                new Dictionary<string, object>
                {
                    ["requestId"] = requestId,
                    ["code"] = code,
                }, out status);
            Assert.Equal(200, status);
            return claimed.GetProperty("credential").GetString();
        }

        private void PresentCredential(string credential)
        {
            JsonElement challenge = Handle("/internal/equiv/present/challenge",
                new Dictionary<string, object> { ["credential"] = credential },
                out int status);
            Assert.Equal(200, status);
            string nonce = challenge.GetProperty("nonce").GetString();
            string[] parts = credential.Split('.');
            using JsonDocument payload = JsonDocument.Parse(
                AccountServEquivalence.Base64UrlDecode(parts[1]));
            string jti = payload.RootElement.GetProperty("jti").GetString();
            byte[] signature = Ed25519.Sign(_presentedSeed, Encoding.UTF8.GetBytes(
                "basis-equivalence-present\n" + nonce + "\n" + jti));

            JsonElement presented = Handle("/internal/equiv/present",
                new Dictionary<string, object>
                {
                    ["credential"] = credential,
                    ["nonce"] = nonce,
                    ["signature"] = AccountServEquivalence.Base64UrlEncode(signature),
                }, out status);
            Assert.Equal(200, status);
            Assert.True(presented.GetProperty("identified").GetBoolean());
        }

        private string IdToken()
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            string header = AccountServEquivalence.Base64UrlEncode(
                Encoding.UTF8.GetBytes(
                    "{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"oidc-test\"}"));
            string payload = AccountServEquivalence.Base64UrlEncode(
                Encoding.UTF8.GetBytes(JsonSerializer.Serialize(
                    new Dictionary<string, object>
                    {
                        ["iss"] = OidcIssuer,
                        ["aud"] = OidcAudience,
                        ["sub"] = Subject,
                        ["exp"] = now + 600,
                    })));
            string signingInput = header + "." + payload;
            byte[] signature = Ed25519.Sign(
                _oidcSeed, Encoding.ASCII.GetBytes(signingInput));
            return signingInput + "." +
                   AccountServEquivalence.Base64UrlEncode(signature);
        }

        private string PresentedDid()
        {
            byte[] publicKey = Ed25519.PublicKeyFromSeed(_presentedSeed);
            byte[] raw = new byte[34];
            raw[0] = 0xed;
            raw[1] = 0x01;
            Array.Copy(publicKey, 0, raw, 2, 32);
            return "did:key:z" + Base58Encode(raw);
        }

        private static string Base58Encode(byte[] data)
        {
            const string alphabet =
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
            var digits = new List<int> { 0 };
            foreach (byte b in data)
            {
                int carry = b;
                for (int i = 0; i < digits.Count; i++)
                {
                    carry += digits[i] << 8;
                    digits[i] = carry % 58;
                    carry /= 58;
                }
                while (carry > 0)
                {
                    digits.Add(carry % 58);
                    carry /= 58;
                }
            }
            var result = new StringBuilder();
            foreach (byte b in data)
            {
                if (b != 0) break;
                result.Append('1');
            }
            for (int i = digits.Count - 1; i >= 0; i--)
                result.Append(alphabet[digits[i]]);
            return result.ToString();
        }

        private static JsonElement Handle(string path,
            Dictionary<string, object> body, out int status)
        {
            using JsonDocument document = JsonDocument.Parse(
                JsonSerializer.Serialize(body));
            string response = AccountServEquivalence.Handle(
                path, document.RootElement.Clone(), out status);
            using JsonDocument parsed = JsonDocument.Parse(response);
            return parsed.RootElement.Clone();
        }
    }
}
