using System.Collections.Generic;
using Basis.BasisUI;

namespace BasisAccountServ
{
    public static class AccountServLocalization
    {
        private static readonly Dictionary<string, string> English =
            new Dictionary<string, string>
            {
            { "accountserv.status.title", "AccountServ status" },
            { "accountserv.status.connected", "Connected to a server advertising AccountServ." },
            { "accountserv.status.unavailable", "AccountServ is not available on this server, or the connection is not ready." },
            { "accountserv.account.title", "Account" },
            { "accountserv.account.description", "Register an account for this Basis identity, or identify an existing account." },
            { "accountserv.account.name", "Account name" },
            { "accountserv.account.name.description", "The AccountServ account name." },
            { "accountserv.account.name.required", "Enter an account name." },
            { "accountserv.password.title", "Password" },
            { "accountserv.password.description", "Processed locally. The password itself is never sent." },
            { "accountserv.password.required", "Enter your password." },
            { "accountserv.password.tooShort", "Password must contain at least 12 characters." },
            { "accountserv.password.tooLong", "Password must not exceed 256 characters." },
            { "accountserv.register", "Register account" },
            { "accountserv.identify", "Identify" },
            { "accountserv.session.title", "Session" },
            { "accountserv.session.description", "The session is bound to the authenticated Basis UUID." },
            { "accountserv.session.status", "Check status" },
            { "accountserv.session.logout", "Log out" },
            { "accountserv.operator.title", "Operator" },
            { "accountserv.operator.description", "Only an existing Basis admin can change roles. The server verifies permission." },
            { "accountserv.operator.target", "Target Basis UUID" },
            { "accountserv.operator.target.description", "The DID key UUID of the target account." },
            { "accountserv.operator.target.required", "Enter a target Basis UUID." },
            { "accountserv.operator.role", "Role" },
            { "accountserv.operator.apply", "Apply role" },
            { "accountserv.request.notSent", "Request not sent. Check the connection and AccountServ server plugin." },
            };

        private static readonly Dictionary<string, string> Japanese =
            new Dictionary<string, string>
            {
            { "accountserv.status.title", "AccountServの状態" },
            { "accountserv.status.connected", "AccountServに対応したサーバーに接続しています。" },
            { "accountserv.status.unavailable", "このサーバーではAccountServを利用できないか、接続の準備ができていません。" },
            { "accountserv.account.title", "アカウント" },
            { "accountserv.account.description", "このBasis ID用のアカウントを登録するか、既存のアカウントで本人確認をします。" },
            { "accountserv.account.name", "アカウント名" },
            { "accountserv.account.name.description", "AccountServのアカウント名です。" },
            { "accountserv.account.name.required", "アカウント名を入力してください。" },
            { "accountserv.password.title", "パスワード" },
            { "accountserv.password.description", "端末内で処理されます。パスワードそのものは送信されません。" },
            { "accountserv.password.required", "パスワードを入力してください。" },
            { "accountserv.password.tooShort", "パスワードは12文字以上にしてください。" },
            { "accountserv.password.tooLong", "パスワードは256文字以内にしてください。" },
            { "accountserv.register", "アカウント登録" },
            { "accountserv.identify", "本人確認" },
            { "accountserv.session.title", "セッション" },
            { "accountserv.session.description", "セッションは認証済みのBasis UUIDに紐付いています。" },
            { "accountserv.session.status", "状態を確認" },
            { "accountserv.session.logout", "ログアウト" },
            { "accountserv.operator.title", "管理" },
            { "accountserv.operator.description", "ロールを変更できるのは既存のBasis管理者だけです。権限はサーバーが確認します。" },
            { "accountserv.operator.target", "対象のBasis UUID" },
            { "accountserv.operator.target.description", "対象アカウントのDIDキーUUIDです。" },
            { "accountserv.operator.target.required", "対象のBasis UUIDを入力してください。" },
            { "accountserv.operator.role", "ロール" },
            { "accountserv.operator.apply", "ロールを適用" },
            { "accountserv.request.notSent", "要求を送信できませんでした。接続とAccountServサーバープラグインを確認してください。" },
            };

        public static string Get(string key)
        {
            string localized = BasisLocalization.Get(key);
            if (!string.IsNullOrEmpty(localized) && localized != key)
                return localized;
            Dictionary<string, string> table =
                BasisLocalization.CurrentLanguage == "ja" ? Japanese : English;
            string value;
            if (table.TryGetValue(key, out value))
                return value;
            return English.TryGetValue(key, out value) ? value : key;
        }
    }
}
