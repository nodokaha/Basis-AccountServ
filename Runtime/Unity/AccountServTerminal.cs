using TMPro;
using UnityEngine;
using UnityEngine.UI;
using BasisAccountServ;

/// <summary>
/// Basis AccountServ Terminal Prop (Cilboxable) — 修正版
///
/// 設計方針:
/// - プロトコルも暗号もこのプロップでは再実装しない。実績のあるクライアント実装
///   BasisAccountServ.AccountServClient（公開静的API）を呼ぶだけの薄い橋渡しにする。
/// - パスワードは AccountServClient の内部でローカル処理され、サーバーへ送られるのは
///   salted verifier / 一回限りの proof のみ。専用チャネル
///   "com.nodokaha.accountserv.dm"（BasisClientMessageRegistry）で届く。
/// - NetworkShim のカスタムイベントは絶対に使わない。あれはワールド内の他クライアント
///   への同期用で、認証子を流すと周囲のプレイヤーに漏れる。
///
/// 要検証（残っている論点はここだけ）:
/// - Cilbox の whitelist から BasisAccountServ.AccountServClient を直接呼べるか。
///   呼べない場合は、クライアントパッケージ側に許可属性つきの薄い橋渡し
///   コンポーネントを1つ足し、このプロップはそれ経由に切り替える。
/// </summary>
[Cilboxable]
public class AccountServTerminal : MonoBehaviour
{
    [Header("UI References (Inspectorで割り当て)")]
    public TMP_InputField accountNameInput;
    public TMP_InputField passwordInput;
    public TMP_Text feedbackText;
    public Button registerButton;
    public Button identifyButton;
    public Button logoutButton;
    public Button statusButton;

    void Start()
    {
        if (passwordInput)
            passwordInput.contentType = TMP_InputField.ContentType.Password;

        if (registerButton) registerButton.onClick.AddListener(OnRegisterClicked);
        if (identifyButton) identifyButton.onClick.AddListener(OnIdentifyClicked);
        if (logoutButton) logoutButton.onClick.AddListener(OnLogoutClicked);
        if (statusButton) statusButton.onClick.AddListener(OnStatusClicked);

        // 公式の Settings タブと同じ作法: 二重購読を避けてから購読する
        AccountServClient.ResponseReceived -= OnResponse;
        AccountServClient.ResponseReceived += OnResponse;

        SetFeedback(AccountServClient.IsAvailable
            ? "AccountServ Terminal ready."
            : "AccountServ is not available on this server, or the connection is not ready.");
    }

    void OnDestroy()
    {
        AccountServClient.ResponseReceived -= OnResponse;

        if (registerButton) registerButton.onClick.RemoveListener(OnRegisterClicked);
        if (identifyButton) identifyButton.onClick.RemoveListener(OnIdentifyClicked);
        if (logoutButton) logoutButton.onClick.RemoveListener(OnLogoutClicked);
        if (statusButton) statusButton.onClick.RemoveListener(OnStatusClicked);

        ClearPassword();
    }

    private void SetFeedback(string msg)
    {
        if (feedbackText) feedbackText.text = msg;
        Debug.Log("[AccountServ] " + msg);
    }

    private void OnResponse(string response)
    {
        SetFeedback(response ?? string.Empty);
    }

    private void ReportSendResult(bool sent)
    {
        if (!sent)
            SetFeedback("Request not sent. Check the connection and AccountServ server plugin.");
    }

    // ========== Button Handlers ==========

    public void OnRegisterClicked()
    {
        string name = accountNameInput ? accountNameInput.text.Trim() : "";
        string pass = passwordInput ? passwordInput.text : "";

        if (string.IsNullOrEmpty(name))
        {
            SetFeedback("Enter an account name.");
            return;
        }

        // パスワード長（12〜256）の検証は AccountServClient.Register 側が行い、
        // 結果は ResponseReceived で返る
        bool sent = AccountServClient.Register(name, pass);
        ClearPassword();
        ReportSendResult(sent);
    }

    public void OnIdentifyClicked()
    {
        string name = accountNameInput ? accountNameInput.text.Trim() : "";
        string pass = passwordInput ? passwordInput.text : "";

        if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(pass))
        {
            SetFeedback("Account name and password are required.");
            return;
        }

        // チャレンジ応答は AccountServClient が内部で処理する
        // （pending な資格情報は向こうが保持し、完了後に消す）
        bool sent = AccountServClient.Identify(name, pass);
        ClearPassword();
        ReportSendResult(sent);
    }

    public void OnLogoutClicked()
    {
        ReportSendResult(AccountServClient.Logout());
    }

    public void OnStatusClicked()
    {
        ReportSendResult(AccountServClient.GetStatus());
    }

    private void ClearPassword()
    {
        if (passwordInput) passwordInput.text = "";
    }
}
