using System.Collections.Concurrent;
using System.Collections.Generic;
using Basis.BasisUI;
using TMPro;
using UnityEngine;

namespace BasisAccountServ
{
    /// <summary>
    /// Owns the controls and response subscription for one realized Settings tab.
    /// The component is destroyed with its page, so the response event cannot retain stale UI.
    /// </summary>
    public sealed class AccountServSettingsTabLifetime : MonoBehaviour
    {
        private PanelElementDescriptor feedback;
        private PanelTextField accountNameField;
        private PanelTextField passwordField;
        private PanelTextField targetUuidField;
        private PanelDropdown roleDropdown;

        // Responses can arrive on a transport thread (the WebSocket transport
        // dispatches off the main thread, unlike LiteNetLib polling), while
        // Unity UI may only be touched from the main thread. Queue responses
        // here and apply them in Update.
        private readonly ConcurrentQueue<string> pendingResponses = new ConcurrentQueue<string>();

        internal void Build(PanelTabPage page)
        {
            RectTransform content = page.Descriptor.ContentParent;

            feedback = PanelElementDescriptor.CreateNew(
                PanelElementDescriptor.ElementStyles.Group, content);
            feedback.SetTitle(AccountServLocalization.Get("accountserv.status.title"));
            feedback.SetDescription(AccountServClient.IsAvailable
                ? AccountServLocalization.Get("accountserv.status.connected")
                : AccountServLocalization.Get("accountserv.status.unavailable"));

            BuildAccountSection(content);
            BuildSessionSection(content);
            BuildOperatorSection(content);

            AccountServClient.ResponseReceived -= OnResponse;
            AccountServClient.ResponseReceived += OnResponse;
        }

        private void BuildAccountSection(RectTransform content)
        {
            PanelElementDescriptor group = PanelElementDescriptor.CreateNew(
                PanelElementDescriptor.ElementStyles.Group, content);
            group.SetTitle(AccountServLocalization.Get("accountserv.account.title"));
            group.SetDescription(AccountServLocalization.Get("accountserv.account.description"));

            accountNameField = PanelTextField.CreateNewEntry(group.ContentParent);
            accountNameField.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.account.name"));
            accountNameField.Descriptor.SetDescription(AccountServLocalization.Get("accountserv.account.name.description"));
            accountNameField.SetRequired(AccountServLocalization.Get("accountserv.account.name.required"), false);

            passwordField = PanelTextField.CreateNewEntry(group.ContentParent);
            passwordField.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.password.title"));
            passwordField.Descriptor.SetDescription(AccountServLocalization.Get("accountserv.password.description"));
            if (passwordField._inputField != null)
                passwordField._inputField.contentType = TMP_InputField.ContentType.Password;
            passwordField.SetValidator(value =>
                string.IsNullOrEmpty(value) ? AccountServLocalization.Get("accountserv.password.required") :
                value.Length < AccountServClientProtocol.MinimumPasswordLength ? AccountServLocalization.Get("accountserv.password.tooShort") :
                value.Length > 256 ? AccountServLocalization.Get("accountserv.password.tooLong") : null, false);

            PanelButton register = PanelButton.CreateNew(PanelButton.ButtonStyles.AcceptButton, group.ContentParent);
            register.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.register"));
            register.OnClicked += () => SubmitCredentials(true);

            PanelButton identify = PanelButton.CreateNew(PanelButton.ButtonStyles.StandardButton, group.ContentParent);
            identify.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.identify"));
            identify.OnClicked += () => SubmitCredentials(false);
        }

        private void BuildSessionSection(RectTransform content)
        {
            PanelElementDescriptor group = PanelElementDescriptor.CreateNew(
                PanelElementDescriptor.ElementStyles.Group, content);
            group.SetTitle(AccountServLocalization.Get("accountserv.session.title"));
            group.SetDescription(AccountServLocalization.Get("accountserv.session.description"));

            PanelButton status = PanelButton.CreateNew(group.ContentParent);
            status.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.session.status"));
            status.OnClicked += () => ReportSendResult(AccountServClient.GetStatus());

            PanelButton logout = PanelButton.CreateNew(PanelButton.ButtonStyles.CancelButton, group.ContentParent);
            logout.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.session.logout"));
            logout.OnClicked += () => ReportSendResult(AccountServClient.Logout());
        }

        private void BuildOperatorSection(RectTransform content)
        {
            PanelElementDescriptor group = PanelElementDescriptor.CreateNew(
                PanelElementDescriptor.ElementStyles.Group, content);
            group.SetTitle(AccountServLocalization.Get("accountserv.operator.title"));
            group.SetDescription(AccountServLocalization.Get("accountserv.operator.description"));

            targetUuidField = PanelTextField.CreateNewEntry(group.ContentParent);
            targetUuidField.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.operator.target"));
            targetUuidField.Descriptor.SetDescription(AccountServLocalization.Get("accountserv.operator.target.description"));
            targetUuidField.SetRequired(AccountServLocalization.Get("accountserv.operator.target.required"), false);

            roleDropdown = PanelDropdown.CreateNewEntry(group.ContentParent);
            roleDropdown.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.operator.role"));
            roleDropdown.AssignEntries(new List<string> { "admin", "moderator", "none" });
            roleDropdown.SetValueWithoutNotify("moderator");

            PanelButton apply = PanelButton.CreateNew(PanelButton.ButtonStyles.StandardButton, group.ContentParent);
            apply.Descriptor.SetTitle(AccountServLocalization.Get("accountserv.operator.apply"));
            apply.OnClicked += () =>
            {
                if (targetUuidField == null || !targetUuidField.Validate()) return;
                int index = roleDropdown != null ? roleDropdown.Index : 1;
                string role = index == 0 ? "admin" : index == 2 ? "none" : "moderator";
                ReportSendResult(AccountServClient.SetRole(targetUuidField.Value, role));
            };
        }

        private void SubmitCredentials(bool register)
        {
            if (accountNameField == null || passwordField == null ||
                !accountNameField.Validate() || !passwordField.Validate())
                return;

            string accountName = accountNameField.Value;
            string password = passwordField.Value;
            bool sent = register
                ? AccountServClient.Register(accountName, password)
                : AccountServClient.Identify(accountName, password);

            passwordField.SetValue(string.Empty);
            ReportSendResult(sent);
        }

        private void OnResponse(string response)
        {
            // May run on a transport thread; never touch Unity UI here.
            pendingResponses.Enqueue(response ?? string.Empty);
        }

        private void Update()
        {
            string latest = null;
            while (pendingResponses.TryDequeue(out string response))
                latest = response;

            if (latest != null && feedback != null)
                feedback.SetDescription(latest);
        }

        private void ReportSendResult(bool sent)
        {
            if (!sent && feedback != null)
                feedback.SetDescription(AccountServLocalization.Get("accountserv.request.notSent"));
        }

        private void OnDestroy()
        {
            AccountServClient.ResponseReceived -= OnResponse;
            if (passwordField != null)
                passwordField.SetValue(string.Empty);

            feedback = null;
            accountNameField = null;
            passwordField = null;
            targetUuidField = null;
            roleDropdown = null;
        }
    }
}
