using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Basis.Network.Core;
using BasisNetworking.InitialData;

namespace BasisAccountServ
{
    /// <summary>
    /// HTTP bridge that lets an AccountServ account holder add a bundle to the server's
    /// default library from a web page:
    ///
    ///   GET  /                       upload form (single self-contained HTML page)
    ///   GET  /api/challenge?account= returns the account salt and a one-time nonce
    ///   POST /api/upload             multipart: file, mode, account, nonce, proof,
    ///                                optional bundlePassword
    ///
    /// The proof is verified by the ordinary AccountServ challenge flow
    /// (BeginIdentifyChallenge / CompleteIdentifyChallenge) driven with the account
    /// owner's Basis identity, so the web sign-in inherits the exact SCRAM-style proof
    /// math, single-use nonces, failure counting and lockouts of a Basis client. Any
    /// identified account may upload; roles are not consulted. On success the file is
    /// relayed to Zipline and the returned URL is registered through the same
    /// SaveItem + BroadcastLibraryToAll path the built-in admin request uses.
    ///
    /// Configuration (environment variables only):
    ///   ACCOUNTSERV_WEB_ENABLED       default false
    ///   ACCOUNTSERV_WEB_PORT          default 18080
    ///   ACCOUNTSERV_WEB_BIND          default 127.0.0.1 (put a proxy in front for WAN)
    ///   ACCOUNTSERV_WEB_ZIPLINE_URL   Zipline base URL, e.g. https://files.example.com
    ///   ACCOUNTSERV_WEB_ZIPLINE_TOKEN Zipline API token (never logged)
    ///   ACCOUNTSERV_WEB_MAX_FILE_MB   default 100
    /// </summary>
    public static class AccountServWebBridge
    {
        private static readonly object Gate = new object();
        private static readonly HttpClient RelayClient = new HttpClient();

        private static HttpListener _listener;
        private static bool _running;
        private static string _ziplineBaseUrl = string.Empty;
        private static string _ziplineToken = string.Empty;
        private static long _maxFileBytes = 100L * 1024 * 1024;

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

            _ziplineBaseUrl = (Environment.GetEnvironmentVariable("ACCOUNTSERV_WEB_ZIPLINE_URL") ?? string.Empty).Trim().TrimEnd('/');
            _ziplineToken = Environment.GetEnvironmentVariable("ACCOUNTSERV_WEB_ZIPLINE_TOKEN") ?? string.Empty;

            int maxFileMb = ReadInt("ACCOUNTSERV_WEB_MAX_FILE_MB", 100);
            if (maxFileMb < 1) maxFileMb = 1;
            if (maxFileMb > 4096) maxFileMb = 4096;
            _maxFileBytes = maxFileMb * 1024L * 1024L;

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

            if (string.IsNullOrEmpty(_ziplineBaseUrl) || string.IsNullOrEmpty(_ziplineToken))
                BNL.Log("[AccountServ] Web bridge: Zipline relay is not configured; uploads will fail until ACCOUNTSERV_WEB_ZIPLINE_URL and ACCOUNTSERV_WEB_ZIPLINE_TOKEN are set.");

            BNL.Log("[AccountServ] Web bridge listening on http://" + bind + ":" + port + "/ (max file " + maxFileMb + " MB).");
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

                if (request.HttpMethod == "GET" && path == "/")
                {
                    WriteText(context, 200, "text/html; charset=utf-8", UploadPageHtml);
                }
                else if (request.HttpMethod == "GET" && path == "/api/challenge")
                {
                    HandleChallenge(context);
                }
                else if (request.HttpMethod == "POST" && path == "/api/upload")
                {
                    HandleUpload(context);
                }
                else
                {
                    WriteJson(context, 404, ErrorJson("Not found."));
                }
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

        private static void HandleChallenge(HttpListenerContext context)
        {
            string account = context.Request.QueryString["account"];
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

        private static void HandleUpload(HttpListenerContext context)
        {
            HttpListenerRequest request = context.Request;

            string contentType = request.ContentType ?? string.Empty;
            string boundary = null;
            if (contentType.StartsWith("multipart/form-data", StringComparison.OrdinalIgnoreCase))
            {
                foreach (string part in contentType.Split(';'))
                {
                    string trimmed = part.Trim();
                    if (trimmed.StartsWith("boundary=", StringComparison.OrdinalIgnoreCase))
                        boundary = trimmed.Substring("boundary=".Length).Trim().Trim('"');
                }
            }
            if (string.IsNullOrEmpty(boundary))
            {
                WriteJson(context, 400, ErrorJson("Expected a multipart/form-data request."));
                return;
            }

            // Read the whole body with a hard cap so an oversized upload is a 413,
            // not an out-of-memory. The cap leaves room for the form fields.
            long hardCap = _maxFileBytes + 256 * 1024;
            if (request.ContentLength64 > hardCap)
            {
                WriteJson(context, 413, ErrorJson("File exceeds the configured size limit."));
                return;
            }

            byte[] body;
            using (var memory = new MemoryStream())
            {
                byte[] buffer = new byte[64 * 1024];
                int read;
                bool tooLarge = false;
                while ((read = request.InputStream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    memory.Write(buffer, 0, read);
                    if (memory.Length > hardCap)
                    {
                        tooLarge = true;
                        break;
                    }
                }
                if (tooLarge)
                {
                    WriteJson(context, 413, ErrorJson("File exceeds the configured size limit."));
                    return;
                }
                body = memory.ToArray();
            }

            Dictionary<string, string> fields;
            byte[] fileBytes;
            string fileName;
            if (!TryParseMultipart(body, boundary, out fields, out fileBytes, out fileName))
            {
                WriteJson(context, 400, ErrorJson("Malformed multipart request."));
                return;
            }

            string account = GetField(fields, "account");
            string nonce = GetField(fields, "nonce");
            string proof = GetField(fields, "proof");
            string bundlePassword = GetField(fields, "bundlePassword") ?? string.Empty;

            // Authentication first: the ordinary challenge flow decides. A missing or
            // reused nonce, a wrong proof and an unknown account all land here as 401.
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

            int mode;
            if (!int.TryParse(GetField(fields, "mode"), out mode) || mode < 0 || mode > 2)
            {
                WriteJson(context, 400, ErrorJson("Unknown library mode (expected 0=Avatar, 1=World, 2=Prop)."));
                return;
            }

            if (fileBytes == null || fileBytes.Length == 0)
            {
                WriteJson(context, 400, ErrorJson("No file was uploaded."));
                return;
            }
            if (fileBytes.Length > _maxFileBytes)
            {
                WriteJson(context, 413, ErrorJson("File exceeds the configured size limit."));
                return;
            }
            if (string.IsNullOrWhiteSpace(fileName) ||
                !fileName.EndsWith(".bee", StringComparison.OrdinalIgnoreCase))
            {
                WriteJson(context, 400, ErrorJson("Only .bee bundle files are accepted."));
                return;
            }

            string url;
            string relayError;
            if (!TryRelayToZipline(fileBytes, fileName, out url, out relayError))
            {
                BNL.LogError("[AccountServ] Web bridge Zipline relay failed for account '" + account.Trim() + "': " + relayError);
                WriteJson(context, 502, ErrorJson("File storage upload failed."));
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
            BasisNetworkServerLibrary.BroadcastLibraryToAll();

            string writtenName = Path.GetFileName(written);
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

        private static bool TryRelayToZipline(byte[] fileBytes, string fileName, out string url, out string error)
        {
            url = null;
            error = null;
            if (string.IsNullOrEmpty(_ziplineBaseUrl) || string.IsNullOrEmpty(_ziplineToken))
            {
                error = "Zipline relay is not configured.";
                return false;
            }

            try
            {
                using (var content = new MultipartFormDataContent())
                {
                    var fileContent = new ByteArrayContent(fileBytes);
                    fileContent.Headers.ContentType =
                        new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                    content.Add(fileContent, "file", fileName);

                    using (var request = new HttpRequestMessage(HttpMethod.Post, _ziplineBaseUrl + "/api/upload"))
                    {
                        // Zipline expects the raw API token in the Authorization header.
                        request.Headers.TryAddWithoutValidation("Authorization", _ziplineToken);
                        request.Content = content;

                        using (HttpResponseMessage response = RelayClient.SendAsync(request).GetAwaiter().GetResult())
                        {
                            string responseBody = response.Content == null
                                ? string.Empty
                                : response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                            if (!response.IsSuccessStatusCode)
                            {
                                error = "Zipline answered HTTP " + (int)response.StatusCode + ".";
                                return false;
                            }

                            url = ExtractUploadedUrl(responseBody);
                            if (string.IsNullOrEmpty(url))
                            {
                                error = "Zipline response did not contain an uploaded file URL.";
                                return false;
                            }
                            return true;
                        }
                    }
                }
            }
            catch (Exception exception)
            {
                error = exception.Message;
                return false;
            }
        }

        /// <summary>
        /// Zipline's upload response carries the uploaded files under "files"; entries
        /// are either URL strings or objects with a "url" property depending on the
        /// Zipline version, so accept both shapes.
        /// </summary>
        private static string ExtractUploadedUrl(string responseBody)
        {
            try
            {
                using (JsonDocument document = JsonDocument.Parse(responseBody))
                {
                    JsonElement files;
                    if (document.RootElement.ValueKind != JsonValueKind.Object ||
                        !document.RootElement.TryGetProperty("files", out files) ||
                        files.ValueKind != JsonValueKind.Array ||
                        files.GetArrayLength() == 0)
                        return null;

                    JsonElement first = files[0];
                    if (first.ValueKind == JsonValueKind.String)
                        return first.GetString();
                    if (first.ValueKind == JsonValueKind.Object)
                    {
                        JsonElement urlElement;
                        if (first.TryGetProperty("url", out urlElement) &&
                            urlElement.ValueKind == JsonValueKind.String)
                            return urlElement.GetString();
                    }
                    return null;
                }
            }
            catch
            {
                return null;
            }
        }

        private static bool TryParseMultipart(
            byte[] body,
            string boundary,
            out Dictionary<string, string> fields,
            out byte[] fileBytes,
            out string fileName)
        {
            fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            fileBytes = null;
            fileName = null;

            byte[] delimiter = Encoding.ASCII.GetBytes("--" + boundary);
            int position = IndexOf(body, delimiter, 0);
            if (position < 0) return false;
            position += delimiter.Length;

            while (true)
            {
                // After a delimiter comes either "--" (end) or CRLF + a part.
                if (position + 1 < body.Length && body[position] == (byte)'-' && body[position + 1] == (byte)'-')
                    return true;
                if (position + 1 < body.Length && body[position] == (byte)'\r' && body[position + 1] == (byte)'\n')
                    position += 2;

                int headerEnd = IndexOf(body, new byte[] { (byte)'\r', (byte)'\n', (byte)'\r', (byte)'\n' }, position);
                if (headerEnd < 0) return false;
                string headers = Encoding.UTF8.GetString(body, position, headerEnd - position);
                int contentStart = headerEnd + 4;

                int nextDelimiter = IndexOf(body, delimiter, contentStart);
                if (nextDelimiter < 0) return false;
                // The CRLF immediately before a delimiter belongs to the delimiter.
                int contentEnd = nextDelimiter - 2;
                if (contentEnd < contentStart) return false;
                int contentLength = contentEnd - contentStart;

                string disposition = null;
                foreach (string line in headers.Split(new[] { "\r\n" }, StringSplitOptions.None))
                {
                    if (line.StartsWith("Content-Disposition:", StringComparison.OrdinalIgnoreCase))
                        disposition = line;
                }
                if (disposition == null) return false;

                string name = ExtractDispositionValue(disposition, "name");
                if (name == null) return false;
                string partFileName = ExtractDispositionValue(disposition, "filename");

                if (partFileName != null)
                {
                    if (string.Equals(name, "file", StringComparison.OrdinalIgnoreCase))
                    {
                        fileName = partFileName;
                        fileBytes = new byte[contentLength];
                        Array.Copy(body, contentStart, fileBytes, 0, contentLength);
                    }
                }
                else
                {
                    fields[name] = Encoding.UTF8.GetString(body, contentStart, contentLength);
                }

                position = nextDelimiter + delimiter.Length;
            }
        }

        private static string ExtractDispositionValue(string disposition, string key)
        {
            // Looks for key="value" or key=value in a Content-Disposition header.
            int index = disposition.IndexOf(key + "=", StringComparison.OrdinalIgnoreCase);
            if (index < 0) return null;
            index += key.Length + 1;
            if (index < disposition.Length && disposition[index] == '"')
            {
                int end = disposition.IndexOf('"', index + 1);
                if (end < 0) return null;
                return disposition.Substring(index + 1, end - index - 1);
            }
            int stop = disposition.IndexOf(';', index);
            string value = stop < 0
                ? disposition.Substring(index)
                : disposition.Substring(index, stop - index);
            return value.Trim();
        }

        private static int IndexOf(byte[] haystack, byte[] needle, int start)
        {
            for (int i = start; i <= haystack.Length - needle.Length; i++)
            {
                bool match = true;
                for (int j = 0; j < needle.Length; j++)
                {
                    if (haystack[i + j] != needle[j]) { match = false; break; }
                }
                if (match) return i;
            }
            return -1;
        }

        private static string GetField(Dictionary<string, string> fields, string name)
        {
            string value;
            return fields.TryGetValue(name, out value) ? value : null;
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

        // The upload page. The proof is computed in the browser with WebCrypto using
        // the exact derivation of the Basis client (PBKDF2-HMAC-SHA256 x210000 ->
        // "Client Key" HMAC -> stored key -> HMAC over name + separator + nonce), so
        // the password itself never leaves the page.
        private const string UploadPageHtml = @"<!DOCTYPE html>
<html lang='en'>
<head>
<meta charset='utf-8'>
<title>Server library upload</title>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<style>
 body{font-family:sans-serif;margin:2em auto;max-width:34em;padding:0 1em}
 label{display:block;margin-top:1em}
 input,select{width:100%;padding:.5em;box-sizing:border-box}
 button{margin-top:1.2em;padding:.6em 1.2em}
 #result{white-space:pre-wrap;margin-top:1em}
</style>
</head>
<body>
<h1>Server library upload</h1>
<p>Sign in with your AccountServ account, choose a bundle (.bee), and it will be
stored and added to this server's default library for everyone.</p>
<form id='f'>
 <label>Account name <input id='account' required autocomplete='username'></label>
 <label>Password <input id='password' type='password' required autocomplete='current-password'></label>
 <label>Kind
  <select id='mode'>
   <option value='0'>Avatar</option>
   <option value='1'>World</option>
   <option value='2'>Prop</option>
  </select>
 </label>
 <label>Bundle file (.bee) <input id='file' type='file' accept='.bee' required></label>
 <label>Bundle password (optional) <input id='bundlePassword' type='password' autocomplete='off'></label>
 <button type='submit'>Upload and add</button>
</form>
<div id='result'></div>
<script>
const enc = new TextEncoder();
function b64(bytes){ let s=''; bytes.forEach(function(b){ s+=String.fromCharCode(b); }); return btoa(s); }
function unb64(text){ const s=atob(text); const out=new Uint8Array(s.length); for(let i=0;i<s.length;i++) out[i]=s.charCodeAt(i); return out; }
async function hmac(keyBytes, dataBytes){
 const key = await crypto.subtle.importKey('raw', keyBytes, {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
 return new Uint8Array(await crypto.subtle.sign('HMAC', key, dataBytes));
}
async function computeProof(password, saltB64, nonceB64, normalizedAccount){
 const salt = unb64(saltB64);
 const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
 const salted = new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2', salt: salt, iterations: 210000, hash:'SHA-256'}, material, 256));
 const clientKey = await hmac(salted, enc.encode('Client Key'));
 const storedKey = new Uint8Array(await crypto.subtle.digest('SHA-256', clientKey));
 const signature = await hmac(storedKey, enc.encode(normalizedAccount + '\\n' + nonceB64));
 const proof = new Uint8Array(32);
 for(let i=0;i<32;i++) proof[i] = clientKey[i] ^ signature[i];
 return b64(proof);
}
document.getElementById('f').addEventListener('submit', async function(ev){
 ev.preventDefault();
 const result = document.getElementById('result');
 result.textContent = 'Working...';
 try {
  const accountRaw = document.getElementById('account').value.trim();
  const normalized = accountRaw.toLowerCase();
  const password = document.getElementById('password').value;
  const chResp = await fetch('/api/challenge?account=' + encodeURIComponent(accountRaw));
  if(!chResp.ok) throw new Error('challenge was rejected (' + chResp.status + ')');
  const ch = await chResp.json();
  const proof = await computeProof(password, ch.salt, ch.nonce, normalized);
  const form = new FormData();
  form.append('account', accountRaw);
  form.append('nonce', ch.nonce);
  form.append('proof', proof);
  form.append('mode', document.getElementById('mode').value);
  form.append('bundlePassword', document.getElementById('bundlePassword').value);
  form.append('file', document.getElementById('file').files[0]);
  const up = await fetch('/api/upload', {method:'POST', body: form});
  const text = await up.text();
  result.textContent = (up.ok ? 'Done: ' : 'Failed (' + up.status + '): ') + text;
 } catch(err) {
  result.textContent = 'Failed: ' + err.message;
 }
});
</script>
</body>
</html>
";
    }
}
