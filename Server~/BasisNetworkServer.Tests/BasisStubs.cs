using System;
using System.Collections.Generic;
using System.IO;
using System.Xml.Serialization;

// Minimal stand-ins for the Basis types AccountServService touches. The real members are
// supplied by the Basis Server at build time; only the call shapes used by AccountServ matter.
namespace Basis.Network.Core
{
    public static class BNL
    {
        public static readonly List<string> Messages = new List<string>();
        public static void Log(string message) { lock (Messages) Messages.Add(message); }
        public static void LogError(string message) { lock (Messages) Messages.Add(message); }
    }
}

namespace Basis.Network.Core
{
    public static class BasisNetworkServerLibrary
    {
        public static void BroadcastLibraryToAll() { }
    }
}

public sealed class Configuration
{
    public const string DefaultLibraryFolderName = "defaultlibrary";
    public const string ConfigFolderName = "config";

    public string ServerMotd = string.Empty;

    public static string DefaultPathForTests;

    public static string GetDefaultPath()
    {
        return DefaultPathForTests ?? Path.Combine(
            AppDomain.CurrentDomain.BaseDirectory, ConfigFolderName,
            "config.xml");
    }

    public void SaveToXml(string path)
    {
        string directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        File.WriteAllText(path, ServerMotd ?? string.Empty);
    }
}

public static class NetworkServer
{
    public static Configuration Configuration;
}

namespace BasisNetworkServer.Security
{
    public static class BasisPlayerModeration
    {
        public sealed class KickRecord
        {
            public string Uuid;
            public string Reason;
        }

        public static readonly List<KickRecord> Kicks =
            new List<KickRecord>();

        public static Func<string, string, string> KickHandlerForTests;

        public static string Kick(string uuid, string reason)
        {
            lock (Kicks)
                Kicks.Add(new KickRecord { Uuid = uuid, Reason = reason });
            return KickHandlerForTests != null
                ? KickHandlerForTests(uuid, reason)
                : "kicked";
        }

        public static void ResetForTests()
        {
            lock (Kicks)
                Kicks.Clear();
            KickHandlerForTests = null;
        }
    }
}

namespace BasisNetworking.InitialData
{
    public sealed class BasisDefaultLibraryConfiguration
    {
        public byte Mode { get; set; }
        public string Url { get; set; }
        public string Password { get; set; }
    }

    public static class BasisDefaultLibraryLoader
    {
        public static readonly List<BasisDefaultLibraryConfiguration>
            LoadedItems = new List<BasisDefaultLibraryConfiguration>();

        public static string SaveItem(string folder,
            BasisDefaultLibraryConfiguration config)
        {
            if (config == null || string.IsNullOrWhiteSpace(config.Url))
                return string.Empty;
            string directory = Path.Combine(
                AppDomain.CurrentDomain.BaseDirectory, folder);
            Directory.CreateDirectory(directory);
            string modeName = config.Mode == 0 ? "avatar"
                : config.Mode == 1 ? "world"
                : config.Mode == 2 ? "prop" : "item";
            string stamp = DateTime.UtcNow.ToString("yyyyMMddHHmmssfff");
            string path = Path.Combine(directory,
                modeName + "_" + stamp + ".xml");
            int counter = 1;
            while (File.Exists(path))
            {
                path = Path.Combine(directory,
                    modeName + "_" + stamp + "_" + counter + ".xml");
                counter++;
            }
            var serializer =
                new XmlSerializer(typeof(BasisDefaultLibraryConfiguration));
            using (var writer = new StreamWriter(path))
                serializer.Serialize(writer, config);
            LoadedItems.Add(config);
            return path;
        }
    }
}

namespace BasisPermissions
{
    public sealed class FakePermissionManager
    {
        private readonly Dictionary<string, HashSet<string>> _groups =
            new Dictionary<string, HashSet<string>>();

        public bool IsInGroup(string uuid, string group) =>
            _groups.TryGetValue(group, out HashSet<string> members) && members.Contains(uuid);

        public void AddUserToGroup(string uuid, string group)
        {
            if (!_groups.TryGetValue(group, out HashSet<string> members))
                _groups[group] = members = new HashSet<string>();
            members.Add(uuid);
        }

        public void RemoveUserFromGroup(string uuid, string group)
        {
            if (_groups.TryGetValue(group, out HashSet<string> members))
                members.Remove(uuid);
        }
    }

    public static class PermissionManager
    {
        public static class PermissionIntegration
        {
            public static FakePermissionManager Manager { get; set; } = new FakePermissionManager();
        }
    }
}
