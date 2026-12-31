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
    public static class Configuration
    {
        public static string DefaultLibraryFolderName => "config";
    }

    public static class BasisNetworkServerLibrary
    {
        public static void BroadcastLibraryToAll() { }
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
