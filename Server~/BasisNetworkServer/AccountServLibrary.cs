using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Xml.Serialization;
using Basis.Network.Core;
using BasisNetworking.InitialData;

namespace BasisAccountServ
{
    internal static class AccountServLibrary
    {
        private static readonly object Gate = new object();
        private static readonly List<RegistryEntry> Registry =
            new List<RegistryEntry>();

        private static bool _loaded;
        private static string _statePath;

        internal sealed class Item
        {
            public string Id;
            public string Name;
            public int Mode;
            public string Kind;
            public string Url;
            public string OwnerAccount;
            public bool Hidden;
            public string HiddenBy;
            public DateTime? HiddenUtc;
            public DateTime CreatedUtc;
            public bool CanHide;
            public bool CanRepublish;
            public bool CanDelete;
        }

        private sealed class RegistryEntry
        {
            public string Id;
            public string Url;
            public int Mode;
            public string OwnerAccount;
            public bool Hidden;
            public string HiddenBy;
            public DateTime? HiddenUtc;
            public string HideReason;
            public DateTime CreatedUtc;
        }

        private sealed class PersistedState
        {
            public int Version { get; set; }
            public List<PersistedEntry> Items { get; set; } =
                new List<PersistedEntry>();
        }

        private sealed class PersistedEntry
        {
            public string Id { get; set; }
            public string Url { get; set; }
            public int Mode { get; set; }
            public string OwnerAccount { get; set; }
            public bool Hidden { get; set; }
            public string HiddenBy { get; set; }
            public DateTime? HiddenUtc { get; set; }
            public string HideReason { get; set; }
            public DateTime CreatedUtc { get; set; }
        }

        internal static void Initialize()
        {
            lock (Gate)
                EnsureLoadedLocked();
        }

        internal static void ResetForTests()
        {
            lock (Gate)
            {
                Registry.Clear();
                _loaded = false;
                _statePath = null;
            }
        }

        internal static void RecordUpload(string fileName, string url,
            int mode, string ownerAccount)
        {
            if (string.IsNullOrWhiteSpace(fileName))
                return;
            lock (Gate)
            {
                EnsureLoadedLocked();
                RegistryEntry entry = FindLocked(fileName);
                if (entry == null)
                {
                    entry = new RegistryEntry { Id = fileName };
                    Registry.Add(entry);
                }
                entry.Url = url ?? string.Empty;
                entry.Mode = mode;
                entry.OwnerAccount = ownerAccount ?? string.Empty;
                entry.Hidden = false;
                entry.HiddenBy = string.Empty;
                entry.HiddenUtc = null;
                entry.HideReason = string.Empty;
                entry.CreatedUtc = DateTime.UtcNow;
                if (!SaveStateLocked())
                {
                    BNL.LogError("[AccountServ] Library: owner of " +
                                 fileName + " could not be recorded.");
                }
            }
        }

        internal static List<Item> ListItems(string actor)
        {
            lock (Gate)
            {
                EnsureLoadedLocked();
                bool moderator = IsModerator(actor);
                return ScanLocked()
                    .Where(item => !item.Hidden || moderator ||
                        SameAccount(item.OwnerAccount, actor))
                    .Select(item =>
                    {
                        bool canManage = CanManage(actor, item, moderator);
                        item.CanHide = !item.Hidden && canManage;
                        item.CanRepublish = item.Hidden && canManage;
                        item.CanDelete = item.Hidden && canManage;
                        return item;
                    })
                    .OrderBy(item => item.Hidden)
                    .ThenBy(item => item.Name, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(item => item.Id, StringComparer.Ordinal)
                    .ToList();
            }
        }

        internal static bool TryHide(string actor, string id, string reason,
            out int status, out string error, out Item item,
            out bool alreadyHidden)
        {
            status = 200;
            error = null;
            item = null;
            alreadyHidden = false;
            if (!IsValidId(id))
            {
                status = 400;
                error = "id must be a library item id from /internal/library/list.";
                return false;
            }
            lock (Gate)
            {
                EnsureLoadedLocked();
                item = ScanLocked().FirstOrDefault(i => i.Id == id);
                if (item == null)
                {
                    status = 404;
                    error = "Library item not found.";
                    return false;
                }
                bool moderator = IsModerator(actor);
                if (!CanManage(actor, item, moderator))
                {
                    status = 403;
                    error = string.IsNullOrEmpty(item.OwnerAccount)
                        ? "This item has no recorded owner, so only a moderator or administrator can hide it."
                        : "Only the owner, a moderator or an administrator can hide this item.";
                    return false;
                }
                if (item.Hidden)
                {
                    alreadyHidden = true;
                    return true;
                }
                string folder = LibraryFolder();
                string source = Path.Combine(folder, item.Id);
                string hiddenFolder = Path.Combine(folder, "hidden");
                string destination = Path.Combine(hiddenFolder, item.Id);
                BasisDefaultLibraryConfiguration loaded = null;
                try
                {
                    Directory.CreateDirectory(hiddenFolder);
                    if (File.Exists(destination))
                        File.Delete(destination);
                    File.Move(source, destination);
                }
                catch (Exception ex)
                {
                    status = 500;
                    error = "The library item could not be hidden: " +
                            ex.Message;
                    return false;
                }
                int itemMode = item.Mode;
                string itemUrl = item.Url;
                loaded = BasisDefaultLibraryLoader.LoadedItems
                    .FirstOrDefault(c => c != null && c.Mode == itemMode &&
                        string.Equals(c.Url, itemUrl,
                            StringComparison.OrdinalIgnoreCase));
                if (loaded != null)
                    BasisDefaultLibraryLoader.LoadedItems.Remove(loaded);
                RegistryEntry entry = FindLocked(item.Id);
                bool added = false;
                if (entry == null)
                {
                    entry = new RegistryEntry
                    {
                        Id = item.Id,
                        Url = item.Url,
                        Mode = item.Mode,
                        OwnerAccount = item.OwnerAccount ?? string.Empty,
                        CreatedUtc = item.CreatedUtc
                    };
                    Registry.Add(entry);
                    added = true;
                }
                string previousHiddenBy = entry.HiddenBy;
                DateTime? previousHiddenUtc = entry.HiddenUtc;
                string previousReason = entry.HideReason;
                entry.Hidden = true;
                entry.HiddenBy = actor;
                entry.HiddenUtc = DateTime.UtcNow;
                entry.HideReason = reason;
                if (!SaveStateLocked())
                {
                    entry.Hidden = false;
                    entry.HiddenBy = previousHiddenBy;
                    entry.HiddenUtc = previousHiddenUtc;
                    entry.HideReason = previousReason;
                    if (added)
                        Registry.Remove(entry);
                    try { File.Move(destination, source); }
                    catch { }
                    if (loaded != null)
                        BasisDefaultLibraryLoader.LoadedItems.Add(loaded);
                    BasisNetworkServerLibrary.BroadcastLibraryToAll();
                    status = 500;
                    error = "The library item could not be hidden.";
                    return false;
                }
                BasisNetworkServerLibrary.BroadcastLibraryToAll();
                item.Hidden = true;
                item.HiddenBy = actor;
                item.HiddenUtc = entry.HiddenUtc;
                item.CanHide = false;
                item.CanRepublish = true;
                item.CanDelete = true;
                string scope = AccountServPermissions.WorldSlug ??
                    AccountServPermissions.GlobalScope;
                AccountServPermissions.AppendAudit(actor, "library.hide",
                    string.IsNullOrEmpty(item.OwnerAccount)
                        ? item.Id
                        : item.OwnerAccount,
                    scope, reason, item.Id + " " + item.Url);
                BNL.Log("[AccountServ] Library: account '" + actor +
                        "' hid item " + item.Id + ".");
                return true;
            }
        }

        internal static bool TryRepublish(string actor, string id,
            string reason, out int status, out string error, out Item item,
            out bool alreadyPublished)
        {
            status = 200;
            error = null;
            item = null;
            alreadyPublished = false;
            if (!IsValidId(id))
            {
                status = 400;
                error = "id must be a library item id from /internal/library/list.";
                return false;
            }
            lock (Gate)
            {
                EnsureLoadedLocked();
                item = ScanLocked().FirstOrDefault(i => i.Id == id);
                if (item == null)
                {
                    status = 404;
                    error = "Library item not found.";
                    return false;
                }
                bool moderator = IsModerator(actor);
                if (!CanManage(actor, item, moderator))
                {
                    status = 403;
                    error = string.IsNullOrEmpty(item.OwnerAccount)
                        ? "This item has no recorded owner, so only a moderator or administrator can republish it."
                        : "Only the owner, a moderator or an administrator can republish this item.";
                    return false;
                }
                if (!item.Hidden)
                {
                    alreadyPublished = true;
                    return true;
                }
                string folder = LibraryFolder();
                string source = Path.Combine(folder, "hidden", item.Id);
                string destination = Path.Combine(folder, item.Id);
                BasisDefaultLibraryConfiguration config;
                try
                {
                    var serializer = new XmlSerializer(
                        typeof(BasisDefaultLibraryConfiguration));
                    using (var reader = new StreamReader(source))
                        config = (BasisDefaultLibraryConfiguration)
                            serializer.Deserialize(reader);
                }
                catch (Exception ex)
                {
                    status = 500;
                    error = "The library item could not be republished: " +
                            ex.Message;
                    return false;
                }
                if (config == null || string.IsNullOrEmpty(config.Url))
                {
                    status = 500;
                    error = "The library item could not be republished.";
                    return false;
                }
                try
                {
                    Directory.CreateDirectory(folder);
                    if (File.Exists(destination))
                        File.Delete(destination);
                    File.Move(source, destination);
                }
                catch (Exception ex)
                {
                    status = 500;
                    error = "The library item could not be republished: " +
                            ex.Message;
                    return false;
                }
                int itemMode = item.Mode;
                string itemUrl = item.Url;
                bool loadedAdded = !BasisDefaultLibraryLoader.LoadedItems
                    .Any(c => c != null && c.Mode == itemMode &&
                        string.Equals(c.Url, itemUrl,
                            StringComparison.OrdinalIgnoreCase));
                if (loadedAdded)
                    BasisDefaultLibraryLoader.LoadedItems.Add(config);
                RegistryEntry entry = FindLocked(item.Id);
                bool added = false;
                if (entry == null)
                {
                    entry = new RegistryEntry
                    {
                        Id = item.Id,
                        Url = item.Url,
                        Mode = item.Mode,
                        OwnerAccount = item.OwnerAccount ?? string.Empty,
                        CreatedUtc = item.CreatedUtc
                    };
                    Registry.Add(entry);
                    added = true;
                }
                bool previousHidden = entry.Hidden;
                string previousHiddenBy = entry.HiddenBy;
                DateTime? previousHiddenUtc = entry.HiddenUtc;
                string previousReason = entry.HideReason;
                entry.Hidden = false;
                entry.HiddenBy = string.Empty;
                entry.HiddenUtc = null;
                entry.HideReason = string.Empty;
                if (!SaveStateLocked())
                {
                    entry.Hidden = previousHidden;
                    entry.HiddenBy = previousHiddenBy;
                    entry.HiddenUtc = previousHiddenUtc;
                    entry.HideReason = previousReason;
                    if (added)
                        Registry.Remove(entry);
                    try { File.Move(destination, source); }
                    catch { }
                    if (loadedAdded)
                        BasisDefaultLibraryLoader.LoadedItems.Remove(config);
                    BasisNetworkServerLibrary.BroadcastLibraryToAll();
                    status = 500;
                    error = "The library item could not be republished.";
                    return false;
                }
                BasisNetworkServerLibrary.BroadcastLibraryToAll();
                item.Hidden = false;
                item.HiddenBy = string.Empty;
                item.HiddenUtc = null;
                item.CanHide = true;
                item.CanRepublish = false;
                item.CanDelete = false;
                string scope = AccountServPermissions.WorldSlug ??
                    AccountServPermissions.GlobalScope;
                AccountServPermissions.AppendAudit(actor, "library.republish",
                    string.IsNullOrEmpty(item.OwnerAccount)
                        ? item.Id
                        : item.OwnerAccount,
                    scope, reason, item.Id + " " + item.Url);
                BNL.Log("[AccountServ] Library: account '" + actor +
                        "' republished item " + item.Id + ".");
                return true;
            }
        }

        internal static bool TryDelete(string actor, string id, string reason,
            out int status, out string error, out Item item)
        {
            status = 200;
            error = null;
            item = null;
            if (!IsValidId(id))
            {
                status = 400;
                error = "id must be a library item id from /internal/library/list.";
                return false;
            }
            lock (Gate)
            {
                EnsureLoadedLocked();
                item = ScanLocked().FirstOrDefault(i => i.Id == id);
                if (item == null)
                {
                    status = 404;
                    error = "Library item not found.";
                    return false;
                }
                bool moderator = IsModerator(actor);
                if (!CanManage(actor, item, moderator))
                {
                    status = 403;
                    error = string.IsNullOrEmpty(item.OwnerAccount)
                        ? "This item has no recorded owner, so only a moderator or administrator can delete it."
                        : "Only the owner, a moderator or an administrator can delete this item.";
                    return false;
                }
                if (!item.Hidden)
                {
                    status = 409;
                    error = "Only a hidden library item can be deleted. Hide it first.";
                    return false;
                }
                string source = Path.Combine(LibraryFolder(), "hidden",
                    item.Id);
                string temporary = source + ".deleting-" +
                    Guid.NewGuid().ToString("N");
                try
                {
                    File.Move(source, temporary);
                }
                catch (Exception ex)
                {
                    status = 500;
                    error = "The library item could not be deleted: " +
                            ex.Message;
                    return false;
                }
                int itemMode = item.Mode;
                string itemUrl = item.Url;
                BasisDefaultLibraryConfiguration loaded =
                    BasisDefaultLibraryLoader.LoadedItems
                        .FirstOrDefault(c => c != null && c.Mode == itemMode &&
                            string.Equals(c.Url, itemUrl,
                                StringComparison.OrdinalIgnoreCase));
                if (loaded != null)
                    BasisDefaultLibraryLoader.LoadedItems.Remove(loaded);
                RegistryEntry entry = FindLocked(item.Id);
                int entryIndex = entry == null ? -1 : Registry.IndexOf(entry);
                if (entry != null)
                    Registry.Remove(entry);
                if (!SaveStateLocked())
                {
                    if (entry != null)
                        Registry.Insert(entryIndex, entry);
                    try { File.Move(temporary, source); }
                    catch { }
                    if (loaded != null)
                        BasisDefaultLibraryLoader.LoadedItems.Add(loaded);
                    BasisNetworkServerLibrary.BroadcastLibraryToAll();
                    status = 500;
                    error = "The library item could not be deleted.";
                    return false;
                }
                try { File.Delete(temporary); }
                catch (Exception ex)
                {
                    BNL.LogError("[AccountServ] Library: deleted item file " +
                                 temporary + " could not be removed: " +
                                 ex.Message);
                }
                BasisNetworkServerLibrary.BroadcastLibraryToAll();
                item.CanHide = false;
                item.CanRepublish = false;
                item.CanDelete = false;
                string scope = AccountServPermissions.WorldSlug ??
                    AccountServPermissions.GlobalScope;
                AccountServPermissions.AppendAudit(actor, "library.delete",
                    string.IsNullOrEmpty(item.OwnerAccount)
                        ? item.Id
                        : item.OwnerAccount,
                    scope, reason, item.Id + " " + item.Url);
                BNL.Log("[AccountServ] Library: account '" + actor +
                        "' deleted item " + item.Id + ".");
                return true;
            }
        }

        private static bool IsModerator(string actor)
        {
            if (AccountServPermissions.GlobalLevel(actor) >=
                AccountServPermissions.ModeratorLevel)
                return true;
            string slug = AccountServPermissions.WorldSlug;
            return !string.IsNullOrEmpty(slug) &&
                AccountServPermissions.EffectiveLevel(actor, slug) >=
                    AccountServPermissions.ModeratorLevel;
        }

        private static bool CanManage(string actor, Item item, bool moderator)
        {
            return moderator ||
                (!string.IsNullOrEmpty(item.OwnerAccount) &&
                 SameAccount(item.OwnerAccount, actor));
        }

        private static bool SameAccount(string first, string second)
        {
            return !string.IsNullOrEmpty(first) &&
                string.Equals(first.Trim(), (second ?? string.Empty).Trim(),
                    StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsValidId(string id)
        {
            if (string.IsNullOrWhiteSpace(id) || id.Length > 255)
                return false;
            if (id.IndexOf('/') >= 0 || id.IndexOf('\\') >= 0 ||
                id.IndexOf("..", StringComparison.Ordinal) >= 0)
                return false;
            return id.EndsWith(".xml", StringComparison.OrdinalIgnoreCase);
        }

        private static string LibraryFolder()
        {
            string configured = Environment.GetEnvironmentVariable(
                "ACCOUNTSERV_LIBRARY_FOLDER");
            if (!string.IsNullOrWhiteSpace(configured))
            {
                configured = configured.Trim();
                return Path.IsPathRooted(configured)
                    ? configured
                    : Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
                        configured);
            }
            return Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
                Configuration.DefaultLibraryFolderName);
        }

        private static List<Item> ScanLocked()
        {
            var items = new List<Item>();
            string folder = LibraryFolder();
            ScanFolderLocked(items, folder, false);
            ScanFolderLocked(items, Path.Combine(folder, "hidden"), true);
            return items;
        }

        private static void ScanFolderLocked(List<Item> items, string folder,
            bool hidden)
        {
            if (!Directory.Exists(folder))
                return;
            var serializer =
                new XmlSerializer(typeof(BasisDefaultLibraryConfiguration));
            foreach (string file in Directory.GetFiles(folder, "*.xml"))
            {
                string id = Path.GetFileName(file);
                if (items.Any(i => i.Id == id))
                    continue;
                BasisDefaultLibraryConfiguration config;
                try
                {
                    using (var reader = new StreamReader(file))
                        config = (BasisDefaultLibraryConfiguration)
                            serializer.Deserialize(reader);
                }
                catch (Exception ex)
                {
                    BNL.LogError("[AccountServ] Library: skipping unreadable item " +
                                 file + ": " + ex.Message);
                    continue;
                }
                if (config == null || string.IsNullOrEmpty(config.Url))
                    continue;
                RegistryEntry entry = FindLocked(id);
                items.Add(new Item
                {
                    Id = id,
                    Name = ItemName(config.Url, id),
                    Mode = config.Mode,
                    Kind = KindName(config.Mode),
                    Url = config.Url,
                    OwnerAccount = entry == null ||
                        string.IsNullOrEmpty(entry.OwnerAccount)
                        ? null
                        : entry.OwnerAccount,
                    Hidden = hidden,
                    HiddenBy = entry == null
                        ? string.Empty
                        : entry.HiddenBy ?? string.Empty,
                    HiddenUtc = entry == null ? null : entry.HiddenUtc,
                    CreatedUtc = entry != null &&
                        entry.CreatedUtc != default(DateTime)
                        ? entry.CreatedUtc
                        : File.GetCreationTimeUtc(file)
                });
            }
        }

        private static string KindName(int mode)
        {
            if (mode == 0) return "avatar";
            if (mode == 1) return "world";
            if (mode == 2) return "prop";
            return "item";
        }

        private static string ItemName(string url, string id)
        {
            try
            {
                string path = new Uri(url).AbsolutePath;
                string name = Uri.UnescapeDataString(
                    path.Substring(path.LastIndexOf('/') + 1));
                if (!string.IsNullOrWhiteSpace(name))
                    return name;
            }
            catch { }
            return id;
        }

        private static RegistryEntry FindLocked(string id)
        {
            return Registry.FirstOrDefault(e =>
                string.Equals(e.Id, id, StringComparison.Ordinal));
        }

        private static void EnsureLoadedLocked()
        {
            if (_loaded) return;
            _loaded = true;
            _statePath = AccountServStateFile.ResolvePath(
                "ACCOUNTSERV_LIBRARY_STATE_PATH",
                "accountserv-library.json");
            if (!File.Exists(_statePath)) return;
            try
            {
                PersistedState state =
                    JsonSerializer.Deserialize<PersistedState>(
                        File.ReadAllText(_statePath));
                if (state == null || state.Items == null) return;
                foreach (PersistedEntry entry in state.Items)
                {
                    if (entry == null || string.IsNullOrWhiteSpace(entry.Id) ||
                        FindLocked(entry.Id) != null)
                        continue;
                    Registry.Add(new RegistryEntry
                    {
                        Id = entry.Id,
                        Url = entry.Url ?? string.Empty,
                        Mode = entry.Mode,
                        OwnerAccount = entry.OwnerAccount ?? string.Empty,
                        Hidden = entry.Hidden,
                        HiddenBy = entry.HiddenBy ?? string.Empty,
                        HiddenUtc = entry.HiddenUtc,
                        HideReason = entry.HideReason ?? string.Empty,
                        CreatedUtc = entry.CreatedUtc
                    });
                }
                BNL.Log("[AccountServ] Library: loaded " + Registry.Count +
                        " item record(s) from " + _statePath + ".");
            }
            catch (Exception ex)
            {
                Registry.Clear();
                string preserved =
                    AccountServStateFile.PreserveBroken(_statePath);
                BNL.LogError("[AccountServ] Library: state file " +
                             _statePath + " could not be loaded (" +
                             ex.Message + "); starting with no item records." +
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
                foreach (RegistryEntry entry in Registry)
                {
                    state.Items.Add(new PersistedEntry
                    {
                        Id = entry.Id,
                        Url = entry.Url,
                        Mode = entry.Mode,
                        OwnerAccount = entry.OwnerAccount,
                        Hidden = entry.Hidden,
                        HiddenBy = entry.HiddenBy,
                        HiddenUtc = entry.HiddenUtc,
                        HideReason = entry.HideReason,
                        CreatedUtc = entry.CreatedUtc
                    });
                }
                AccountServStateFile.WriteAtomic(_statePath,
                    JsonSerializer.Serialize(state,
                        new JsonSerializerOptions { WriteIndented = true }));
                return true;
            }
            catch (Exception ex)
            {
                BNL.LogError("[AccountServ] Library: state file " +
                             _statePath + " could not be saved: " +
                             ex.Message);
                return false;
            }
        }
    }
}
