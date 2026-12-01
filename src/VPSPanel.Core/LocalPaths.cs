namespace VPSPanel.Core;

/// <summary>All local state for one desktop or Guard session. Resolving a profile performs no writes.</summary>
public sealed class LocalPaths
{
    public string DataDirectory { get; }
    public string BackupDirectory { get; }
    public bool IsDevelopment { get; }
    public string AppearanceFile => Path.Combine(DataDirectory, "appearance.json");
    public string ConnectionsFile => Path.Combine(DataDirectory, "connections.dpapi");
    public string ConnectionLock => Path.Combine(DataDirectory, "connections.lock");
    public string CredentialsFile => Path.Combine(DataDirectory, "direct-access.dpapi");
    public string GuardDirectory => Path.Combine(DataDirectory, "guard");
    public string MigrationHistory => Path.Combine(DataDirectory, "migration-history.json");
    public string DemoIngress => Path.Combine(DataDirectory, "demo-ingress.dpapi");
    public string GeoDirectory => Path.Combine(DataDirectory, "geo");
    public string AssetCache => Path.Combine(DataDirectory, "recovery-assets");

    public LocalPaths(string directory) : this(directory, true, null) { }

    private LocalPaths(string directory, bool development, string? backups)
    {
        DataDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        IsDevelopment = development;
        BackupDirectory = backups ?? Path.Combine(DataDirectory, "backups");
    }

    public static LocalPaths Resolve(string[] args, out string[] remaining)
        => Resolve(args, Environment.GetEnvironmentVariable("VPSPANEL_DATA_DIR"),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), out remaining);

    internal static LocalPaths Resolve(string[] args, string? environmentRoot, string local, out string[] remaining)
    {
        var options = new List<string>();
        string? selected = null;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] != "--data-dir") { options.Add(args[i]); continue; }
            if (selected != null || ++i >= args.Length || string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith("--"))
                throw new ArgumentException("请在 --data-dir 后指定一个数据目录，且只指定一次。");
            selected = args[i];
        }
        remaining = options.ToArray();
        selected ??= environmentRoot;
        bool demo = options.Contains("--demo");
        string production = Path.Combine(local, "VPSPanel");
        string dev = Path.Combine(local, "VPSPanel-Dev");
        if (!string.IsNullOrEmpty(selected))
        {
            string root = Path.GetFullPath(selected);
            string relative = Path.GetRelativePath(production, root);
            if (relative == "." || (!Path.IsPathRooted(relative) && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar)))
                throw new ArgumentException("隔离数据目录须位于正式数据目录之外。");
            if (demo) return new LocalPaths(Path.Combine(root, "demo"));
            return new LocalPaths(root, true, Path.GetRelativePath(dev, root) == "." ? Path.Combine(local, "VPSPanelBackups-Dev") : null);
        }
        if (demo) return new LocalPaths(Path.Combine(local, "VPSPanel-Demo"));
#if DEBUG
        return new LocalPaths(dev, true, Path.Combine(local, "VPSPanelBackups-Dev"));
#else
        return new LocalPaths(production, false, null);
#endif
    }

    public string FindRecoveryAssets(string applicationDirectory)
    {
        var cache = ReleasePackages.ActiveCache(this) ?? AssetCache;
        if (IsDevelopment) return cache;
        string bundled = Path.Combine(applicationDirectory, "recovery-assets");
        if (File.Exists(Path.Combine(bundled, "assets.json")) && InstallationFiles.All(name => File.Exists(Path.Combine(bundled,name))))
        {
            if (!Directory.Exists(cache)) return bundled;
            try { if (ReleasePackages.InspectLinux(bundled).Current) return bundled; }
            catch (Exception ex) when (ex is IOException or PanelException or System.Text.Json.JsonException) { }
        }
        return cache;
    }

    public void CheckRepositoryLaunch(string applicationDirectory)
    {
        if (IsDevelopment) return;
        for (var dir = new DirectoryInfo(applicationDirectory); dir != null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "VPSPanel.slnx")))
                throw new ArgumentException("仓库内运行 Release 请用 --data-dir 指定开发目录，或设置 VPSPANEL_DATA_DIR。");
    }

    internal static readonly string[] InstallationFiles = ["xray", "relay", "geoip.dat", "geosite.dat"];
}
