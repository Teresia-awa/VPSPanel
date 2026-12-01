using System.Security.Cryptography;
using System.Text;
using VPSPanel.Core;
using VPSPanel.Guard;

namespace VPSPanel.Tests;

public sealed class LocalBehaviorTests : IDisposable
{
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("VPSPanel-tests-");

    [Fact]
    public void ProfileOverridesAndDemoKeepStateAndMaterialLookupIsolated()
    {
        string env = Path.Combine(folder.FullName, "env");
        string cli = Path.Combine(folder.FullName, "command line");
        LocalPaths Resolve(params string[] args) => LocalPaths.Resolve(args, env, folder.FullName, out _);
        var custom = Resolve("--data-dir", cli);
        Assert.Equal(cli, custom.DataDirectory);
        Assert.True(custom.IsDevelopment);
        Assert.Equal(env, Resolve().DataDirectory);
        Assert.Equal(Path.Combine(cli, "backups"), custom.BackupDirectory);
        var demo = Resolve("--demo", "--data-dir", cli);
        Assert.Equal(Path.Combine(cli, "demo"), demo.DataDirectory);
        new LocalSettings(Appearance.Light).Save(custom.AppearanceFile);
        Assert.Equal(Appearance.System, LocalSettings.Load(demo.AppearanceFile).Theme);
        var demoSession = PanelSession.Demo(demo);
        Assert.False(File.Exists(custom.ConnectionsFile));
        Assert.Equal(demo.AssetCache, demoSession.AssetDirectory);
        var bundle = Directory.CreateDirectory(Path.Combine(folder.FullName, "recovery-assets"));
        foreach (string name in new[] { "assets.json", "relay", "xray", "geoip.dat", "geosite.dat" })
            File.WriteAllText(Path.Combine(bundle.FullName, name), "fixture");
        Assert.Equal(custom.AssetCache, custom.FindRecoveryAssets(folder.FullName));
        Assert.Equal(demo.AssetCache, demo.FindRecoveryAssets(folder.FullName));
        Assert.Throws<ArgumentException>(() => Resolve("--data-dir"));
        Assert.Throws<ArgumentException>(() => Resolve("--data-dir", Path.Combine(folder.FullName, "VPSPanel", "child")));
    }

    [Fact]
    public void BuildDefaultsAndReleaseBundleLookupUseTheExpectedLayout()
    {
        var paths = LocalPaths.Resolve([], null, folder.FullName, out _);
        var demo = LocalPaths.Resolve(["--demo"], null, folder.FullName, out _);
        Assert.Equal(Path.Combine(folder.FullName, "VPSPanel-Demo"), demo.DataDirectory);
#if DEBUG
        Assert.Equal(Path.Combine(folder.FullName, "VPSPanel-Dev"), paths.DataDirectory);
        Assert.Equal(Path.Combine(folder.FullName, "VPSPanelBackups-Dev"), paths.BackupDirectory);
#else
        Assert.Equal(Path.Combine(folder.FullName, "VPSPanel"), paths.DataDirectory);
        Assert.Equal(Path.Combine(paths.DataDirectory, "backups"), paths.BackupDirectory);
        Assert.False(paths.IsDevelopment);
        var bundle = Directory.CreateDirectory(Path.Combine(folder.FullName, "recovery-assets"));
        foreach (string name in new[] { "assets.json", "relay", "xray", "geoip.dat" })
            File.WriteAllText(Path.Combine(bundle.FullName, name), "fixture");
        Assert.Equal(paths.AssetCache, paths.FindRecoveryAssets(folder.FullName));
        File.WriteAllText(Path.Combine(bundle.FullName, "geosite.dat"), "fixture");
        Assert.Equal(bundle.FullName, paths.FindRecoveryAssets(folder.FullName));
        var exe = Directory.CreateDirectory(Path.Combine(folder.FullName, "publish", "desktop"));
        paths.CheckRepositoryLaunch(exe.FullName);
        File.WriteAllText(Path.Combine(folder.FullName, "VPSPanel.slnx"), "");
        Assert.Throws<ArgumentException>(() => paths.CheckRepositoryLaunch(exe.FullName));
#endif
    }

    [Theory]
    [InlineData(Appearance.System)]
    [InlineData(Appearance.Light)]
    [InlineData(Appearance.Dark)]
    public void AppearanceRoundTrips(Appearance theme)
    {
        string file = Path.Combine(folder.FullName, "appearance.json");
        Assert.Equal(Appearance.System, LocalSettings.Load(file).Theme);
        new LocalSettings(theme).Save(file);
        Assert.Equal(theme, LocalSettings.Load(file).Theme);
        File.WriteAllText(file, "broken");
        Assert.Equal(Appearance.System, LocalSettings.Load(file).Theme);
    }

    [Fact]
    public void RegisteredTermsAreEncryptedAndRecognized()
    {
        var store = new ProtectedTerms(folder.FullName);
        var example = Guid.NewGuid().ToString("N") + ".example.invalid";
        store.Register(example);
        var file = Path.Combine(folder.FullName, "registered.dpapi");
        Assert.DoesNotContain(example, Encoding.UTF8.GetString(File.ReadAllBytes(file)));
        Assert.NotNull(new SecretScanner(store.Read()).Match("see " + example + "/info"));
        File.WriteAllBytes(file, [1, 2, 3]);
        Assert.ThrowsAny<CryptographicException>(() => store.Read());
    }

    [Theory]
    [InlineData("-----BEGIN ", "OPENSSH PRIVATE KEY-----")]
    [InlineData("vless", "://example@node.invalid")]
    [InlineData("hy2", "://example@node.invalid")]
    [InlineData("hysteria2", "://example@node.invalid")]
    [InlineData("ssh_pass", "word: \"fixture-only\"")]
    [InlineData("VPS_", "HOST=fixture.example.org")]
    [InlineData("https://example.invalid/", "sub/fixture-token")]
    public void RecognizesSensitiveFormats(string prefix, string suffix)
        => Assert.NotNull(new SecretScanner([]).Match(prefix + suffix));

    public void Dispose() => folder.Delete(recursive: true);
}
