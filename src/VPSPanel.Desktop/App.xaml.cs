using System.IO;
using System.Windows;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

public partial class App : Application
{
    internal LocalSettings Preferences { get; private set; } = new();

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        LocalPaths paths;
        string[] remaining;
        try
        {
            paths = LocalPaths.Resolve(e.Args, out remaining);
            paths.CheckRepositoryLaunch(AppContext.BaseDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException)
        {
            MessageBox.Show(ex is ArgumentException ? ex.Message : "请检查数据目录路径。", "VPS 代理管理面板");
            Shutdown(2);
            return;
        }
        try { Preferences = LocalSettings.Load(paths.AppearanceFile); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show("外观设置读取失败，本次跟随系统。", "VPS 代理管理面板");
        }
        ApplyTheme(Preferences.Theme);
        MainWindow = new MainWindow(remaining.Contains("--demo") ? PanelSession.Demo(paths) : new PanelSession(paths));
        if (Environment.GetEnvironmentVariable("VPSPANEL_STARTUP_EVENT") is { } signal &&
            System.Text.RegularExpressions.Regex.IsMatch(signal, @"\ALocal\\VPSPanelReady-[a-f0-9]{32}\z"))
        {
            Environment.SetEnvironmentVariable("VPSPANEL_STARTUP_EVENT",null);
            MainWindow.ContentRendered += (_,_) => { try { using var ready=EventWaitHandle.OpenExisting(signal); ready.Set(); } catch(WaitHandleCannotBeOpenedException) { } };
        }
        MainWindow.Show();
    }

    internal void ChangeTheme(Appearance theme, LocalPaths paths)
    {
        var next = Preferences with { Theme = theme };
        next.Save(paths.AppearanceFile);
        Preferences = next;
        ApplyTheme(theme);
    }

    private void ApplyTheme(Appearance theme)
    {
#pragma warning disable WPF0001
        ThemeMode = theme switch
        {
            Appearance.Light => ThemeMode.Light,
            Appearance.Dark => ThemeMode.Dark,
            _ => ThemeMode.System
        };
#pragma warning restore WPF0001
    }
}
