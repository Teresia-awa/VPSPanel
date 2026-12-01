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
        EventManager.RegisterClassHandler(typeof(Window), FrameworkElement.LoadedEvent, new RoutedEventHandler((sender,args) => {
            if (!ReferenceEquals(sender,args.OriginalSource)) return;
            var window = (Window)sender;
            ColorCaption(window);
            if (window.Content is FrameworkElement content) PanelMotion.Enter(content);
        }));
        EventManager.RegisterClassHandler(typeof(System.Windows.Controls.TabControl),
            System.Windows.Controls.Primitives.Selector.SelectionChangedEvent,
            new System.Windows.Controls.SelectionChangedEventHandler(PanelMotion.OnTabChanged));
        Microsoft.Win32.SystemEvents.UserPreferenceChanged += OnSystemAppearance;
        Exit += (_,_)=>Microsoft.Win32.SystemEvents.UserPreferenceChanged -= OnSystemAppearance;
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

    internal void RememberRail(bool collapsed, LocalPaths paths)
    {
        var next = Preferences with { SidebarCollapsed = collapsed };
        next.Save(paths.AppearanceFile);
        Preferences = next;
    }

    internal void RefreshPalette(Appearance theme)
    {
        bool dark = theme == Appearance.Dark || theme == Appearance.System &&
            Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0;
        var uri = new Uri($"/VPSPanel.Desktop;component/Themes/Overview{(dark ? "Dark" : "Light")}.xaml", UriKind.Relative);
        var dictionaries = Resources.MergedDictionaries;
        var previous = dictionaries.FirstOrDefault(d => d.Source?.OriginalString.Contains("Themes/Overview") == true);
        if (previous?.Source == uri) return;
        var palette = new ResourceDictionary { Source = uri };
        if (previous != null) dictionaries.Remove(previous);
        dictionaries.Add(palette);
        foreach(Window window in Windows) ColorCaption(window);
    }

    private void OnSystemAppearance(object sender, Microsoft.Win32.UserPreferenceChangedEventArgs e)
    {
        if(Preferences.Theme==Appearance.System) Dispatcher.InvokeAsync(()=>RefreshPalette(Appearance.System));
    }
    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd,int attribute,ref int value,int size);
    private void ColorCaption(Window window)
    {
        var hwnd=new System.Windows.Interop.WindowInteropHelper(window).Handle;
        if(hwnd==IntPtr.Zero || !OperatingSystem.IsWindowsVersionAtLeast(10,0,22000))return;
        foreach(var (attribute,key) in new[]{(35,"Sidebar"),(36,"Text")}){
            if(TryFindResource(key) is not System.Windows.Media.SolidColorBrush brush)continue;
            var color=brush.Color;
            int value=color.R | color.G<<8 | color.B<<16;
            DwmSetWindowAttribute(hwnd,attribute,ref value,sizeof(int));
        }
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
        RefreshPalette(theme);
    }
}
