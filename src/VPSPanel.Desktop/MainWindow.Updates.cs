using System.Windows;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

public partial class MainWindow
{
    private PanelRelease? latest;
    private bool updatingDesktop;
    private async Task RefreshRelease(bool show)
    {
        try{
            using var api=new ReleaseService();latest=await api.Latest(lifetime.Token);
            bool newer=latest.Version.CompareTo(ReleaseVersion.Parse(ReleaseService.PanelVersion))>0;
            UpdateStatus.Text=$"当前 v{ReleaseService.PanelVersion} · 最新 v{latest.Version.Value}";
            UpdateBanner.Content="有新版本 v"+latest.Version.Value+"　查看";
            UpdateBanner.Visibility=newer?Visibility.Visible:Visibility.Collapsed;
            if(show && newer)ShowLatest(this,new RoutedEventArgs());
        }catch(Exception ex){UpdateStatus.Text=Message(ex);}
    }
    private async void CheckUpdate(object s,RoutedEventArgs e)=>await RefreshRelease(true);
    private async void ShowLatest(object s,RoutedEventArgs e)
    {
        if(latest==null){await RefreshRelease(true);return;}
        var release=latest;
        var notes=$"当前 v{ReleaseService.PanelVersion}　→　发布 v{release.Version.Value}\n\n{release.Notes}";
        if(release.Version.CompareTo(ReleaseVersion.Parse(ReleaseService.PanelVersion))<=0){MessageBox.Show(this,notes,"版本与更新日志");return;}
        if(MessageBox.Show(this,notes+"\n\n下载并校验此版本？","版本与更新日志",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
        await PrepareUpdate(release);
    }
    private async void ImportDesktop(object s,RoutedEventArgs e)=>await PrepareUpdate(null);
    private async Task PrepareUpdate(PanelRelease? release)
    {
        if(updatingDesktop)return;
        updatingDesktop=true;
        try{
            using var update=new DesktopUpdate(); (string Path,string Hash) pack;
            if(release!=null){using var api=new ReleaseService();UpdateStatus.Text="正在下载并校验桌面包…";
                pack=await api.Download(release,ReleaseService.Desktop,update.Directory,lifetime.Token);}
            else{var picked=MaterialsView.Choose(this,ReleaseService.Desktop);if(picked==null)return;pack=picked.Value;}
            var version=await Task.Run(()=>update.Prepare(pack.Path,pack.Hash,release?.Version),lifetime.Token);
            UpdateStatus.Text=$"v{version.Value} 下载与校验通过。";
            if(!DesktopUpdateAllowed()){UpdateStatus.Text+=" [DEV] 仅供预览，已阻止覆盖程序目录。";return;}
            if(MessageBox.Show(this,"关闭当前面板并安装新版？启动未通过时将还原旧版。","安装 v"+version.Value,MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
            if(update.Start(session.Paths))Application.Current.Shutdown();
        }catch(Exception ex){UpdateStatus.Text=Message(ex);}finally{updatingDesktop=false;}
    }
    private bool DesktopUpdateAllowed()=>DesktopUpdate.CanReplace(session.Paths,AppContext.BaseDirectory);
}
