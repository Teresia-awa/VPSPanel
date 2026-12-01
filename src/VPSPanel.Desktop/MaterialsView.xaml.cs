using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

public partial class MaterialsView : UserControl
{
    private LocalPaths? paths;
    private CancellationTokenSource? loading;
    public MaterialsView(){InitializeComponent();Loaded+=async (_,_)=>await Refresh(); Unloaded+=(_,_)=>loading?.Cancel();}
    internal void Attach(LocalPaths p){paths=p;if(IsLoaded)_=Refresh();}
    private async Task Refresh()
    {
        if(paths==null)return;
        try{
            var m=await Task.Run(()=>ReleasePackages.InspectLinux(paths.FindRecoveryAssets(AppContext.BaseDirectory)));
            Status.Text=$"Xray {m.XrayVersion} · Relay {m.RelayVersion} · {(m.Current?"已校验":"需要更新")}";
        }catch{Status.Text="尚无可用材料，请下载或导入。";}
    }
    internal static (string Zip,string Hash)? Choose(Window owner,string asset)
    {
        var zip=new OpenFileDialog{Title="选择 "+asset,Filter="发布包|*.zip",CheckFileExists=true};
        if(zip.ShowDialog(owner)!=true)return null;
        var sum=Path.Combine(Path.GetDirectoryName(zip.FileName)!,ReleaseService.Sums);
        if(!File.Exists(sum)){
            var pick=new OpenFileDialog{Title="选择同一版本的 SHA256SUMS.txt",Filter="SHA-256 校验清单|*.txt"};
            if(pick.ShowDialog(owner)!=true)return null;
            sum=pick.FileName;
        }
        return(zip.FileName,ReleasePackages.PublishedHash(zip.FileName,asset,sum));
    }
    private async void Download(object sender,RoutedEventArgs e)=>await Run(true);
    private async void Import(object sender,RoutedEventArgs e)=>await Run(false);
    private async Task Run(bool online)
    {
        if(paths==null || loading!=null)return;
        using var operation=new CancellationTokenSource(); loading=operation;
        var temp=Directory.CreateTempSubdirectory("VPSPanel-material-");IsEnabled=false;
        try{
            (string Path,string Hash) package;
            if(online){Status.Text="正在获取 Release 和 SHA-256 清单…";using var api=new ReleaseService();
                var release=await api.Latest(operation.Token);package=await api.Download(release,ReleaseService.Linux,temp.FullName,operation.Token);}
            else{var picked=Choose(Window.GetWindow(this),ReleaseService.Linux);if(picked==null)return;package=picked.Value;}
            Status.Text="正在核对 ZIP、Linux 架构及四项文件指纹…";
            await Task.Run(()=>ReleasePackages.ImportLinux(paths,package.Path,package.Hash),operation.Token);
            await Refresh();
        }catch(Exception ex){Status.Text=MainWindow.Message(ex);}
        finally{temp.Delete(true);IsEnabled=true;loading=null;}
    }
}
