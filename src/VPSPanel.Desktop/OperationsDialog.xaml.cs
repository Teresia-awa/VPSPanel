using System.Windows;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

public partial class OperationsDialog : Window
{
    private readonly PanelSession session;
    private readonly RemoteInstallation machine;
    private readonly DirectLogin? login;
    private bool running;
    public bool Completed {get;private set;}
    internal OperationsDialog(PanelSession session,RemoteInstallation machine,DirectLogin? login)
    {
        InitializeComponent();this.session=session;this.machine=machine;this.login=login;
        bool blank=machine.State==RemoteState.NoXrayDetected;
        Heading.Text=ActionName(machine.State);
        Scope.Text="目标主机 "+machine.Target.Host+"。"+(blank?"将安装并启用 Xray 与 Relay。失败会清理本次安装，宿主机 DNS 保留原设置。":
            machine.State==RemoteState.RelayOutdated?$"Relay {machine.Version} → {RecoveryPackage.RelayVersion}。仅替换 Relay 并重启，五分钟看门狗负责回滚。":
            "保留原 Xray 配置，通过独立 systemd drop-in 切换受管配置。入口会短暂重启，五分钟看门狗负责回滚。");
        Fields.Visibility=blank?Visibility.Visible:Visibility.Collapsed;
        PublicHost.Text=machine.Target.Host;Materials.Attach(session.Paths);
        Closing+=(_,e)=>{if(running)e.Cancel=true;};
    }
    internal static string ActionName(RemoteState state)=>state switch{
        RemoteState.NoXrayDetected=>"从零初始化 Xray + Relay",RemoteState.UnmanagedWithXray=>"一键安全接管",RemoteState.RelayOutdated=>"升级远端 Relay",_=>"Relay 已是目标版本"};
    private async void Execute(object sender,RoutedEventArgs e)
    {
        if(!int.TryParse(Port.Text,out int port)){Status.Text="请输入有效端口。";return;}
        running=true;Run.IsEnabled=Done.IsEnabled=Fields.IsEnabled=Materials.IsEnabled=false;
        try{
            var options=new InstallOptions(port,Sni.Text.Trim(),Remark.Text.Trim(),PublicHost.Text.Trim(),Region.SelectedIndex==0);
            var progress=new Progress<OperationStep>(s=>{Bar.Value=s.Index;Status.Text=s.Description;Log.AppendText(s.Index+" / 5  "+s.Description+Environment.NewLine);});
            var link=await session.Operate(machine,login,options,CancellationToken.None,progress,new Progress<string>(line=>Log.AppendText("SSH · "+line+Environment.NewLine)));
            Completed=true;Run.Visibility=Visibility.Collapsed;
            if(link!=null){Share.Text=link;Share.Visibility=CopyLink.Visibility=Visibility.Visible;}
            Done.Content="完成";
        }catch(Exception ex){Status.Text=MainWindow.Message(ex);Log.AppendText(Status.Text+Environment.NewLine);}
        finally{running=false;Done.IsEnabled=true;Run.IsEnabled=Fields.IsEnabled=Materials.IsEnabled=!Completed;}
    }
    private void Copy(object s,RoutedEventArgs e){try{Clipboard.SetText(Share.Text);Status.Text="客户端链接已复制。";}catch(System.Runtime.InteropServices.COMException){Status.Text="剪贴板正忙，请再试一次。";}}
}
