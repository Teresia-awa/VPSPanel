using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

public partial class MainWindow : Window
{
    private App Panel => (App)Application.Current;
    private readonly CancellationTokenSource lifetime = new();
    private string sshState = "SSH 待连接";
    private readonly PanelSession session;
    private bool loadingFailureChoices, loadingEncryptedDns, dnsEditorDirty;
    private SshTarget? dnsEditorTarget;
    private sealed record FailureChoice(ExitFailurePolicy Policy,string Label);

    internal static string Message(Exception ex) => ex switch
    {
        PanelException => ex.Message,
        OperationCanceledException => "操作已取消。",
        System.ComponentModel.Win32Exception => "系统 OpenSSH 未能启动，请检查 Windows 的 OpenSSH 客户端。",
        System.Security.Cryptography.CryptographicException => "当前 Windows 用户无法解密本机配置。请核对账户或恢复本机备份。",
        IOException or UnauthorizedAccessException => "读取或保存失败，请检查文件权限和其他面板窗口。",
        _ => "数据格式或操作异常。请核对配置再重试。"
    };

    internal MainWindow(PanelSession session)
    {
        this.session=session;
        InitializeComponent();
        if (session.IsDemo) Title += " · 离线演示";
        if (session.Paths.IsDevelopment) Title += " [DEV]";
        DataDirectoryText.Text = session.Paths.DataDirectory;
        SettingsMaterials.Attach(session.Paths);
        UpdateStatus.Text="当前版本 v"+ReleaseService.PanelVersion;
        if(!session.IsDemo && !session.Paths.IsDevelopment) Loaded+=async (_,_)=>await RefreshRelease(false);
        Panel.RefreshPalette(Panel.Preferences.Theme);
        ThemePicker.SelectedValue = Panel.Preferences.Theme.ToString();
        try { session.Load(); }
        catch (Exception ex) { MessageBox.Show(Message(ex), Title); }
        HomePage.Attach(session, lifetime.Token);
        Overview.FooterChanged+=(status,brush)=>{
            SideStatus.Text=session.IsDemo ? "离线演示" : "单主机工作台";
            NetworkCongestion.Text=Overview.SchedulerState.Text;
            HostTitle.Text=session.Current?.Target.Host ?? "尚未选择主机";
            HostStatus.Text=$"{(session.IsDemo ? "演示主机" : sshState)}　·　{status}　·　Relay {HomePage.ObservedRelayVersion ?? (session.IsDemo ? RecoveryPackage.RelayVersion : "—")} / Xray {session.Current?.Version ?? "—"}　{Overview.Stamp}";
            SideDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty,brush);
        };
        Overview.LimitsRequested+=()=>Nav.SelectedIndex=3;
        HomePage.SnapshotRequested+=()=>ShowPage(true);
        HomePage.ConnectionStateChanged+=state=>{sshState=state;Overview.UpdateHeader();};
        Overview.SampleChanged += sample=>ExitsPage.List.Tag=sample;
        Overview.Attach(session,lifetime.Token);
        var freshness=new System.Windows.Threading.DispatcherTimer { Interval=TimeSpan.FromSeconds(5) };
        freshness.Tick+=(_,_)=>{
            if(!Overview.IsVisible && Overview.LastSample is {} t && DateTimeOffset.UtcNow-t>TimeSpan.FromSeconds(30) && ExitsPage.List.Tag!=null) Overview.UpdateHeader();
        };
        freshness.Start();
        Closed+=(_,_)=>freshness.Stop();
        HomePage.RestoreRequested+=(target,direct)=>{Nav.SelectedIndex=4;MigrationPage.SetRestoreTarget(target,direct);};
        HomePage.ConfigurationRead+=async ()=>{
            if(Nav.SelectedIndex==0 && !HomePage.NeedsUpgrade && session.Current?.ManagedRevision!=null){
                await Overview.StartMonitoring();
            }
        };
        ExitsPage.Attach(session, lifetime.Token);
        PreviewKeyDown += (_,e) => { if(Nav.SelectedIndex==1) ExitsPage.HandlePaste(e); };
        RulesPage.Attach(session,lifetime.Token);
        MigrationPage.Attach(session,lifetime.Token);
        var limits = RulesPage.OverallLimit.Content;
        RulesPage.OverallLimit.Content = null;
        RulesPage.OverallLimit.Visibility = Visibility.Collapsed;
        LimitsHost.Content = limits;
        ExitsPage.Publisher.Feedback+=Notify;
        ExitsPage.Publisher.HasUnsavedForm=()=>ExitsPage.HasEdits || dnsEditorDirty || RulesPage.Publisher.HasUnsavedForm?.Invoke()==true;
        HomePage.ConfigurationRead += ()=>Notify(HomePage.OpsAction.Visibility==Visibility.Visible
            ? HomePage.OpsState.Text+"。可在「远程快照」打开运维向导。" : "");
        session.Changed+=RefreshDrafts;
        RefreshDrafts();
        ApplyRail(Panel.Preferences.SidebarCollapsed);
        ShowPage(false);
        session.Changed+=RefreshFailureChoices;
        RefreshFailureChoices();
        session.Changed+=RefreshEncryptedDns;
        RefreshEncryptedDns();
        Closed += (_, _) => { lifetime.Cancel(); session.ClearSessionCredentials(); };
    }

    private void RefreshFailureChoices()
    {
        loadingFailureChoices=true;
        try {
            var host=session.Current;
            SchedulingPicker.IsEnabled = host != null;
            SchedulingPicker.SelectedIndex = (int)(host?.Policy.Scheduling ?? SchedulingMode.LatencyFirst);
            FailurePicker.IsEnabled=host!=null;
            FailureNotice.Text=host==null?"请先在首页读取主机快照。":"";
            if(host==null){FailurePicker.ItemsSource=null;return;}
            var policy=host.Policy.OnUnavailable;
            var choices=new List<FailureChoice>();
            foreach(var action in new[]{FailureAction.Reject,FailureAction.Direct,FailureAction.Auto,FailureAction.UseDefault}){
                var item=new ExitFailurePolicy(action);
                choices.Add(new(item,item.Label));
            }
            foreach(var exit in ExitChoices.ForHost(host,policy.Exit))
                choices.Add(new(new(FailureAction.Fixed,exit.Id),exit.Label));
            FailurePicker.ItemsSource=choices;
            FailurePicker.SelectedValue=policy;
        } finally { loadingFailureChoices=false; }
    }
    private void SchedulingChanged(object sender, SelectionChangedEventArgs e)
    {
        if (loadingFailureChoices || session?.Current is not {} host || SchedulingPicker.SelectedIndex < 0) return;
        try {
            session.SaveRules(host.Policy with { Scheduling = (SchedulingMode)SchedulingPicker.SelectedIndex }, host.Total ?? new());
            FailureNotice.Text = "已保存调度策略。发布后对新会话生效。";
        } catch (Exception ex) { RefreshFailureChoices(); FailureNotice.Text = Message(ex); }
    }
    private void FailureChanged(object sender,SelectionChangedEventArgs e)
    {
        if(loadingFailureChoices || FailurePicker.SelectedItem is not FailureChoice choice || session.Current is not {} host)return;
        try {
            session.SaveRules(host.Policy.WithFailurePolicy(choice.Policy),host.Total??new());
            FailureNotice.Text="已保存到本地主机草稿。应用到 VPS 后对新连接生效。";
        } catch(Exception ex){RefreshFailureChoices();FailureNotice.Text=Message(ex);}
    }

    private void RefreshEncryptedDns()
    {
        loadingEncryptedDns=true;
        try
        {
            var host=session.Current;
            bool available=host?.ManagedRevision!=null;
            if (!available || dnsEditorTarget != host!.Target || !dnsEditorDirty)
            {
                dnsEditorTarget = host?.Target;
                dnsEditorDirty = false;
                var configured = host?.ManagedDohResolvers;
                DnsResolverMode.SelectedValue = configured is null ? "Existing" : "Managed";
                DohAddresses.Text = string.Join(Environment.NewLine, configured ?? ["https://1.1.1.1/dns-query","https://8.8.8.8/dns-query"]);
                BootstrapAddresses.Text = string.Join(Environment.NewLine,host?.Bootstrap ?? DohResolvers.Domestic);
            }
            DnsResolverMode.IsEnabled = available;
            SaveDohDraft.IsEnabled = available;
            DohEditor.Visibility = Equals(DnsResolverMode.SelectedValue, "Managed") ? Visibility.Visible : Visibility.Collapsed;
            EncryptedDnsNotice.Text=!available?"请通过顶部 SSH 连接读取已接管主机的快照，之后即可编辑 DNS。":
                host!.FollowHealthyDnsDraft!=null || host.DnsResolversDraft!=null?"已保存为本地草稿，确认发布后生效。":
                host.DeployedDohResolvers!=null?"服务器正在使用托管 DNS。":"服务器当前沿用原有 DNS。";
        }
        finally { loadingEncryptedDns=false; UpdateDnsHint(); }
    }

    private void DnsResolverEdited(object sender, RoutedEventArgs e)
    {
        if (loadingEncryptedDns || DohEditor is null || SaveDohDraft is null || !SaveDohDraft.IsEnabled) return;
        DohEditor.Visibility = Equals(DnsResolverMode.SelectedValue, "Managed") ? Visibility.Visible : Visibility.Collapsed;
        var saved = session.Current?.ManagedDohResolvers;
        dnsEditorDirty = Equals(DnsResolverMode.SelectedValue, "Managed")
            ? saved is null || DohAddresses.Text != string.Join(Environment.NewLine, saved) || BootstrapAddresses.Text != string.Join(Environment.NewLine,session.Current?.Bootstrap ?? []) : saved is not null;
        UpdateDnsHint();
        if (dnsEditorDirty) EncryptedDnsNotice.Text = "当前修改尚未保存为草稿。";
    }

    private void FillDohPreset(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string address }) return;
        if (address is "Domestic" or "Overseas")
            BootstrapAddresses.Text = string.Join(Environment.NewLine,address == "Domestic" ? DohResolvers.Domestic : DohResolvers.Overseas);
        else DohAddresses.Text = address;
    }

    private void SaveDnsResolvers(object sender, RoutedEventArgs e)
    {
        try
        {
            var resolvers = Equals(DnsResolverMode.SelectedValue, "Managed") ? DohResolvers.Parse(DohAddresses.Text) : null;
            dnsEditorDirty = false;
            session.SaveDohResolvers(resolvers, resolvers is null ? null : DohResolvers.Parse(BootstrapAddresses.Text,true));
        }
        catch (Exception ex)
        {
            dnsEditorDirty = true;
            EncryptedDnsNotice.Text = Message(ex);
        }
    }

    private void UpdateDnsHint()
    {
        string[] Hosts(string value) => value.Split(['\r','\n'],StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(x=>Uri.TryCreate(x,UriKind.Absolute,out var url)?url.Host:"").ToArray();
        var local=Hosts(BootstrapAddresses.Text);
        var domestic=Hosts(string.Join("\n",DohResolvers.Domestic));
        var overseas=Hosts(string.Join("\n",DohResolvers.Overseas));
        var entries=BootstrapAddresses.Text.Split(['\r','\n'],StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);
        PresetStatus.Text="直连与引导 · "+(DohEditor.Visibility!=Visibility.Visible?"默认":entries.SequenceEqual(DohResolvers.Domestic)?"大陆预设":entries.SequenceEqual(DohResolvers.Overseas)?"海外预设":"自定义");
        DnsWarning.Text=DohEditor.Visibility!=Visibility.Visible ? "" : Hosts(DohAddresses.Text).Intersect(domestic).Any()?"代理 DoH 包含大陆解析器，请核对是否符合出口所在地区。":
            local.Intersect(domestic).Any() && local.Intersect(overseas).Any()?"引导 DoH 同时包含大陆与海外解析器，请核对机房位置。":"";
    }

    private void Notify(string message) { GlobalNotice.Text=message;GlobalNotice.Visibility=string.IsNullOrEmpty(message)?Visibility.Collapsed:Visibility.Visible; }
    private void RefreshDrafts()
    {
        try {
            var changes=session.LocalChanges();
            DraftBar.Visibility=changes.Count==0?Visibility.Collapsed:Visibility.Visible;
            var kinds=changes.Select(x=>x.Contains("DNS")||x.Contains("DoH")||x.StartsWith("同步直连")?"DNS":x.Contains("出口「")?"出口":x.Contains("规则")||x.StartsWith("匹配顺序")?"规则":"调度与限速").Distinct();
            DraftCount.Text=$"{changes.Count} 项待应用修改　{string.Join(" · ",kinds)}";
        } catch(PanelException ex) { Notify(ex.Message); }
    }
    private void ApplyDrafts(object s,RoutedEventArgs e)
    {
        if(ExitsPage.HasEdits || dnsEditorDirty || RulesPage.Publisher.HasUnsavedForm?.Invoke()==true){Notify("请先保存当前表单的本地草稿。");return;}
        if(session.IsDemo){
            new ChangeDialog("配置差异预览","离线演示 · 相对最近一次主机快照的本地修改",session.LocalChanges(),"关闭预览"){Owner=this}.ShowDialog();
        } else ExitsPage.Publisher.Preview(s,e);
    }
    private void DiscardDrafts(object s,RoutedEventArgs e)
    {
        if(MessageBox.Show(this,$"还原「{session.Current?.Target.Host}」已保存的本地配置草稿？","还原至最近读取的配置",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        try { dnsEditorDirty=false; ExitsPage.ResetForm(); session.DiscardLocalDrafts(); Notify(""); } catch(Exception ex){Notify(Message(ex));}
    }
    private void ApplyRail(bool collapsed)
    {
        RailColumn.Width=new GridLength(collapsed?60:190);
        BrandLabel.Visibility=SideStatus.Visibility=collapsed?Visibility.Collapsed:Visibility.Visible;
        foreach(ListBoxItem item in Nav.Items) ((StackPanel)item.Content).Children[1].Visibility=BrandLabel.Visibility;
    }
    private void ToggleRail(object s,RoutedEventArgs e)
    {
        bool collapsed=RailColumn.Width.Value>100;
        try { Panel.RememberRail(collapsed,session.Paths); ApplyRail(collapsed); } catch(Exception ex){Notify(Message(ex));}
    }
    private void Connect(object s,RoutedEventArgs e)=>HomePage.ShowConnection();
    private async void RefreshStatus(object s,RoutedEventArgs e) { if(session.Current==null){Connect(s,e);return;} GlobalRefresh.IsEnabled=false;try{await Overview.StartMonitoring();}finally{GlobalRefresh.IsEnabled=true;} }
    private void OpenHostMenu(object s,RoutedEventArgs e){HostMenu.ContextMenu.PlacementTarget=HostMenu;HostMenu.ContextMenu.IsOpen=true;}
    private void OpenSnapshot(object s,RoutedEventArgs e)=>ShowPage(true);
    private void CheckLast(object s,RoutedEventArgs e)=>ExitsPage.Publisher.Check(s,e);

    private void OnNavigation(object sender, SelectionChangedEventArgs e)
    {
        if (HomePage is null || SettingsPage is null) return;
        ShowPage(false);
    }
    private void BackToOverview(object sender,RoutedEventArgs e)=>ShowPage(false);
    private void ShowPage(bool connection)
    {
        FrameworkElement[] pages=[Overview,ExitsPage,RulesPage,NetworkPage,MigrationPage,SettingsPage];
        var next = connection ? HomePage : pages.ElementAtOrDefault(Nav.SelectedIndex);
        bool entering = next?.Visibility == Visibility.Collapsed;
        for(int i=0;i<pages.Length;i++) pages[i].Visibility=!connection && Nav.SelectedIndex==i?Visibility.Visible:Visibility.Collapsed;
        HomePage.Visibility=BackButton.Visibility=connection?Visibility.Visible:Visibility.Collapsed;
        PageTitle.Text=connection?"远程配置快照":(Nav.SelectedItem as ListBoxItem)?.ToolTip?.ToString()??"首页总览";
        if(entering) PanelMotion.Enter(PageContent);
    }

    private void OnThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!Enum.TryParse<Appearance>(ThemePicker.SelectedValue as string, out var theme)
            || theme == Panel.Preferences.Theme) return;
        try { Panel.ChangeTheme(theme, session.Paths); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ThemePicker.SelectedValue = Panel.Preferences.Theme.ToString();
            MessageBox.Show(this, "外观设置未能保存，请检查本机配置目录的写入权限。", Title);
        }
    }
}
