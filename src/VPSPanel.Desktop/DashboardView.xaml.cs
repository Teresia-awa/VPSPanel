using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

public partial class DashboardView : UserControl
{
    private sealed record ExitRow(string Id,string Name,string Protocol,string Aliases,string Delay,string Health,string Score,string Weight,double Share,string ShareText)
    {
        public string Icon=>Health switch { "健康"=>"\uE930","不可用"=>"\uE7BA",_=>"\uECCA" };
    }
    private readonly List<RelaySnapshot> history=[];
    private readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(5)};
    private PanelSession session=null!;
    private CancellationToken lifetime;
    private CancellationTokenSource? reading;
    private (SshTarget Target,bool Direct)? identity;
    private bool monitoring;
    private string? error;
    internal event Action? LimitsRequested;
    internal event Action<RelaySnapshot?>? SampleChanged;
    internal DateTimeOffset? LastSample => history.LastOrDefault()?.Time;
    internal string Status { get; private set; } = "";
    internal string Stamp { get; private set; } = "";
    internal void UpdateHeader() => Render();
    internal event Action<string,string>? FooterChanged;

    public DashboardView()
    {
        InitializeComponent();
        timer.Tick+=async (_,_)=>await RefreshAsync();
        IsVisibleChanged+=async (_,_)=>{
            UpdateTimer();
            if(IsVisible && session!=null){
                Render();
                if(monitoring && (history.Count==0 || DateTimeOffset.UtcNow-history[^1].Time>=timer.Interval))await RefreshAsync();
            }
        };
        Unloaded+=(_,_)=>{timer.Stop();reading?.Cancel();};
    }

    internal void Attach(PanelSession model,CancellationToken token)
    {
        session=model;lifetime=token;
        session.Changed+=OnSessionChanged;
        OnSessionChanged();
    }
    private void OnSessionChanged()
    {
        var host=session.Current;
        (SshTarget,bool)? next=host==null?null:(host.Target,host.Direct!=null);
        if(next!=identity){
            reading?.Cancel(); identity=next; history.Clear(); error=null; monitoring=false;
            if(session.IsDemo){
                SeedDemo(DateTimeOffset.UtcNow);
                monitoring=true;
            }
        }
        Render(); UpdateTimer();
    }
    private void SeedDemo(DateTimeOffset end)
    {
        history.Clear();
        for(int s=60;s>=0;s--)history.Add(DemoSample(end.AddSeconds(-s)));
    }
    private void UpdateTimer()
    {
        if(IsVisible && monitoring && !lifetime.IsCancellationRequested)timer.Start();
        else{timer.Stop();reading?.Cancel();}
    }
    private static RelaySnapshot DemoSample(DateTimeOffset time)
    {
        // Fixed fictional series for the offline dashboard only.
        long t=time.ToUnixTimeSeconds();
        double Wave(double period)=>Math.Sin(t*2*Math.PI/period);
        double down=9+1.8*Wave(26)+1.4*Wave(11)+1.1*Wave(5.5)+.8*Wave(4);
        double up=1.2+.29*Wave(15)+.22*Wave(6);
        int active=142+(int)(9*Wave(20)+6*Wave(7));
        var demo=PanelSession.ExampleStatus();
        var links=demo.Links.Select((l,i)=>{
            double part=i==0?.68:i==1?.22:.1;
            double d=down*125000*part,u=up*125000*part;
            int count=i==0?active*7/10:i==1?active*2/10:active-active*7/10-active*2/10;
            return l with {Assigned=(long)Math.Floor(t*5*part),Active=count,BytesPerSecond=d+u,
                UploadBytesPerSecond=u,DownloadBytesPerSecond=d,LatencyMs=l.LatencyMs+2*Wave(29+i)};
        }).ToArray();
        return new(time,t*5,links) { Affinity = [] };
    }

    private void LimitsClicked(object sender,RoutedEventArgs e)=>LimitsRequested?.Invoke();
    internal async Task StartMonitoring()
    {
        monitoring=true; await RefreshAsync();UpdateTimer();
    }
    private async Task RefreshAsync()
    {
        if(reading!=null || session.Current==null || lifetime.IsCancellationRequested)return;
        var key=identity;
        using var request=CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        reading=request;
        try{
            var sample=session.IsDemo?DemoSample(DateTimeOffset.UtcNow):await session.ReadRelayStatus(request.Token);
            if(request.IsCancellationRequested || key!=identity)return;
            var age=DateTimeOffset.UtcNow-sample.Time;
            if(sample.Links==null || age>TimeSpan.FromSeconds(30) || age<TimeSpan.FromSeconds(-30))
                throw new PanelException("Relay 快照时间异常或已过期，请检查服务和系统时间。");
            if(history.Count>0 && (sample.Time<history[^1].Time || sample.Time-history[^1].Time>TimeSpan.FromSeconds(18) ||
                sample.Sequence<history[^1].Sequence))history.Clear();
            if(session.IsDemo)SeedDemo(sample.Time);
            else if(history.Count==0 || history[^1].Time!=sample.Time)history.Add(sample);
            history.RemoveAll(s=>s.Time<sample.Time.AddSeconds(-60));
            error=null;
        }catch(OperationCanceledException) when(request.IsCancellationRequested){}
        catch(Exception ex){if(key==identity){error=MainWindow.Message(ex);monitoring=false;}}
        finally{
            reading=null;
            if(!lifetime.IsCancellationRequested){Render();UpdateTimer();}
        }
    }
    private void Render()
    {
        var host=session.Current;
        var last=history.LastOrDefault();
        bool fresh=last!=null && error==null && DateTimeOffset.UtcNow-last.Time<=TimeSpan.FromSeconds(30);
        string tone=fresh?"SystemFillColorSuccessBrush":error!=null?"SystemFillColorCautionBrush":"TextFillColorSecondaryBrush";
        Status=session.IsDemo?(fresh?"离线演示 · 运行中":"离线演示 · 待刷新"):host==null?"尚未连接 VPS":fresh?"已接管 VPS · 运行中":error!=null?"VPS 状态读取失败":"中转 VPS · 待刷新";
        Stamp=last==null?"":$"采样于 {last.Time.LocalDateTime:HH:mm:ss}";


        ReadError.Text=error;ReadError.Visibility=error==null?Visibility.Collapsed:Visibility.Visible;
        var sample=fresh?last:null;
        var seen=sample==null?Array.Empty<RelaySnapshot>():history.ToArray();
        ActiveCount.Text=sample?.Links.Sum(l=>l.Active).ToString("N0")??"—";
        ActiveNote.Text=sample==null?"等待运行快照":"TCP / UDP";
        var active=seen.Select(s=>new TrendPoint(s.Time,s.Links.Sum(l=>l.Active))).ToArray();
        ActiveTrend.Plot(active,active.Select(p=>p.First).DefaultIfEmpty(1).Max()*1.08,true);
        var total=session.IsDemo?new Bandwidth():host?.DeployedTotal;
        LimitState.Text=total==null?"整体限速 · 待核对":total.Enabled?"整体限速 · 已开启":"整体限速 · 已关闭";
        LimitState.ToolTip=total?.Enabled==true?$"上传 {total.Upload:g} / 下载 {total.Download:g} Mbps":"查看最近读取的已部署限速设置";
        SchedulerState.Text=sample==null?"拥堵调度 · 待采样":sample.AutoError==null?"拥堵调度 · 正常运行":"拥堵调度 · 无健康上游";
        var profiles=host?.Workspace.Snapshot?.Editable??[];
        LimitedExits.Text=host?.ManagedRevision==null?"单出口限速 · 待核对":$"已设限速 {profiles.Count(p=>p.Enabled && p.Limited)} 个出口";
        if(sample?.Affinity!=null && sample.AutoError==null){
            int yielded=sample.Links.Count(l=>!l.Direct && l.Healthy && l.BetterExit!=null);
            if(yielded>0)SchedulerState.Text=$"拥堵调度 · {yielded} 个出口有持续占优的替代线路";
        }
        var direct=host?.Workspace.Snapshot?.Outbounds.FirstOrDefault(e=>e.Kind=="中转直连")?.Tag;
        var ids=(sample?.Links.Select(l=>l.Id)??profiles.Select(p=>p.Id).Concat(direct==null?[]:[direct])).Distinct();
        var assignments=new Dictionary<string,long>();
        for (int i=1;i<seen.Length;i++){
            var previous=seen[i-1].Links.ToDictionary(l=>l.Id,l=>l.Assigned);
            foreach(var link in seen[i].Links)
                if(previous.TryGetValue(link.Id,out var before))
                    assignments[link.Id]=assignments.GetValueOrDefault(link.Id)+(link.Assigned>=before?link.Assigned-before:link.Assigned);
        }
        var count=assignments.Values.Sum();
        var deployed=host?.Workspace.Snapshot?.ImportedPolicy;
        Strategy.Text=deployed==null?"策略待核对":deployed.Scheduling==SchedulingMode.LatencyFirst?"低延迟优先":"均衡负载";
        AffinityState.Text=sample?.Affinity==null?"同主域粘性 · 待核对":"同主域粘性 · 10 分钟";
        var upstream=sample?.Links.Where(l=>!l.Direct).ToArray();
        HealthyCount.Text=upstream==null?"—":$"{upstream.Count(l=>l.Healthy)} / {upstream.Length}";
        var rows=ids.Select(id=>{
            var link=sample?.Links.FirstOrDefault(l=>l.Id==id);
            var profile=profiles.FirstOrDefault(p=>p.Id==id);
            bool isDirect=link?.Direct??(id==direct);
            var local=host?.Workspace.Items.FirstOrDefault(e=>e.Id==id);
            var aliases=local?.Aliases??profile?.Aliases;
            var name=(session.IsDemo?local?.Name:null)??profile?.Name??id;
            double share=count==0?0:100d*assignments.GetValueOrDefault(id)/count;
            bool scored=link!=null && sample?.Affinity!=null && !isDirect;
            return new ExitRow(id,isDirect?"中转直连":name,isDirect?"直连":profile?.Protocol??"—",
                isDirect?"—":aliases==null?"—":$"{aliases.Length} 个",link?.LatencyMs>0?$"{link.LatencyMs:F0} ms":"—",
                link==null?"待采样":profile?.Enabled==false?"已停用":link.Healthy?"健康":"不可用",
                scored?$"{link!.HealthScore:F0}":"—",scored?$"{link!.Weight:F3}":"—",share,count==0?"—":$"{share:F0}%");
        }).ToArray();
        ExitTable.ItemsSource=rows;
        TableEmpty.Visibility=rows.Length==0?Visibility.Visible:Visibility.Collapsed;
        bool split=sample?.Links.Length>0 && sample.Links.All(l=>l.DownloadBytesPerSecond.HasValue && l.UploadBytesPerSecond.HasValue);
        var traffic=seen.Where(s=>!split||s.Links.All(l=>l.DownloadBytesPerSecond.HasValue && l.UploadBytesPerSecond.HasValue))
            .Select(s=>new TrendPoint(s.Time,s.Links.Sum(l=>split?l.DownloadBytesPerSecond!.Value:l.BytesPerSecond)/125000,
                              split?s.Links.Sum(l=>l.UploadBytesPerSecond!.Value)/125000:null)).ToArray();
        PrimaryRate.Text=sample==null?"等待采样":$"{(split?"下行":"合计")} {traffic[^1].First:0.##}";
        UpRate.Text=split?$"上行 {traffic[^1].Second:0.##}":"";
        UpDot.Visibility=split?Visibility.Visible:Visibility.Collapsed;
        double ceiling=Math.Max(.01,traffic.Select(p=>Math.Max(p.First,p.Second??0)).DefaultIfEmpty(1).Max()*1.12);
        TrafficPlot.Plot(traffic,ceiling);
        AxisTop.Text=sample==null?"—":ceiling.ToString("0.##");
        AxisMid.Text=sample==null?"—":(ceiling/2).ToString("0.##");
        AxisStart.Text=sample?.Time.LocalDateTime.AddMinutes(-1).ToString("HH:mm:ss")??"60 秒前";
        AxisMiddle.Text=sample?.Time.LocalDateTime.AddSeconds(-30).ToString("HH:mm:ss")??"";
        AxisEnd.Text=sample?.Time.LocalDateTime.ToString("HH:mm:ss")??"现在";
        PlotEmpty.Text=traffic.Length==0?"刷新后显示速率趋势":traffic.Length==1?"正在累积采样…":"";
        DownloadRate.Text=split?$"{traffic[^1].First:0.00}":"—";
        SampleChanged?.Invoke(sample);
        FooterChanged?.Invoke(Status,tone);
        UploadRate.Text=split?$"{traffic[^1].Second:0.00}":"—";
    }
}
