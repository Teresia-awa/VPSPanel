using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using VPSPanel.Core;
using Xunit.Abstractions;

namespace VPSPanel.Tests;

public sealed class KernelFactAttribute : FactAttribute
{
    public KernelFactAttribute()
    {
        if(string.IsNullOrEmpty(Environment.GetEnvironmentVariable("VPSPANEL_KERNEL_TEST"))) Skip="需要固定版本的本机隔离 Xray。";
    }
}

public class OutboundTests(ITestOutputHelper output)
{
    private static string B64(string text)=>Convert.ToBase64String(Encoding.UTF8.GetBytes(text));
    private static string Link(string scheme,string body)=>scheme+Uri.SchemeDelimiter+body;
    private static string[] Cases()
    {
        var id=Guid.NewGuid().ToString();
        var key=System.Buffers.Text.Base64Url.EncodeToString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        string peer="@upstream.invalid:443";
        var links=new List<string>();
        foreach(var type in new[]{"tcp","ws","grpc","xhttp","splithttp","httpupgrade"})
            links.Add(Link("vless",id+peer+"?type="+type+"&security=tls&sni=sni.invalid"+(type=="grpc"?"&serviceName=chat":"&path=%2Ftest&host=edge.invalid")));
        links.Add(Link("vless",id+peer+"?type=tcp&security=reality&flow=xtls-rprx-vision&pbk="+key+"&sid=ab&sni=sni.invalid"));
        links.Add(Link("vless",id+peer+"?type=tcp&security=none"));
        foreach(var net in new[]{"ws","grpc","xhttp","httpupgrade"})links.Add(Link("vless",id+peer+"?type="+net+"&security=none"));
        foreach(var net in new[]{"grpc","xhttp"})links.Add(Link("vless",id+peer+"?type="+net+"&security=reality&pbk="+key+"&sid=ab&sni=sni.invalid"));
        links.Add(Link("vless",id+peer+"?type=tcp&security=reality&flow=xtls-rprx-vision-udp443&pbk="+key+"&sni=sni.invalid"));
        foreach(var scheme in new[]{"hy2","hysteria2"})
            links.Add(Link(scheme,"sample"+peer+"?sni=sni.invalid&pinSHA256="+new string('a',64)+"&obfs=salamander&obfs-password=example"));
        foreach(var type in new[]{"tcp","ws","grpc"})links.Add(Link("trojan","sample"+peer+"?type="+type+"&security=tls&sni=sni.invalid"));
        foreach(var type in new[]{"ws","grpc"}){
            links.Add(Link("vmess",B64(JsonSerializer.Serialize(new {v="2",ps="节点",add="upstream.invalid",port="443",id,aid="0",net=type,path=type=="ws"?"/route":"chat",host="sni.invalid",tls="tls",sni="sni.invalid"}))));
            links.Add(Link("vmess",id+peer+"?type="+type+"&security=tls&sni=sni.invalid"));
        }
        links.Add(Link("vmess",id+peer+"?type=tcp&security=none"));
        foreach(var method in new[]{"aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","chacha20-poly1305","xchacha20-ietf-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305"}){
            string secret=method.StartsWith("2022")?Convert.ToBase64String(new byte[method.Contains("128")?16:32]):"sample";
            links.Add(Link("ss",B64(method+":"+secret).TrimEnd('=').Replace('+','-').Replace('/','_')+peer));
        }
        links.Add(Link("ss",B64("aes-128-gcm:sample"+peer)));
        foreach(var proto in new[]{"socks","http"}){
            links.Add(Link(proto,peer[1..]));links.Add(Link(proto,"demo:p%40ss"+peer));
        }
        return links.ToArray();
    }

    [Fact]
    public void BatchIsLocalAndPreservesFieldsAndWarnings()
    {
        var links=Cases();
        var input="# comment\n ; comment\n\n"+string.Join("\n",links.Select(l=>l+"#%E8%8A%82%E7%82%B9"))+"\n"+Link("tuic","missing")+"\n"+Link("anytls","missing")+"\n"+
            Link("ss",B64("aes-128-gcm:sample")+"@upstream.invalid:443/?plugin=v2ray-plugin")+"\n"+Link("vless","@upstream.invalid")+"\n"+Link("https","subscription.invalid/list");
        var rows=ShareLink.Preview(B64(input).Replace('+','-').Replace('/','_').TrimEnd('='));
        Assert.Equal(links.Length+5,rows.Count);
        Assert.All(rows.Take(links.Length),r=>Assert.True(r.Selectable,r.Message));
        Assert.All(rows.Skip(links.Length).Take(3),r=>Assert.Contains("当前 Xray 单核暂不支持",r.Message));
        Assert.Contains("缺少",rows[^2].Message);Assert.All(rows.TakeLast(5),r=>Assert.False(r.Selected));
        var workspace=ExitWorkspace.Empty.Import(rows.Where(r=>r.Selectable).Select(r=>r.Profile!));
        Assert.Equal(links.Length,workspace.Items.Count());Assert.Equal(links.Length,workspace.Items.Select(x=>x.Id).Distinct().Count());
        Assert.Contains(workspace.Items,p=>p.Name=="节点 (2)");
        foreach(var p in workspace.Items){
            var config=p.ToOutbound();
            var reread=XraySnapshot.ReadExit(config,p.Id);
            Assert.NotNull(reread);Assert.True(JsonNode.DeepEquals(reread!.ToOutbound(),config));
            var plan=new RelayPlan(RoutingPolicy.Empty,[new(p.Id,p.Name,false,true,new(),config){Aliases=["backup.invalid"]}],new());
            Assert.Equal(["full:backup.invalid","full:upstream.invalid"],plan.BootstrapDomains());
        }
        foreach (var type in new[]{"ws","httpupgrade"}){
            var impossible=ShareLink.Preview(Link("vless",Guid.NewGuid()+"@upstream.invalid?type="+type+"&security=reality&pbk="+System.Buffers.Text.Base64Url.EncodeToString(new byte[32]))).Single();
            Assert.False(impossible.Selectable);Assert.Contains("REALITY",impossible.Message);
        }
        var warning=ShareLink.Preview(Link("hy2","sample@upstream.invalid?insecure=1")).Single();
        Assert.Equal(ImportStatus.Warning,warning.Status);Assert.False(warning.Selected);
        Assert.DoesNotContain("allowInsecure",warning.Profile!.ToOutbound().ToJsonString());
        Assert.Equal(ImportStatus.Warning,ShareLink.Preview(Link("trojan","sample@upstream.invalid?allowInsecure=1")).Single().Status);
        Assert.Equal(ImportStatus.Warning,ShareLink.Preview(Link("vless",Guid.NewGuid()+"@upstream.invalid?security=none")).Single().Status);
        Assert.Equal(ImportStatus.Warning,ShareLink.Preview(Link("hy2","a@upstream.invalid?group=test")).Single().Status);
    }

    [Theory]
    [InlineData("v1.1.0","1.5.0")]
    [InlineData("v1.2.0","1.6.0")]
    public void HistoricalWorkspaceCanBeOpenedAndExported(string desktop,string relay)
    {
        using var input=new StreamReader(typeof(OutboundTests).Assembly.GetManifestResourceStream(desktop+"-workspace")!);
        var temp=Directory.CreateTempSubdirectory("VPSPanel-history-");
        try{
            string path=Path.Combine(temp.FullName,"old.vpspack");
            File.WriteAllBytes(path,Convert.FromBase64String(input.ReadToEnd()));
            var old=RecoveryPackage.Open(path,"compatibility-sample",RecoveryPackage.Required.ToArray());
            Assert.Equal(relay,old.Manifest.RelayVersion);
            var saved=old.Json<MigrationProfile>("panel.json");var p=Assert.Single(saved.Workspace.Items);
            Assert.Equal(("旧草稿","upstream.invalid",4m,8m),(p.Name,p.Host,p.Up,p.Down));Assert.Equal(["alias.invalid"],p.Aliases);
            Assert.Equal(p.Id,saved.Policy.DefaultRule!.Exit);Assert.Equal(SchedulingMode.LatencyFirst,saved.Policy.Scheduling);
            var plan=old.Json<RelayPlan>("plan.json");Assert.True(JsonNode.DeepEquals(plan.Exits[0].Outbound,p.ToOutbound()));
            string copy=Path.Combine(temp.FullName,"new.vpspack");
            RecoveryPackage.Export(copy,"compatibility-sample","compatibility-sample",old.Files,old.Manifest.RelayVersion);
            var again=RecoveryPackage.Open(copy,"compatibility-sample",RecoveryPackage.Required.ToArray());
            foreach(var file in old.Files)Assert.True(file.Value.SequenceEqual(again.Files[file.Key]));
        }finally{temp.Delete(true);}
    }

    [Fact]
    public void HttpOnlyRoutesNeverReceiveUdp()
    {
        var site="sample.invalid";var engine=new RuleEngine(RoutingPolicy.Empty,new("."));
        var http=new LinkSample("http",false,true,10,10,0,0,0,1,0){SupportsUdp=false};
        var snap=new RelaySnapshot(DateTimeOffset.UtcNow,1,[http]);
        Assert.Equal("http",engine.Select(site,snap).Exit);
        Assert.NotNull(engine.Select(site,snap,udp:true).Error);
        var other=http with{Id="other",SupportsUdp=true};
        Assert.Equal("other",engine.Select(site,snap with{Links=[http,other]},lookup:_=>"http",udp:true).Exit);
    }

    [KernelFact]
    public async Task RealXrayChecksEveryGeneratedConfiguration()
    {
        string binary=Environment.GetEnvironmentVariable("VPSPANEL_KERNEL_TEST")!;
        foreach(string link in Cases()){
            var p=ShareLink.Parse(link);
            var cfg=JsonSerializer.Serialize(new{inbounds=new[]{new{listen="127.0.0.1",port=23001,protocol="socks",settings=new{}}},outbounds=new[]{p.ToOutbound()}});
            var start=new ProcessStartInfo("wsl.exe"){RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,UseShellExecute=false,CreateNoWindow=true};
            foreach(string arg in new[]{"-d","Ubuntu","-u","root","--","unshare","--net","--",binary,"run","-test","-format","json","-c","stdin:"})start.ArgumentList.Add(arg);
            using var proc=Process.Start(start)!;
            var stdout=proc.StandardOutput.ReadToEndAsync();var stderr=proc.StandardError.ReadToEndAsync();
            await proc.StandardInput.WriteAsync(cfg);proc.StandardInput.Close();
            await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));await stderr;
            Assert.True(proc.ExitCode==0 && (await stdout).Contains("Configuration OK"),p.Badge+" "+p.Cipher+" static validation failed");
            output.WriteLine($"{p.Badge} {p.Cipher} OK");
        }
    }
}
