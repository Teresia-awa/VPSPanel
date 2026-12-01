using VPSPanel.Core;

string scratch=Environment.GetEnvironmentVariable("VPSPANEL_FIXTURE_DIRECTORY")!;
if(!Directory.Exists(scratch) || !Path.GetFullPath(AppContext.BaseDirectory).StartsWith(Path.GetFullPath(scratch)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))return 10;
string F(string name)=>Path.Combine(scratch,name);
if(typeof(Program).Assembly.GetName().Version!.ToString(3)=="1.2.0"){
    if(File.Exists(F("exit"))){File.WriteAllText(F("restored"),"ok");return 0;}
    try{
        using var api=new ReleaseService(new Uri(File.ReadAllText(F("endpoint"))));
        using var update=new DesktopUpdate();
        var release=await api.Latest(default);
        var zip=await api.Download(release,ReleaseService.Desktop,update.Directory,default);
        update.Prepare(zip.Path,zip.Hash,release.Version);
        if(!update.Start(LocalPaths.Resolve([],out _)))return 11;
        File.WriteAllText(F("waiting"),"ok");
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(35));
        while(!File.Exists(F("exit")))await Task.Delay(50,limit.Token);
        return 0;
    }catch(PanelException){File.WriteAllText(F("rejected"),"ok");return 12;}
}
File.WriteAllText(F("new"),"ok");
if(File.Exists(F("inject-failure")))return 13;
using(var ready=EventWaitHandle.OpenExisting(Environment.GetEnvironmentVariable("VPSPANEL_STARTUP_EVENT")!))ready.Set();
await Task.Delay(2000);
return 0;
