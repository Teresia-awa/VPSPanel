using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace VPSPanel.Core;

public sealed partial class PanelSession
{
    private static (string Profile,string Plan,string? Link) InitialPlan(string raw,InstallOptions opts,bool blank)
    {
        var snapshot=XraySnapshot.Parse(raw);
        var policy=snapshot.ImportedPolicy??RoutingPolicy.Empty;
        var exits=snapshot.Editable.Select(e=>new RelayExit(e.Id,e.Name,false,e.Enabled,new(),e.ToOutbound()){Aliases=e.Aliases}).ToList();
        var direct=snapshot.Outbounds.Where(x=>x.Kind=="中转直连").ToArray();
        if(direct.Length>1)throw new PanelException("请先核对多个直连出口的默认绑定。");
        if(direct.Length==1)exits.Add(new(direct[0].Tag,direct[0].Tag,true,true,new(),snapshot.DirectOutbound!));
        if(exits.Count==0)throw new PanelException("未找到可托管的出口。");
        if(!exits.Any(x=>!x.Direct) && policy.DefaultRule==null)policy=policy.WithDefault(RouteAction.Direct);
        var plan=new RelayPlan(policy,exits.ToArray(),new());
        string? link=null;
        if(blank){
            var bootstrap=opts.LabBootstrap??(opts.Mainland?DohResolvers.Domestic:DohResolvers.Overseas);
            plan=plan with{ManagedDohResolvers=["https://1.1.1.1/dns-query","https://8.8.8.8/dns-query"],BootstrapDohResolvers=bootstrap,FollowHealthyDns=true,DnsOnFailure=DnsFailureAction.Reject};
            var user=RecoveryLayout.Clients(RecoveryLayout.Parse(raw)).Single() with{Tag=opts.Label};link=user.Link(opts.PublicHost);
        }
        return(JsonSerializer.Serialize(new MigrationProfile(ExitWorkspace.Empty.Refresh(snapshot),policy,new(),opts.PublicHost,opts.CheckUrl)),JsonSerializer.Serialize(plan),link);
    }
    public async Task<string?> Operate(RemoteInstallation requested,DirectLogin? login,InstallOptions opts,CancellationToken ct,IProgress<OperationStep>? progress=null,IProgress<string>? diagnostics=null)
    {
        var target=requested.Target;
        var io=OperationTransport(target,login);
        progress?.Report(new(1,"正在检查系统、架构、权限与端口"));
        if(requested.State==RemoteState.NoXrayDetected)opts.Validate();
        RequirePreflight(await OpsShell(io,Preflight,[requested.State==RemoteState.NoXrayDetected?opts.Port.ToString():"0"],ct));
        var actual=await InspectOperations(target,login,ct);
        if(actual!=requested || actual.State==RemoteState.RelayUpToDate)throw new PanelException("主机状态已改变，请重新读取。");
        var material=await Task.Run(()=>ReleasePackages.InspectLinux(AssetDirectory),ct);
        if(!material.Current)throw new PanelException("请先下载或导入与面板匹配的 Linux 材料包。");
        string mode=actual.State switch{RemoteState.RelayOutdated=>"upgrade",RemoteState.UnmanagedWithXray=>"adopt",_=>"init"};
        var temp=Directory.CreateTempSubdirectory("VPSPanel-operations-");
        string? stage=null;
        try{
            string? link=null, originalPath=null, originalHash=null;
            var files=new Dictionary<string,string>();
            void Write(string name,string value){string path=Path.Combine(temp.FullName,name);File.WriteAllText(path,value);files.Add(name,path);}
            foreach(var n in mode=="upgrade"?new[]{"relay"}:LocalPaths.InstallationFiles)files.Add(n,Path.Combine(material.Directory,n));
            if(mode!="upgrade"){
                string raw;
                if(mode=="init")raw=opts.CreateSource();
                else{
                    var read=await new RemoteInspection(sudoTargets.Contains(target)?new SudoTransport(io):io).Read(target,ct);
                    if(read.Version!=RecoveryPackage.KernelVersion)throw new PanelException("当前 Xray 与已验证内核版本不同。");
                    raw=read.RawJson;originalPath=read.ConfigPath;
                    originalHash=Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
                }
                var draft=InitialPlan(raw,opts,mode=="init");
                link=draft.Link;
                Write("source.json",raw);Write("portable.json",raw);
                Write("panel.json",draft.Profile);Write("plan.json",draft.Plan);
            }
            progress?.Report(new(2,"正在通过 SFTP 上传并逐项核对 SHA-256"));
            stage=(await io.Command("umask 077; mktemp -d /var/tmp/vpspanel-ops.XXXXXXXXXX","",ct)).Trim();
            if(!Regex.IsMatch(stage,@"\A/var/tmp/vpspanel-ops\.[A-Za-z0-9]{10}\z")){stage=null;throw new PanelException("远端暂存区无效。");}
            using var resource=typeof(PanelSession).Assembly.GetManifestResourceStream("VPSPanel.operations.sh")!;
            using var reader=new StreamReader(resource);Write("ops.sh",(await reader.ReadToEndAsync(ct)).ReplaceLineEndings("\n"));
            var manifest=new StringBuilder();
            foreach(var (n,p) in files){
                using var input=File.OpenRead(p);
                var hash=Convert.ToHexStringLower(SHA256.HashData(input));
                if(material.Hashes.TryGetValue(n,out var required) && !hash.Equals(required,StringComparison.OrdinalIgnoreCase))throw new PanelException("本地材料在上传前发生变化。");
                manifest.Append(hash).Append("  ").Append(n).Append('\n');
                await ((IFileUpload)io).Upload(p,stage+"/"+n,ct);
            }
            string sums=Path.Combine(temp.FullName,"checks");File.WriteAllText(sums,manifest.ToString());await ((IFileUpload)io).Upload(sums,stage+"/checks",ct);
            progress?.Report(new(3,"正在准备候选配置与五分钟回滚看门狗"));
            string id=stage.Split('.').Last(),privateStage="/var/tmp/vpspanel-job."+id;
            const string launch="""
                set -eu;umask 077
                upload=$1;job=$2;id=$3;shift 3
                mkdir -m 700 "$job"
                trap 'rm -rf -- "$job"' EXIT
                cp --no-dereference "$upload"/* "$job/"
                cd "$job";test -z "$(find . ! -type f ! -type d -print -quit)"
                printf '%s  checks\n' "$1" | sha256sum -c --status;shift
                sha256sum -c --status checks
                systemd-run --quiet --collect --unit="vpspanel-ops-$id" /bin/bash "$job/ops.sh" run "$job" "$@"
                trap - EXIT
                """;
            var digest=Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(sums)));
            var args=new[]{stage,privateStage,id,digest,mode,target.Service,originalPath??"-",originalHash??"-",RecoveryPackage.RelayVersion,actual.Version??"-",opts.Port.ToString()};
            await OpsShell(io,launch,args,ct,true);
            progress?.Report(new(4,"正在启动服务并验证版本、监听与连续健康采样"));
            var recorded=new HashSet<string>();
            for(int i=0;i<340;i++){
                await Task.Delay(1000,ct);
                string receipt="/run/vpspanel-job-"+id+".receipt";
                var reply=await OpsShell(io,"if [ -f \"$1\" ];then cat \"$1\";rm -f -- \"$1\";else echo pending;cat \"$2/events\" 2>/dev/null || :;fi",[receipt,privateStage],ct,true);
                var rows=reply.Split('\n');
                foreach(var item in rows.Skip(1).Where(recorded.Add)){
                    string? message=item switch{
                        "hash-verified"=>"sha256sum 已核对全部上传项。","static-ok"=>"xray run -test 校验通过。",
                        "watchdog-armed"=>"systemd 已启动 5 分钟定时器并登记开机恢复服务。",
                        "process-ok"=>"活动进程与已校验二进制一致，Relay 版本匹配。","samples-ok"=>"连续两份新状态样本已通过出口健康和流量字段检查。",_=>null};
                    if(message!=null)diagnostics?.Report(message);
                }
                if(rows[0]=="pending")continue;
                var parts=rows[0].Split(' ',2);var result=parts[0];var detail=parts.ElementAtOrDefault(1);
                if(result!="ok")throw new PanelException((result switch{"rolled-back"=>"启动或健康验收失败，已还原原状态。","busy"=>"另一项运维正在执行，请稍后重试。","rollback-error"=>"回滚未完成，请核对服务。",_=>"环境或配置校验失败，请检查服务状态与端口。"})+(int.TryParse(detail,out int line)?$"（远端步骤 {line}）":""));
                progress?.Report(new(5,"服务、配置与采样验证完成"));return link;
            }
            throw new PanelException("远端尚无完成回执，请重新只读探测。");
        }finally{
            temp.Delete(true);
            if(stage!=null)try{await OpsShell(io,"rm -rf -- \"$1\"",[stage],CancellationToken.None);}catch(PanelException){}
        }
    }
}
