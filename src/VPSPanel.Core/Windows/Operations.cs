using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;

namespace VPSPanel.Core;

public enum RemoteState { RelayUpToDate, RelayOutdated, UnmanagedWithXray, NoXrayDetected }
public sealed record RemoteInstallation(RemoteState State,string? Version,SshTarget Target);
public sealed record InstallOptions(int Port,string Sni,string Label,string PublicHost,bool Mainland)
{
    internal string CheckUrl {get;init;}="https://www.gstatic.com/generate_204";
    internal string[]? LabBootstrap {get;init;}
    internal void Validate()
    {
        if(Port is <1 or >65535 || !ExitProfile.ValidHost(PublicHost) || !ExitProfile.ValidHost(Sni) ||
            System.Net.IPAddress.TryParse(Sni,out _) || string.IsNullOrWhiteSpace(Label) || Label.Length>100 || Label.Any(char.IsControl))
            throw new PanelException("请检查监听端口、公开地址、伪装域名和节点备注。");
    }
    internal string CreateSource()
    {
        Validate();
        var key=new X25519PrivateKeyParameters(RandomNumberGenerator.GetBytes(32),0);
        var reality=new System.Text.Json.Nodes.JsonObject{
            ["target"]=Sni+":443", ["serverNames"]=new System.Text.Json.Nodes.JsonArray(Sni),
            ["privateKey"]=System.Buffers.Text.Base64Url.EncodeToString(key.GetEncoded()),
            ["shortIds"]=new System.Text.Json.Nodes.JsonArray(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)))};
        return JsonSerializer.Serialize(new {
            inbounds=new[]{new {tag="vpspanel-entry",port=Port,protocol="vless",
                settings=new {clients=new[]{new{id=Guid.NewGuid().ToString(),flow="xtls-rprx-vision"}},decryption="none"},
                streamSettings=new{network="raw",security="reality",realitySettings=reality}}},
            outbounds=new[]{new{tag="direct",protocol="freedom",settings=new{} }}
        });
    }
}
public sealed record OperationStep(int Index,string Description);

public sealed partial class PanelSession
{
    private ISshTransport OperationTransport(SshTarget target,DirectLogin? login)
    {
        if(IsDemo)throw new PanelException("离线演示不连接远端。");
        target.Validate();
        if(login==null)return sshFactory?.Invoke(target)??new OpenSsh(target);
        if(login.Profile.KeyFile==null && login.Secret.Length==0){
            var secret=login.Remember?access.SavedSecret(target):null;
            if(secret==null)throw new PanelException("请填写本次 SSH 密码。");
            login=new DirectLogin(login.Profile,secret,login.Remember);
        }
        return new DirectSsh(target,login,access,ConfirmFingerprint);
    }
    internal static RemoteState Classify(string? relay,bool xray,bool currentFeatures=true)
    {
        if(relay==null)return xray?RemoteState.UnmanagedWithXray:RemoteState.NoXrayDetected;
        int diff=ReleaseVersion.Parse(relay).CompareTo(ReleaseVersion.Parse(RecoveryPackage.RelayVersion));
        if(diff>0)throw new PanelException("远端 Relay 比当前面板更新，请先更新面板。");
        return diff==0 && currentFeatures?RemoteState.RelayUpToDate:RemoteState.RelayOutdated;
    }
    private const string DiscoverOperations="""
        set -eu
        unit=''
        for s in "$1" vpspanel-restored-xray xray xray-relay; do
            p=$(systemctl show --property=MainPID --value "$s" 2>/dev/null || :)
            case "$p" in ''|0|*[!0-9]*) continue;; esac
            case "$(basename "$(readlink "/proc/$p/exe")")" in xray|Xray|xray-*) unit=$s;break;; esac
        done
        if [ -z "$unit" ]; then
            for proc in /proc/[0-9]*/exe; do
                case "$(readlink "$proc" 2>/dev/null || :)" in */xray|*/Xray|*/xray-*)
                    c=$(sed -n 's|.*/\([^/]*\)\.service$|\1|p' "$(dirname "$proc")/cgroup" | head -1)
                    [ -n "$c" ] || { echo ambiguous;exit; };unit=$c;break;; esac
            done
        fi
        v=''
        relay=/var/lib/vpspanel/relay
        if [ ! -e "$relay" ] && [ -x /usr/local/bin/vpspanel-relay ]; then relay=/usr/local/bin/vpspanel-relay;fi
        if [ -e "$relay" ]; then
            v=$("$relay" version 2>/dev/null) || { echo damaged; exit; }
            case "$v" in "VPSPanel.Relay "*) v=$(echo "$v" | cut -d' ' -f2);; *) echo damaged;exit;; esac
        elif [ -e /var/lib/vpspanel ] || systemctl is-active --quiet vpspanel-relay || systemctl is-active --quiet vpspanel-restored-relay; then
            echo damaged; exit
        fi
        if [ -z "$unit$v" ];then
            if command -v xray >/dev/null || [ -e /usr/local/bin/xray ] || [ -e /opt/xray/xray ];then echo inactive;exit;fi
            for s in "$1" xray xray-relay vpspanel-restored-xray;do
                if [ -n "$(systemctl show --property=FragmentPath --value "$s" 2>/dev/null || :)" ];then echo inactive;exit;fi
            done
        fi
        current=no
        if [ -n "$v" ] && "$relay" capabilities 2>/dev/null | grep -qx multi-outbound;then current=yes;fi
        printf 'ok|%s|%s|%s\n' "$unit" "$v" "$current"
        """;
    private static async Task<string> OpsShell(ISshTransport io,string script,string[] args,CancellationToken ct,bool privileged=false)
    {
        string sh="sh -s -- "+string.Join(" ",args.Select(OpenSsh.Quote));
        string cmd=privileged?"if [ \"$(id -u)\" = 0 ]; then "+sh+"; else sudo -n "+sh+"; fi":sh;
        return (await io.Command(cmd,script.ReplaceLineEndings("\n")+"\n",ct)).Trim();
    }
    public async Task<RemoteInstallation> InspectOperations(SshTarget target,DirectLogin? login,CancellationToken ct)
    {
        var io=OperationTransport(target,login);
        string arg=OpenSsh.Quote(target.Service),sh="sh -s -- "+arg;
        var fields=(await io.Command("if [ \"$(id -u)\" = 0 ] || ! sudo -n true 2>/dev/null; then printf 'plain|'; "+sh+"; else printf 'sudo|'; sudo -n "+sh+"; fi",DiscoverOperations.ReplaceLineEndings("\n")+"\n",ct)).Trim().Split('|');
        bool sudo=fields[0]=="sudo";fields=fields.Skip(1).ToArray();
        if(fields is ["inactive"])throw new PanelException("发现已有的 Xray 程序或服务，但没有活动 Xray 进程。请核对或启动原服务后重新读取。");
        if(fields.Length!=4 || fields[0]!="ok")throw new PanelException("发现残留安装或未归属 systemd 的 Xray，请先核对服务。");
        if(fields[2]!="" && fields[1]=="")throw new PanelException("已安装 Relay，但未发现运行中的 Xray，请检查服务。");
        var actual=fields[1]==""?target:target with{Service=fields[1]};actual.Validate();
        if(sudo)sudoTargets.Add(actual);else sudoTargets.Remove(actual);
        return new(Classify(fields[2]==""?null:fields[2],fields[1]!="",fields[3]=="yes"),fields[2]==""?null:fields[2],actual);
    }
    internal const string Preflight="""
        set -eu
        [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || { echo arch;exit; }
        [ -d /run/systemd/system ] && systemctl show --property=Version --value >/dev/null 2>&1 || { echo systemd;exit; }
        [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null || { echo permission;exit; }
        for b in systemd-run systemctl sha256sum flock ss; do command -v "$b" >/dev/null || { echo tools;exit; };done
        if [ "$1" != 0 ] && [ -n "$(ss -H -lnt "sport = :$1")" ]; then echo port;exit;fi
        echo ok
        """;
    internal static void RequirePreflight(string result)
    {
        if(result=="ok")return;
        throw new PanelException(result switch{"arch"=>"仅支持 Linux x86_64。","systemd"=>"systemd 未运行，请使用支持 systemd 的系统。","permission"=>"需要 root 或免交互 sudo 权限。","port"=>"监听端口已占用，请更换端口。",_=>"缺少系统工具，请检查 systemd、ss、flock 和 SHA-256 工具。"});
    }
}
