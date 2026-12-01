using System.Text.Json;
using VPSPanel.Core;

namespace VPSPanel.Tests;

public sealed class OperationsLabFact : FactAttribute
{
    public OperationsLabFact()
    {
        if(MigrationFactAttribute.FixtureAssets is not {} a || !File.Exists(Path.Combine(a,"..","previous-relay")))
            Skip="需要本次隔离 systemd 靶机及上一版本 Relay。";
    }
}
public sealed class OperationsLabTests
{
    [OperationsLabFact]
    public async Task BlankAdoptUpgradeAndIndependentRollback()
    {
        var assets=MigrationFactAttribute.FixtureAssets!;
        var cfg=Environment.GetEnvironmentVariable("VPSPANEL_LOOPBACK_CONFIG")!;
        var paths=new LocalPaths(Path.Combine(assets,".."));
        var session=new PanelSession(paths,t=>new OpenSsh(t,cfg));
        var target=new SshTarget("phase4-target",Service:"xray");
        ISshTransport io=new OpenSsh(target,cfg);
        ISshTransport peer=new OpenSsh(new("phase2-lab"),cfg);
        Task<string> Cmd(string s)=>io.Command(s,"",default);
        Assert.Equal("migration-fixture",(await Cmd("cat /etc/hostname")).Trim());
        Assert.Equal("panel-lab",(await Cmd("cat /run/systemd/container")).Trim());
        async Task<RemoteInstallation> State()=>await session.InspectOperations(target,null,default);
        var opts=new InstallOptions(28481,"node.test","隔离验收","entry.example",true){
            CheckUrl="https://check.test:24443/publication",LabBootstrap=["https+local://192.0.2.53:24453/dns-query"]};

        async Task<string> Dns()=>await Cmd("sha256sum /etc/resolv.conf; readlink /etc/resolv.conf || :; find /etc/systemd -type f -iname '*resolved*' -exec sha256sum {} +; systemctl is-enabled systemd-resolved 2>/dev/null || :; systemctl is-active systemd-resolved 2>/dev/null || :");
        Assert.Equal("arch",(await io.Command("sh -s -- 0","uname(){ echo aarch64; }\n"+PanelSession.Preflight.ReplaceLineEndings("\n")+"\n",default)).Trim());
        Assert.Equal("systemd",(await io.Command("sh -s -- 0","systemctl(){ return 1; }\n"+PanelSession.Preflight.ReplaceLineEndings("\n")+"\n",default)).Trim());
        var dns=await Dns();
        var blank=await State();Assert.Equal(RemoteState.NoXrayDetected,blank.State);
        var conflict=await Assert.ThrowsAsync<PanelException>(()=>session.Operate(blank,null,opts with{Port=26444},default));
        Assert.Contains("占用",conflict.Message);
        const string clean="test ! -e /var/lib/vpspanel && test -z \"$(find /etc/systemd/system /var/tmp -iname '*vpspanel*' -print -quit)\"";
        await Cmd(clean);
        var broken=await Assert.ThrowsAsync<PanelException>(()=>session.Operate(blank,null,opts with{CheckUrl="https://check.test:24443/missing"},default));
        Assert.Contains("还原",broken.Message);
        await Cmd(clean);Assert.True(dns==await Dns());
        var link=await session.Operate(blank,null,opts,default);
        Assert.NotNull(link);
        var raw=(await io.ReadConfiguration("/var/lib/vpspanel/source.json",default)).Json;
        var client=RecoveryLayout.Clients(RecoveryLayout.Parse(raw)).Single() with{Tag=opts.Label};
        Assert.True(client.Link(opts.PublicHost)==link);
        var active=RecoveryLayout.Parse((await io.ReadConfiguration("/var/lib/vpspanel/xray.json",default)).Json);
        var ingress=active["inbounds"]!.AsArray().Single(i=>i!["protocol"]!.ToString()=="vless")!;
        var reality=ingress["streamSettings"]!["realitySettings"]!;
        byte[] pub=new byte[32];var secret=System.Buffers.Text.Base64Url.DecodeFromChars(reality["privateKey"]!.ToString());
        Org.BouncyCastle.Math.EC.Rfc7748.X25519.ScalarMultBase(secret,0,pub,0);
        var uri=new Uri(link!);var parameters=System.Web.HttpUtility.ParseQueryString(uri.Query);
        var users=ingress["settings"]!["clients"]??ingress["settings"]!["users"];
        Assert.True(uri.UserInfo==users![0]!["id"]!.ToString() && parameters["sid"]==reality["shortIds"]![0]!.ToString() && parameters["pbk"]==System.Buffers.Text.Base64Url.EncodeToString(pub));
        await Cmd("cd /var/lib/vpspanel && XRAY_LOCATION_ASSET=$PWD ./xray run -test -c xray.json >/dev/null 2>&1 && systemctl is-active --quiet vpspanel-restored-xray && systemctl is-active --quiet vpspanel-restored-relay && ./relay operations-health .");
        async Task CheckTraffic(){
            var check=await Cmd("""
                set -eu
                cd /var/lib/vpspanel
                port=$(python3 -c 'import json;print(json.load(open("relay.json"))["ListenPort"])')
                curl --fail --silent --max-time 12 --noproxy '' --proxy "socks5h://127.0.0.1:$port" --cacert /etc/ssl/certs/lab.pem https://check.test:24443/publication -o /dev/null || { echo "proxy-request-error-$?";exit; }
                for i in $(seq 1 12);do
                    if python3 -c 'import json,sys;sys.exit(not any(x["Assigned"]>0 and x["BytesPerSecond"]>0 for x in json.load(open("status.json"))["Links"]))';then echo sampled;exit;fi
                    sleep 1
                done
                echo sample-missing
                """.ReplaceLineEndings("\n"));Assert.Equal("sampled",check.Trim());
        }
        await CheckTraffic();
        Assert.Equal("udp-ok",(await io.Command("python3 -","""
            import json, socket, threading
            port=json.load(open('/var/lib/vpspanel/relay.json'))['ListenPort']
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as echo, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client, socket.create_connection(('127.0.0.1',port),4) as control:
                echo.bind(('127.0.0.1',0));echo.settimeout(8);client.settimeout(8)
                def respond():
                    payload,source=echo.recvfrom(128);echo.sendto(payload,source)
                threading.Thread(target=respond,daemon=True).start()
                control.sendall(bytes([5,1,0]));assert control.recv(2)==bytes([5,0]);control.sendall(bytes([5,3,0,1,0,0,0,0,0,0]));reply=control.makefile('rb').read(10);assert reply[1]==0
                host=b'check.test';frame=bytes([0,0,0,3,len(host)])+host+echo.getsockname()[1].to_bytes(2,'big')+b'echo-check'
                client.sendto(frame,('127.0.0.1',int.from_bytes(reply[-2:],'big')));assert client.recv(128).endswith(b'echo-check')
                print('udp-ok')
            """.ReplaceLineEndings("\n"),default)).Trim());
        var healthy=await State();Assert.Equal(RemoteState.RelayUpToDate,healthy.State);
        await session.ReadOnly(healthy.Target,default);
        Assert.NotNull(session.Current!.ManagedRevision);
        Assert.NotNull(session.Current.ManagedDohResolvers);
        var pass=Guid.NewGuid().ToString("N");var pack=Path.Combine(paths.DataDirectory,"ops.vpspack");
        await session.ExportRecovery(pack,pass,pass,assets,opts.PublicHost,default);
        Assert.True(File.Exists(pack));Assert.True(dns==await Dns());

        // Seed an independent historical Xray installation from the just-exercised fixture.
        await Cmd("""
            set -eu;install -d -m 0755 /opt/ops-fixture
            cp /var/lib/vpspanel/xray /opt/ops-fixture/xray
            cp /var/lib/vpspanel/source.json /opt/ops-fixture/original.json
            systemctl disable --now vpspanel-restored-relay vpspanel-restored-xray >/dev/null 2>&1
            rm /etc/systemd/system/vpspanel-restored-{xray,relay}.service
            rm -rf /var/lib/vpspanel
            printf '[Service]\nType=exec\nExecStart=/opt/ops-fixture/xray run -c /opt/ops-fixture/original.json\n' >/etc/systemd/system/xray.service
            systemctl daemon-reload
            """.Replace("vpspanel-restored-{xray,relay}.service","vpspanel-restored-xray.service /etc/systemd/system/vpspanel-restored-relay.service").ReplaceLineEndings("\n"));
        var stoppedXray=await Assert.ThrowsAsync<PanelException>(()=>State());Assert.Contains("没有活动",stoppedXray.Message);
        await Cmd("systemctl start xray");
        var original=await Cmd("sha256sum /opt/ops-fixture/original.json");
        var unmanaged=await State();Assert.Equal(RemoteState.UnmanagedWithXray,unmanaged.State);
        await session.Operate(unmanaged,null,opts,default);
        Assert.True(original==await Cmd("sha256sum /opt/ops-fixture/original.json"));
        try{await session.ReadOnly(unmanaged.Target,default);}
        catch(PanelException){
            var diagnostic=await Cmd("p=$(systemctl show -p MainPID --value xray); echo $(systemctl is-active xray) pid=$p; for f in exe cwd cmdline;do if readlink -f /proc/$p/$f >/dev/null;then echo $f-readable;fi;done; basename \"$(readlink /proc/$p/exe)\"; test -r /run/credentials/xray.service/config.json && echo host-credential-readable; :");
            throw new InvalidOperationException("Fixture service verification: "+diagnostic);
        }
        Assert.NotNull(session.Current!.ManagedRevision);
        var xpid=await Cmd("systemctl show -p MainPID --value xray");
        await ((IFileUpload)io).Upload(Path.Combine(paths.DataDirectory,"previous-relay"),"/opt/ops-fixture/old-relay",default);
        const string downgrade="install -m 0755 /opt/ops-fixture/old-relay /var/lib/vpspanel/replacement && mv -T /var/lib/vpspanel/replacement /var/lib/vpspanel/relay && systemctl restart vpspanel-relay";
        await Cmd(downgrade);
        var old=await State();Assert.Equal(RemoteState.RelayOutdated,old.State);
        await session.Operate(old,null,opts,default);
        Assert.Equal(RemoteState.RelayUpToDate,(await State()).State);await CheckTraffic();Assert.Equal(xpid,await Cmd("systemctl show -p MainPID --value xray"));
        await Cmd(downgrade);
        await peer.Command("test -f /run/panel-lab/live.pid && touch /run/panel-lab/reject-publication","",default);
        try{
            var upgrade=session.Operate(old,null,opts,default);
            bool stopped=false;
            for(int i=0;i<120 && !upgrade.IsCompleted;i++){
                await Task.Delay(500);
                var result=await Cmd("""
                    for job in /var/tmp/vpspanel-job.*; do
                      [ -f "$job/mutation" ] || continue
                      [ /var/lib/vpspanel/relay -ef "/proc/$(systemctl show -p MainPID --value vpspanel-relay)/exe" ] || continue
                      cmp -s /var/lib/vpspanel/relay "$job/relay" || continue
                      id=$(basename "$job" | cut -d. -f2)
                      systemctl kill --signal=SIGSTOP "vpspanel-ops-$id.service" && echo stopped
                    done; :
                    """.ReplaceLineEndings("\n"));
                if(result.Trim()=="stopped"){stopped=true;break;}
            }
            Assert.True(stopped);
            var elapsed=System.Diagnostics.Stopwatch.StartNew();
            var fail=await Assert.ThrowsAsync<PanelException>(()=>upgrade);
            Assert.Contains("还原",fail.Message);Assert.True(elapsed.Elapsed>TimeSpan.FromMinutes(4));
        }finally{await peer.Command("rm -f /run/panel-lab/reject-publication","",default);}
        Assert.Equal(RemoteState.RelayOutdated,(await State()).State);
        await Cmd("cmp -s /opt/ops-fixture/old-relay /var/lib/vpspanel/relay && systemctl is-active --quiet vpspanel-relay");
        Assert.Equal(xpid,await Cmd("systemctl show -p MainPID --value xray"));
        Assert.True(original==await Cmd("sha256sum /opt/ops-fixture/original.json"));Assert.True(dns==await Dns());
    }
}
