using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using VPSPanel.Core;

namespace VPSPanel.Tests;

public sealed class ReleaseTests
{
    [Theory]
    [InlineData("1.0.0-alpha.2","1.0.0-alpha.11",-1)]
    [InlineData("1.0.0-10","1.0.0-rc",-1)]
    [InlineData("2.0.0","2.0.0-rc.9",1)]
    [InlineData("1.2.3+one","1.2.3+two",0)]
    [InlineData("100000000000000000000.0.0","99.0.0",1)]
    public void StrictOrdering(string first,string second,int result)=>Assert.Equal(result,Math.Sign(ReleaseVersion.Parse(first).CompareTo(ReleaseVersion.Parse(second))));
    [Theory]
    [InlineData("1.2")][InlineData("01.2.3")][InlineData("1.0.0-01")][InlineData("1.0.0+")][InlineData("1.0.0-a..b")]
    public void RejectMalformedVersion(string input)=>Assert.Throws<PanelException>(()=>ReleaseVersion.Parse(input));
    [Fact]
    public void StateAndPreflight()
    {
        Assert.Equal(RemoteState.NoXrayDetected,PanelSession.Classify(null,false));
        Assert.Equal(RemoteState.UnmanagedWithXray,PanelSession.Classify(null,true));
        Assert.Equal(RemoteState.RelayOutdated,PanelSession.Classify("1.5.0",true));
        Assert.Equal(RemoteState.RelayUpToDate,PanelSession.Classify(RecoveryPackage.RelayVersion,true));
        Assert.Throws<PanelException>(()=>PanelSession.Classify("9.0.0",true));
        foreach(string s in new[]{"arch","systemd","port","permission"})Assert.Throws<PanelException>(()=>PanelSession.RequirePreflight(s));
        Assert.False(DesktopUpdate.CanReplace(new LocalPaths(Path.GetTempPath()),AppContext.BaseDirectory));
        var options=new InstallOptions(444,"node.example","入口 测试","entry.example",true);
        var raw=RecoveryLayout.Parse(options.CreateSource());var user=RecoveryLayout.Clients(raw).Single();
        var uri=new Uri((user with{Tag=options.Label}).Link(options.PublicHost));var query=System.Web.HttpUtility.ParseQueryString(uri.Query);
        Assert.True(uri.Scheme=="vless" && uri.Host==options.PublicHost && uri.Port==options.Port && uri.UserInfo==user.User);
        Assert.True(query["sni"]==options.Sni && query["pbk"]==user.PublicKey && query["sid"]==user.ShortId);
    }
    [Fact]
    public void MaterialImportValidatesOuterAndInnerHashesBeforeActivation()
    {
        var tmp=Directory.CreateTempSubdirectory("VPSPanel-bundles-");
        try{
            var paths=new LocalPaths(Path.Combine(tmp.FullName,"profile"));
            string Make(bool corrupt,bool escape=false){
                string pack=Path.Combine(tmp.FullName,Guid.NewGuid()+".zip");
                using var archive=ZipFile.Open(pack,ZipArchiveMode.Create);
                var sums=new Dictionary<string,string>{{"xray-version",RecoveryPackage.KernelVersion},{"relay-version",RecoveryPackage.RelayVersion}};
                void Entry(string name,byte[] payload){using var stream=archive.CreateEntry(name).Open();stream.Write(payload);}
                foreach(string n in LocalPaths.InstallationFiles){
                    byte[] bytes=new byte[64];
                    if(n.EndsWith(".dat"))bytes=[10,5,10,3,85,83,65];else{new byte[]{127,69,76,70,2,1}.CopyTo(bytes,0);bytes[18]=62;}
                    sums[n]=Convert.ToHexString(SHA256.HashData(bytes));if(corrupt && n=="relay")bytes[^1]=1;
                    if(n=="relay"){sums["relay-multi-outbound"]=sums[n];sums["relay-sticky-routing"]=sums[n];}
                    Entry("recovery-assets/"+n,bytes);
                }
                Entry("recovery-assets/assets.json",JsonSerializer.SerializeToUtf8Bytes(sums));
                if(escape)Entry("recovery-assets/../escape",[]);
                return pack;
            }
            static string Hash(string p)=>Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p)));
            var clean=Make(false);var accepted=ReleasePackages.ImportLinux(paths,clean,Hash(clean));
            Assert.Equal(accepted.Directory,paths.FindRecoveryAssets(tmp.FullName));
            var bad=Make(true);Assert.Throws<PanelException>(()=>ReleasePackages.ImportLinux(paths,bad,Hash(clean)));
            Assert.Throws<PanelException>(()=>ReleasePackages.ImportLinux(paths,bad,Hash(bad)));
            var traversal=Make(false,true);Assert.Throws<PanelException>(()=>ReleasePackages.ImportLinux(paths,traversal,Hash(traversal)));
            Assert.Single(Directory.GetDirectories(Path.Combine(paths.DataDirectory,"materials")));
            Assert.True(ReleasePackages.InspectLinux(accepted.Directory).Current);
        }finally{tmp.Delete(true);}
    }
}
