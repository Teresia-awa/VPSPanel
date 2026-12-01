using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using VPSPanel.Core;

namespace VPSPanel.Tests;
public sealed class UpdateProcessTests
{
    private sealed class Mock : IAsyncDisposable
    {
        private readonly TcpListener listener=new(IPAddress.Loopback,0);
        private readonly CancellationTokenSource stop=new();
        private readonly Task serve;
        public Uri Url {get;}
        public byte[] Zip=[];
        public string Checksum="";
        public bool MissingAsset;
        public int Requests;
        public Mock(){
            listener.Start();Url=new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/latest");
            serve=Serve();
        }
        private async Task Serve()
        {
            try{
                while(!stop.IsCancellationRequested){
                    using var socket=await listener.AcceptTcpClientAsync(stop.Token);
                    using var stream=socket.GetStream();using var reader=new StreamReader(stream,Encoding.ASCII,leaveOpen:true);
                    var request=(await reader.ReadLineAsync(stop.Token))!.Split(' ')[1];
                    while(await reader.ReadLineAsync(stop.Token) is {Length:>0}){}
                    ++Requests;
                    bool retry=Requests==1;
                    var assets=new List<object>();
                    foreach(string name in new[]{ReleaseService.Desktop,ReleaseService.Linux,ReleaseService.Sums})
                        if(!MissingAsset || name!=ReleaseService.Linux)assets.Add(new{name,browser_download_url=new Uri(Url,"/"+name).ToString()});
                    byte[] data=request=="/latest"?JsonSerializer.SerializeToUtf8Bytes(new{tag_name="v1.2.1",body="中文更新日志",assets}):request=="/"+ReleaseService.Sums?Encoding.UTF8.GetBytes(Checksum+"  "+ReleaseService.Desktop+"\n"):Zip;
                    await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {(retry?"503 Unavailable":"200 OK")}\r\nContent-Length: {data.Length}\r\nConnection: close\r\n\r\n"));
                    await stream.WriteAsync(data);
                }
            }catch(OperationCanceledException){}catch(SocketException) when(stop.IsCancellationRequested){}
        }
        public async ValueTask DisposeAsync(){stop.Cancel();listener.Stop();await serve;stop.Dispose();}
    }
    [Fact]
    public async Task ReleaseRetryNotesAndMissingAsset()
    {
        await using var mock=new Mock();using var api=new ReleaseService(mock.Url);
        var release=await api.Latest(default);Assert.Equal("中文更新日志",release.Notes);Assert.Equal(3,release.Assets.Count);Assert.Equal(2,mock.Requests);
        mock.MissingAsset=true;await Assert.ThrowsAsync<PanelException>(()=>api.Latest(default));
    }
    [Fact]
    public async Task ExternalUpdaterDownloadsWaitsSwitchesAndRollsBack()
    {
        var tmp=Directory.CreateTempSubdirectory("VPSPanel-install-test-");
        try{
            var root=new DirectoryInfo(AppContext.BaseDirectory);
            while(root!=null && !File.Exists(Path.Combine(root.FullName,"VPSPanel.slnx")))root=root.Parent;
            string project=Path.Combine(root!.FullName,"tests","lab","update-client","UpdateClient.csproj");
            async Task Build(string dest,string version){
                var info=new ProcessStartInfo("dotnet"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
                foreach(string arg in new[]{"publish",project,"-c","Release","--artifacts-path",Path.Combine(tmp.FullName,"artifacts-"+version),"-o",dest,"-p:Version="+version,"--nologo"})info.ArgumentList.Add(arg);
                using var p=Process.Start(info)!;await Task.WhenAll(p.StandardOutput.ReadToEndAsync(),p.StandardError.ReadToEndAsync(),p.WaitForExitAsync());
                Assert.Equal(0,p.ExitCode);
            }
            string old=Path.Combine(tmp.FullName,"old-build"),next=Path.Combine(tmp.FullName,"new-build");
            await Build(old,"1.2.0");await Build(next,"1.2.1");
            string zip=Path.Combine(tmp.FullName,"desktop.zip");ZipFile.CreateFromDirectory(next,zip);
            await using var mock=new Mock();var bytes=File.ReadAllBytes(zip);mock.Checksum=Convert.ToHexString(SHA256.HashData(bytes));
            foreach(string scenario in new[]{"tamper","success","rollback"}){
                var folder=Directory.CreateDirectory(Path.Combine(tmp.FullName,scenario)).FullName;
                string F(string n)=>Path.Combine(folder,n);
                var install=Directory.CreateDirectory(F("desktop")).FullName;
                foreach(string file in Directory.GetFiles(old))File.Copy(file,Path.Combine(install,Path.GetFileName(file)));
                File.WriteAllText(Path.Combine(install,"old"),"old");
                var assets=Directory.CreateDirectory(Path.Combine(install,"recovery-assets"));
                File.WriteAllText(Path.Combine(assets.FullName,"fixture"),"preserve");
                File.WriteAllText(F("endpoint"),mock.Url.ToString());
                if(scenario=="rollback")File.WriteAllText(F("inject-failure"),"1");
                mock.Zip=(byte[])bytes.Clone();if(scenario=="tamper")mock.Zip[100]^=1;
                var start=new ProcessStartInfo(Path.Combine(install,"VPSPanel.Desktop.exe")){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=folder};
                start.Environment.Remove("VPSPANEL_DATA_DIR");start.Environment["VPSPANEL_FIXTURE_DIRECTORY"]=folder;
                using var process=Process.Start(start)!;
                using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(65));
                async Task Until(Func<bool> check){while(!check())await Task.Delay(100,timeout.Token);}
                if(scenario=="tamper"){await process.WaitForExitAsync(timeout.Token);Assert.True(File.Exists(F("rejected")));}
                else{
                    await Until(()=>File.Exists(F("waiting")));Assert.False(process.HasExited);Assert.True(File.Exists(Path.Combine(install,"old")));
                    File.WriteAllText(F("exit"),"1");await process.WaitForExitAsync(timeout.Token);
                    await Until(()=>File.Exists(F(scenario=="rollback"?"restored":"new")));
                    await Until(()=>!Directory.EnumerateDirectories(folder,".vpspanel-*").Any());
                }
                Assert.True(File.ReadAllText(Path.Combine(assets.FullName,"fixture"))=="preserve");
                Assert.True(File.Exists(Path.Combine(install,"old")));
                if(scenario!="success")Assert.True(File.ReadAllBytes(Path.Combine(old,"VPSPanel.Desktop.dll")).SequenceEqual(File.ReadAllBytes(Path.Combine(install,"VPSPanel.Desktop.dll"))));
            }
        }finally{
            for(int i=0;;i++){try{tmp.Delete(true);break;}catch(IOException) when(i<15){await Task.Delay(300);}}
        }
    }
}
