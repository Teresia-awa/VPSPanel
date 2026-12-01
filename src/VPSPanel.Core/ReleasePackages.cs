using System.IO.Compression;
using System.Reflection;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace VPSPanel.Core;

public sealed record LinuxMaterials(string Directory,string XrayVersion,string RelayVersion,IReadOnlyDictionary<string,string> Hashes)
{
    public bool Current => XrayVersion==RecoveryPackage.KernelVersion && RelayVersion==RecoveryPackage.RelayVersion && Hashes.TryGetValue("relay",out var binary) &&
        new[]{"relay-multi-outbound","relay-sticky-routing"}.All(cap=>Hashes.TryGetValue(cap,out var digest) && binary.Equals(digest,StringComparison.OrdinalIgnoreCase));
}
public static class ReleasePackages
{
    public static LinuxMaterials InspectLinux(string directory)
    {
        var file=Path.Combine(directory,"assets.json");
        if(!File.Exists(file) || new FileInfo(file).Length>65536)throw new PanelException("缺少有效的 Linux 材料清单。");
        var hashes=JsonSerializer.Deserialize<Dictionary<string,string>>(File.ReadAllBytes(file))??throw new PanelException("Linux 材料清单无效。");
        foreach(string name in LocalPaths.InstallationFiles){
            using var input=File.OpenRead(Path.Combine(directory,name));
            if(input.Length<1 || !hashes.TryGetValue(name,out var sha))throw new PanelException("Linux 材料缺项。");
            ReleaseService.RequireHash(input,sha);
            if(name is "xray" or "relay"){
                byte[] header=new byte[64];input.ReadExactly(header);
                if(RecoveryPackage.ElfArchitecture(header)!="x86_64")throw new PanelException("材料需要 Linux x86_64 架构。");
            }else GeoCatalog.ValidateAsset(name,input);
        }
        // The v1.1.0 materials predate explicit version fields. Identify only the shipped binaries.
        string x=hashes.GetValueOrDefault("xray-version")??(hashes["xray"].Equals("CC4B84D3069569F297A61F04B914F2BB37E9D202FD7B84CB50DEF1FC30FD40E1",StringComparison.OrdinalIgnoreCase)?"26.10.31":"未知");
        string r=hashes.GetValueOrDefault("relay-version")??(hashes["relay"].Equals("00383DF1F9C4944F8FE0D73BDA8DF8A9A3F86F30D9005FF0B5F29C2F7A9AB15A",StringComparison.OrdinalIgnoreCase)?"1.5.0":"未知");
        return new(directory,x,r,hashes);
    }
    public static string PublishedHash(string pack,string asset,string? sums=null)
    {
        sums??=Path.Combine(Path.GetDirectoryName(Path.GetFullPath(pack))!,ReleaseService.Sums);
        if(!File.Exists(sums) || new FileInfo(sums).Length>262144)throw new PanelException("请同时选择该版本的 SHA256SUMS.txt 校验清单。");
        return ReleaseService.ExpectedHash(File.ReadAllText(sums),asset);
    }
    internal static void Extract(string pack,string expected,string directory,bool linux)
    {
        using var stream=File.OpenRead(pack);
        ReleaseService.RequireHash(stream,expected);
        using var zip=new ZipArchive(stream,ZipArchiveMode.Read);
        long total=0;
        var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if(zip.Entries.Count>1024)throw new PanelException("ZIP 文件数量异常。");
        foreach(var e in zip.Entries){
            bool folder=e.FullName.EndsWith('/');
            string path=folder?e.FullName[..^1]:e.FullName;
            var parts=path.Split('/');
            int kind=(e.ExternalAttributes>>16)&0xf000;
            if(parts.Any(p=>p.Length==0 || p.EndsWith('.') || p.EndsWith(' ') || p.IndexOfAny(Path.GetInvalidFileNameChars())>=0 ||
                p.Contains('\\') || p.Contains(':') || p.Any(char.IsControl) || Regex.IsMatch(p,@"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)",RegexOptions.IgnoreCase)) ||
                kind is not (0 or 0x8000 or 0x4000) || (e.ExternalAttributes&0x400)!=0 || !names.Add(path) ||
                (total+=e.Length)>800L*1024*1024 || e.Length>300L*1024*1024)throw new PanelException("ZIP 路径、类型或解压大小异常。");
            if(linux && parts[0]!="recovery-assets")throw new PanelException("Linux ZIP 必须包含 recovery-assets 目录。");
            if(!linux && parts[0].Equals("recovery-assets",StringComparison.OrdinalIgnoreCase))continue;
            string output=Path.Combine(directory,path);
            if(folder){Directory.CreateDirectory(output);continue;}
            Directory.CreateDirectory(Path.GetDirectoryName(output)!);
            using var source=e.Open();using var dst=new FileStream(output,FileMode.CreateNew);
            byte[] buffer=new byte[81920];int count;
            while((count=source.Read(buffer))!=0){
                if(count>e.Length-dst.Length)throw new PanelException("ZIP 解压长度超出清单。");
                dst.Write(buffer,0,count);
            }
            if(dst.Length!=e.Length)throw new PanelException("ZIP 解压长度不匹配。");
        }
    }
    public static ReleaseVersion InspectDesktop(string directory)
    {
        string F(string name)=>Path.Combine(directory,name);
        using var pe=new PEReader(File.OpenRead(F("VPSPanel.Desktop.exe")));
        if(pe.PEHeaders.CoffHeader.Machine!=Machine.Amd64)throw new PanelException("桌面包需要 Windows x64 程序。");
        var asm=AssemblyName.GetAssemblyName(F("VPSPanel.Desktop.dll"));
        using var deps=JsonDocument.Parse(File.ReadAllBytes(F("VPSPanel.Desktop.deps.json")));
        var lib=deps.RootElement.GetProperty("libraries").EnumerateObject().Single(x=>x.Name.StartsWith("VPSPanel.Desktop/",StringComparison.Ordinal));
        var v=ReleaseVersion.Parse(lib.Name.Split('/')[1]);
        if(asm.Name!="VPSPanel.Desktop" || asm.Version?.ToString(3)!=v.Value.Split('-','+')[0] ||
            !File.Exists(F("VPSPanel.Desktop.runtimeconfig.json")) || !File.Exists(F("VPSPanel.Core.dll")))throw new PanelException("桌面包版本或结构无效。");
        return v;
    }
    public static LinuxMaterials ImportLinux(LocalPaths paths,string pack,string hash)
    {
        Directory.CreateDirectory(paths.DataDirectory);
        string shelf=Directory.CreateDirectory(Path.Combine(paths.DataDirectory,"materials")).FullName;
        string id=Guid.NewGuid().ToString("N");
        string slot=Directory.CreateDirectory(Path.Combine(shelf,id)).FullName;
        string pointer=Path.Combine(shelf,"active"),pending=Path.Combine(shelf,"active-"+id);
        try {
            Extract(pack,hash,slot,true);
            var materials=InspectLinux(Path.Combine(slot,"recovery-assets"));
            if(!materials.Current)throw new PanelException($"材料版本为 Xray {materials.XrayVersion} / Relay {materials.RelayVersion}，需要 {RecoveryPackage.KernelVersion} / {RecoveryPackage.RelayVersion}。");
            File.WriteAllText(pending,id); File.Move(pending,pointer,true);
            return materials;
        }catch{File.Delete(pending);Directory.Delete(slot,true);throw;}
    }
    internal static string? ActiveCache(LocalPaths paths)
    {
        string shelf=Path.Combine(paths.DataDirectory,"materials"),pointer=Path.Combine(shelf,"active");
        if(!File.Exists(pointer))return null;
        var value=File.ReadAllText(pointer);
        return Guid.TryParseExact(value,"N",out _)?Path.Combine(shelf,value,"recovery-assets"):null;
    }
}
