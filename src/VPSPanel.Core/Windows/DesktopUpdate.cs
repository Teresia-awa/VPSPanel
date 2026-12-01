using System.Diagnostics;
using System.Reflection;
using System.Text.Json;

namespace VPSPanel.Core;

public sealed class DesktopUpdate : IDisposable
{
    private readonly DirectoryInfo scratch=System.IO.Directory.CreateTempSubdirectory("VPSPanel-update-");
    private bool transferred;
    public string Directory => scratch.FullName;
    public string Candidate => Path.Combine(Directory,"candidate");
    public ReleaseVersion Prepare(string zip,string expected,ReleaseVersion? advertised=null)
    {
        System.IO.Directory.CreateDirectory(Candidate);
        ReleasePackages.Extract(zip,expected,Candidate,false);
        var version=ReleasePackages.InspectDesktop(Candidate);
        if(advertised!=null && advertised.Value!=version.Value)throw new PanelException("包内版本与 Release 标签不一致。");
        if(version.CompareTo(ReleaseVersion.Parse(ReleaseService.PanelVersion))<=0)
            throw new PanelException("所选桌面包没有比当前面板更新的版本。");
        return version;
    }
    internal static bool InRepository(string root)
    {
        for(var d=new DirectoryInfo(root);d!=null;d=d.Parent)
            if(File.Exists(Path.Combine(d.FullName,"VPSPanel.slnx")) || System.IO.Directory.Exists(Path.Combine(d.FullName,".git")) || File.Exists(Path.Combine(d.FullName,".git")))return true;
        return false;
    }
    public static bool CanReplace(LocalPaths paths,string root)
    {
#if DEBUG
        return false;
#else
        var install=Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        var profile=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"VPSPanel");
        bool overlaps=install.Equals(profile,StringComparison.OrdinalIgnoreCase) || install.StartsWith(profile+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase) || profile.StartsWith(install+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase);
        return !paths.IsDevelopment && !overlaps && !InRepository(root) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("VPSPANEL_DATA_DIR"));
#endif
    }
    public bool Start(LocalPaths paths)
    {
        var installed=AppContext.BaseDirectory;
        if(!CanReplace(paths,installed))return false;
        if(!string.Equals(Path.GetFileName(Environment.ProcessPath),"VPSPanel.Desktop.exe",StringComparison.OrdinalIgnoreCase))
            throw new PanelException("请从独立桌面安装目录运行更新。");
        Launch(Process.GetCurrentProcess(),installed);
        return true;
    }
    private static string HashFile(string file)
    {
        using var stream=File.OpenRead(file);
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream));
    }
    internal Process Launch(Process previous,string install)
    {
        var inventory=System.IO.Directory.EnumerateFiles(Candidate,"*",SearchOption.AllDirectories).Select(p=>new {
            Name=Path.GetRelativePath(Candidate,p),Hash=HashFile(p)
        }).ToArray();
        File.WriteAllText(Path.Combine(Directory,"files.json"),JsonSerializer.Serialize(inventory));
        using var script=typeof(DesktopUpdate).Assembly.GetManifestResourceStream("VPSPanel.replace.ps1")!;
        string helper=Path.Combine(Directory,"replace.ps1");
        using(var dst=File.Create(helper))script.CopyTo(dst);
        var start=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"))
            {WorkingDirectory=Path.GetTempPath(),UseShellExecute=false,CreateNoWindow=true};
        foreach(string arg in new[]{"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",helper,install,previous.Id.ToString(),previous.StartTime.ToUniversalTime().ToFileTimeUtc().ToString()})start.ArgumentList.Add(arg);
        var process=Process.Start(start)??throw new PanelException("更新引导未能启动。");transferred=true;return process;
    }
    public void Dispose(){if(!transferred && scratch.Exists)scratch.Delete(true);}
}
