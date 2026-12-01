using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace VPSPanel.Core;

public sealed class ReleaseVersion : IComparable<ReleaseVersion>
{
    private readonly string[] core, pre;
    public string Value { get; }
    private ReleaseVersion(string text, Match match)
    {
        Value = text;
        core = match.Groups[1].Value.Split('.');
        pre = match.Groups[2].Success ? match.Groups[2].Value.Split('.') : [];
    }
    public static ReleaseVersion Parse(string text)
    {
        const string num = "(?:0|[1-9][0-9]*)";
        var m = Regex.Match(text, @"\A("+num+@"\."+num+@"\."+num+@")(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z");
        if (!m.Success || m.Groups[2].Value.Split('.').Any(x => x.Length > 1 && x[0]=='0' && x.All(char.IsAsciiDigit)))
            throw new PanelException("版本号不符合 SemVer。");
        return new(text,m);
    }
    private static int ComparePart(string a, string b)
    {
        bool an=a.All(char.IsAsciiDigit), bn=b.All(char.IsAsciiDigit);
        if(an!=bn) return an ? -1 : 1;
        if(an && a.Length!=b.Length) return a.Length.CompareTo(b.Length);
        return string.CompareOrdinal(a,b);
    }
    public int CompareTo(ReleaseVersion? other)
    {
        if(other is null) return 1;
        for(int i=0;i<3;i++) { int d=ComparePart(core[i],other.core[i]); if(d!=0)return d; }
        if(pre.Length==0 || other.pre.Length==0) return (pre.Length==0).CompareTo(other.pre.Length==0);
        for(int i=0;i<Math.Min(pre.Length,other.pre.Length);i++) {int d=ComparePart(pre[i],other.pre[i]); if(d!=0)return d;}
        return pre.Length.CompareTo(other.pre.Length);
    }
}

public sealed record PanelRelease(ReleaseVersion Version,string Notes,IReadOnlyDictionary<string,Uri> Assets);

public sealed class ReleaseService : IDisposable
{
    public const string PanelVersion="1.2.0";
    public const string Desktop="VPSPanel-Desktop-win-x64.zip", Linux="VPSPanel-Recovery-linux-x64.zip", Sums="SHA256SUMS.txt";
    private const string Repo="Teresia-awa/VPSPanel";
    private readonly Uri latest;
    private readonly HttpClient http;
    public ReleaseService(Uri? testEndpoint=null)
    {
        if(testEndpoint!=null && !testEndpoint.IsLoopback)throw new ArgumentException("模拟服务须在回环地址。");
        latest=testEndpoint??new($"https://api.github.com/repos/{Repo}/releases/latest");
        http=new(new HttpClientHandler{UseProxy=!latest.IsLoopback,Proxy=HttpClient.DefaultProxy}){Timeout=Timeout.InfiniteTimeSpan};
        http.DefaultRequestHeaders.UserAgent.ParseAdd("VPSPanel/"+PanelVersion);
    }
    private async Task Transfer(Uri url,Stream destination,long limit,CancellationToken ct)
    {
        for(int i=0;;i++)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(limit>4_000_000 ? TimeSpan.FromMinutes(8) : TimeSpan.FromSeconds(20));
            try {
                destination.Position=0; destination.SetLength(0);
                using var response=await http.GetAsync(url,HttpCompletionOption.ResponseHeadersRead,deadline.Token);
                if(!response.IsSuccessStatusCode && (int)response.StatusCode<500 && response.StatusCode is not (HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout))
                    throw new PanelException($"发布服务返回 HTTP {(int)response.StatusCode}。可选择本地 ZIP。");
                response.EnsureSuccessStatusCode();
                if(response.Content.Headers.ContentLength>limit)throw new PanelException("发布文件超过大小限制。");
                await using var stream=await response.Content.ReadAsStreamAsync(deadline.Token);
                byte[] buf=new byte[81920]; int n;
                while((n=await stream.ReadAsync(buf,deadline.Token))>0){
                    if(destination.Length+n>limit)throw new PanelException("发布文件超过大小限制。");
                    await destination.WriteAsync(buf.AsMemory(0,n),deadline.Token);
                }
                return;
            } catch(Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or OperationCanceledException or HttpIOException){
                if(i==2) throw new PanelException("连接发布服务失败，已重试两次。请检查系统代理，或选择本地 ZIP。");
                await Task.Delay(350*(1<<i),ct);
            }
        }
    }
    public async Task<PanelRelease> Latest(CancellationToken ct)
    {
        using var memory=new MemoryStream(); await Transfer(latest,memory,2_000_000,ct);
        using var json=JsonDocument.Parse(memory.ToArray()); var root=json.RootElement;
        var tag=root.GetProperty("tag_name").GetString()??"";
        var version=ReleaseVersion.Parse(tag.StartsWith('v')?tag[1..]:tag);
        var assets=new Dictionary<string,Uri>(StringComparer.Ordinal);
        foreach(var item in root.GetProperty("assets").EnumerateArray()){
            string? name=item.GetProperty("name").GetString();
            if(name is not (Desktop or Linux or Sums))continue;
            if(!Uri.TryCreate(item.GetProperty("browser_download_url").GetString(),UriKind.Absolute,out var uri) ||
                uri.UserInfo!="" || !(latest.IsLoopback ? uri.GetLeftPart(UriPartial.Authority)==latest.GetLeftPart(UriPartial.Authority) :
                uri.Scheme=="https" && uri.IsDefaultPort && uri.Host=="github.com" && uri.AbsolutePath.StartsWith("/"+Repo+"/releases/download/",StringComparison.OrdinalIgnoreCase)) ||
                !assets.TryAdd(name,uri))throw new PanelException("发布资产重复或下载地址异常。");
        }
        if(assets.Count!=3)throw new PanelException("发布缺少 Windows 包、Linux 材料包或校验清单。");
        return new(version,root.TryGetProperty("body",out var body)?body.GetString()??"":"",assets);
    }
    public static string ExpectedHash(string sums,string name)
    {
        var matches=Regex.Matches(sums,@"(?m)^([a-fA-F0-9]{64})[ \t]+\*?"+Regex.Escape(name)+@"\r?$");
        return matches.Count==1?matches[0].Groups[1].Value:throw new PanelException("校验清单中缺少唯一匹配的包名和 SHA-256。");
    }
    public async Task<(string Path,string Hash)> Download(PanelRelease release,string asset,string scratch,CancellationToken ct)
    {
        if(asset is not (Desktop or Linux))throw new ArgumentException(nameof(asset));
        using var manifest=new MemoryStream(); await Transfer(release.Assets[Sums],manifest,262144,ct);
        var expected=ExpectedHash(System.Text.Encoding.UTF8.GetString(manifest.ToArray()).TrimStart('\uFEFF'),asset);
        string file=Path.Combine(scratch,asset);
        await using var zip=new FileStream(file,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
        try {
            await Transfer(release.Assets[asset],zip,650L*1024*1024,ct); zip.Position=0;
            RequireHash(zip,expected); return(file,expected);
        } catch {zip.Close(); File.Delete(file);throw;}
    }
    internal static void RequireHash(Stream stream,string expected)
    {
        if(!Convert.ToHexString(SHA256.HashData(stream)).Equals(expected,StringComparison.OrdinalIgnoreCase))
            throw new PanelException("SHA-256 校验失败，请重新获取发布包与校验清单。");
        stream.Position=0;
    }
    public void Dispose()=>http.Dispose();
}
