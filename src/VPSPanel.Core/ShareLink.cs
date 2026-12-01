using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VPSPanel.Core;

public enum ImportStatus { Ready, Warning, Unsupported }

public sealed record ImportRow(ExitProfile? Profile, string Message, ImportStatus Status)
{
    public string Label => Status switch { ImportStatus.Ready => "可导入", ImportStatus.Warning => "有提醒", _ => "跳过" };
    public string Endpoint => Profile == null ? "" : new UriBuilder("tcp", Profile.Host, Profile.Port).Uri.Authority;
    public bool Selectable => Profile != null;
    public bool Selected { get; set; } = Status == ImportStatus.Ready;
}

public static class ShareLink
{
    private static readonly UTF8Encoding Utf8 = new(false,true);
    private static string Decode(string value)
    {
        string b64=value.Trim().Replace('-','+').Replace('_','/');
        return Utf8.GetString(Convert.FromBase64String(b64.PadRight((b64.Length+3)/4*4,'=')));
    }
    public static IReadOnlyList<ImportRow> Preview(string text)
    {
        if(text.Length>2_000_000)throw new PanelException("一次最多解析 2 MB 本地文本。");
        text=text.Trim().TrimStart('\uFEFF');
        if(text.Length==0)return [];
        if(!text.Contains("://",StringComparison.Ordinal) && !text.StartsWith('#'))
        {
            try { text=Decode(text); } catch(Exception ex) when(ex is FormatException or DecoderFallbackException){ }
        }
        var rows=new List<ImportRow>();
        foreach(var line in text.Split(['\r','\n'],StringSplitOptions.TrimEntries|StringSplitOptions.RemoveEmptyEntries))
        {
            if(line.StartsWith('#') || line.StartsWith("//") || line.StartsWith(';'))continue;
            if(rows.Count>=4096)throw new PanelException("一次最多预览 4096 条链接。");
            try { rows.Add(ParseOne(line)); }
            catch(PanelException ex){rows.Add(new(null,ex.Message,ImportStatus.Unsupported));}
            catch(Exception ex) when(ex is FormatException or JsonException or InvalidOperationException or ArgumentException or OverflowException){
                rows.Add(new(null,"地址、端口、Base64 或协议字段无效。",ImportStatus.Unsupported));
            }
        }
        return rows;
    }

    public static ExitProfile Parse(string input)
    {
        var rows=Preview(input);
        if(rows.Count!=1)throw new PanelException("请提供单条节点链接。");
        return rows[0].Profile ?? throw new PanelException(rows[0].Message);
    }
    private static ImportRow ParseOne(string line)
    {
        int marker=line.IndexOf("://",StringComparison.Ordinal);
        if(marker<1)throw new PanelException("缺少协议前缀或节点链接。");
        string scheme=line[..marker].ToLowerInvariant();
        string protocol=scheme switch {"hy2" or "hysteria2"=>"HY2","vmess"=>"VMess","vless"=>"VLESS","trojan"=>"Trojan","ss"=>"Shadowsocks","socks" or "socks5"=>"SOCKS5","http"=>"HTTP",_=>throw new PanelException("当前 Xray 单核暂不支持该协议。")};
        var warnings=new List<string>();
        var query=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        string payload=line[(marker+3)..];
        static string Take(ref string text,char at){int pos=text.IndexOf(at);if(pos<0)return "";string tail=text[(pos+1)..];text=text[..pos];return tail;}
        string remark=Uri.UnescapeDataString(Take(ref payload,'#'));
        string parameters=Take(ref payload,'?');
        foreach(var pair in parameters.Split('&',StringSplitOptions.RemoveEmptyEntries)){
            var parts=pair.Split('=',2);if(parts.Length!=2 || !query.TryAdd(Uri.UnescapeDataString(parts[0]),Uri.UnescapeDataString(parts[1])))
                throw new PanelException("链接参数缺失或重复。");
        }
        string Get(string k,string fallback="") => query.GetValueOrDefault(k,fallback);
        string host,secret="",username="",cipher="",network="",security="";
        int port;
        if(protocol=="VMess" && !payload.Contains('@')){
            var json=JsonNode.Parse(Decode(payload))?.AsObject() ?? throw new PanelException("缺少 VMess 配置对象。");
            string V(string k,string fallback="")=>json[k]?.ToString()??fallback;
            host=V("add");if(!int.TryParse(V("port"),out port))throw new PanelException("缺少有效的端口。");
            secret=V("id");remark=remark==""?V("ps"):remark;cipher=V("scy","auto");
            network=V("net","raw");security=V("tls");if(security=="")security="none";
            foreach(var k in new[]{"sni","host","path","alpn","fp","allowInsecure","insecure"})if(json[k]!=null)query.TryAdd(k,V(k));
            if(network=="grpc"){query.TryAdd("serviceName",V("path"));query.TryAdd("mode",V("type")=="multi"?"multi":"gun");}
            if(V("aid","0") is not ("0" or ""))throw new PanelException("锁定内核仅支持 AEAD VMess，请使用 alterId=0。");
            if(network is "tcp" or "raw" && V("type","none") is not ("none" or ""))throw new PanelException("此 TCP 传输头暂不支持。");
        } else {
            if(protocol=="Shadowsocks" && Get("plugin")!="")throw new PanelException("当前 Xray 单核暂不支持该协议所需的外置插件。");
            if(protocol=="Shadowsocks" && !payload.Contains('@'))payload=Decode(Uri.UnescapeDataString(payload));
            int at=payload.LastIndexOf('@');
            string auth=at<0?"":payload[..at];
            string authority=(at<0?payload:payload[(at+1)..]).TrimEnd('/');
            if(authority.Length==0)throw new PanelException("缺少服务器地址。");
            if(authority.Contains('/') || authority.Contains('\\') || !Uri.TryCreate("tcp://"+authority,UriKind.Absolute,out var endpoint) || endpoint.UserInfo.Length!=0)
                throw new PanelException("需要单个节点的主机和端口。订阅 URL 不会被请求。");
            host=endpoint.IdnHost.Trim('[',']');
            port=endpoint.Port<0?protocol switch{"HTTP"=>80,"SOCKS5"=>1080,_=>443}:endpoint.Port;
            if(protocol=="Shadowsocks"){
                string credentials=Uri.UnescapeDataString(auth);
                if(!credentials.Contains(':')) credentials=Decode(credentials);
                var pieces=credentials.Split(':',2);if(pieces.Length!=2)throw new PanelException("缺少 Shadowsocks 加密方式或口令。");
                cipher=pieces[0];secret=pieces[1];
            } else if(protocol is "SOCKS5" or "HTTP"){
                string[] pieces=auth.Split(':',2);
                if(pieces.Length==1 && auth.Length>0 && protocol=="SOCKS5"){try{pieces=Decode(auth).Split(':',2);}catch(FormatException){}}
                username=Uri.UnescapeDataString(pieces[0]);secret=pieces.Length==2?Uri.UnescapeDataString(pieces[1]):"";
            } else secret=Uri.UnescapeDataString(auth);
            network=Get("type",protocol=="HY2"?"hysteria":"raw");
            security=Get("security",protocol is "HY2" or "Trojan"?"tls":"none");
            if(protocol=="VMess")cipher=Get("encryption","auto");
        }
        if(host.Length==0)throw new PanelException("缺少服务器地址。");
        if(remark.Any(char.IsControl))throw new PanelException("备注含无效控制字符。");
        if(protocol=="VMess" && secret.Contains(':')) {
            var account=secret.Split(':',2); cipher=account[0];secret=account[1];
        }
        if(security=="reality"){
            try { if(System.Buffers.Text.Base64Url.DecodeFromChars(Get("pbk")).Length!=32)throw new FormatException(); }
            catch(FormatException){throw new PanelException("缺少有效的 32 字节 REALITY 公钥。");}
        }
        if(Get("headerType","none")!="none" || protocol=="VLESS" && Get("encryption","none")!="none")throw new PanelException("此传输头或 VLESS 加密设置暂不支持。");
        if(Get("plugin")!="")throw new PanelException("当前 Xray 单核暂不支持该协议所需的外置插件。");
        foreach(var k in query.Keys){
            if (k.ToLowerInvariant() is "type" or "security" or "sni" or "pbk" or "sid" or "spx" or "flow" or "fp" or "encryption" or "headertype" or "path" or "host" or "servicename" or "authority" or "mode" or "alpn" or "insecure" or "allowinsecure" or "pinsha256" or "pcs" or "obfs" or "obfs-password" or "ech")continue;
            if(k is "remarks" or "group" or "udp" || k.StartsWith("utm_",StringComparison.OrdinalIgnoreCase))warnings.Add("已忽略非连接必需的附加标记。");
            else throw new PanelException("含未识别的连接参数，无法保证连接设置完整。");
        }
        var p=new ExitProfile{Id="exit-"+Guid.NewGuid().ToString("N"),Name=remark==""?Get("remarks",host):remark,
            Host=host,Port=port,Secret=secret,Protocol=protocol=="VLESS" && security=="reality"?"VLESS REALITY":protocol,
            Transport=ExitProfile.NormalizeNetwork(network),Security=security,Sni=Get("sni",security=="none"?"":host),
            PublicKey=Get("pbk"),ShortId=Get("sid"),Flow=Get("flow"),Fingerprint=Get("fp","chrome"),Username=username,Cipher=cipher,
            Path=query.GetValueOrDefault("path"),TransportHost=query.GetValueOrDefault("authority")??query.GetValueOrDefault("host"),ServiceName=query.GetValueOrDefault("serviceName"),Mode=query.GetValueOrDefault("mode")};
        var stream=ExitProfile.Child(p.Original,"streamSettings");
        if(query.ContainsKey("spx"))ExitProfile.Child(stream,"realitySettings")["spiderX"]=Get("spx");
        if(security=="tls"){
            var tls=ExitProfile.Child(stream,"tlsSettings");
            if(query.ContainsKey("alpn") && Get("alpn")!="")tls["alpn"]=JsonSerializer.SerializeToNode(Get("alpn").Split(',',StringSplitOptions.TrimEntries));
            if(Get("fp")!="")tls["fingerprint"]=Get("fp");
            string pin=Get("pinSHA256",Get("pcs")).Replace(":","");
            if(pin.Length>0){if(pin.Length!=64 || !pin.All(Uri.IsHexDigit))throw new PanelException("证书指纹须为 SHA-256。");tls["pinnedPeerCertSha256"]=pin;}
            if(query.ContainsKey("ech"))tls["echConfigList"]=Get("ech");
        }
        foreach(string k in new[]{"insecure","allowInsecure"})if(query.ContainsKey(k)){
            if(Get(k).ToLowerInvariant() is "1" or "true")warnings.Add("链接要求跳过证书验证。此内核已移除该选项，导入后仍会验证证书；自签节点须配置指纹。");
            else if(Get(k).ToLowerInvariant() is not ("0" or "false" or ""))throw new PanelException("证书校验参数无效。");
        }
        if(query.ContainsKey("obfs") || query.ContainsKey("obfs-password")){
            if(protocol!="HY2" || Get("obfs") is not ("salamander" or "gecko") || Get("obfs-password").Length==0)throw new PanelException("不支持的混淆类型或缺少混淆口令。");
            var args=new JsonObject{["password"]=Get("obfs-password")};
            if(Get("obfs")=="gecko")args["packetSize"]="512-1200";
            stream["finalmask"]=new JsonObject{["udp"]=new JsonArray(new JsonObject{["type"]="salamander",["settings"]=args})};
        }
        p.Validate();
        if(security=="none" && protocol is "HTTP" or "SOCKS5" or "VLESS" && !(IPAddress.TryParse(host,out var ip) && IPAddress.IsLoopback(ip)))
            warnings.Add("此出口链路使用明文传输，公网使用时可能暴露流量或鉴权信息。");
        return new(p,string.Join(" ", warnings.Distinct()),warnings.Count==0?ImportStatus.Ready:ImportStatus.Warning);
    }
}
