using System.Text.Json.Nodes;

namespace VPSPanel.Core;

public sealed partial record ExitProfile
{
    // Nullable overrides preserve transport-specific settings in historical Xray JSON.
    public string? Transport { get; init; }
    public string? Security { get; init; }
    public string? TransportHost { get; init; }
    public string? Path { get; init; }
    public string? ServiceName { get; init; }
    public string? Mode { get; init; }
    public string? Username { get; init; }
    public string? Cipher { get; init; }

    [System.Text.Json.Serialization.JsonIgnore]
    public string Network => NormalizeNetwork(Transport ?? XraySnapshot.S(Original["streamSettings"],"network",
        XraySnapshot.S(Original["streamSettings"],"method",Protocol == "HY2" ? "hysteria" : "raw")));
    [System.Text.Json.Serialization.JsonIgnore]
    public string Protection => Security ?? XraySnapshot.S(Original["streamSettings"],"security",
        Protocol switch { "VLESS REALITY" => "reality", "HY2" or "Trojan" => "tls", _ => "none" });
    [System.Text.Json.Serialization.JsonIgnore]
    public string Badge => Protocol.Split(' ')[0] + " · " + (Network=="raw"?"TCP":Network.ToUpperInvariant()) +
        (Protection=="none"?"":"+"+Protection.ToUpperInvariant());
    internal static string NormalizeNetwork(string value) => value.ToLowerInvariant() switch {
        "tcp" or "" => "raw", "splithttp" => "xhttp", var n => n
    };
    public static bool SupportedOutbound(string? protocol) =>
        protocol is "vless" or "vmess" or "hysteria" or "trojan" or "shadowsocks" or "socks" or "http";

    public static IEnumerable<JsonObject> Endpoints(JsonObject outbound)
    {
        if (outbound["settings"] is not JsonObject settings) return [];
        return (settings["vnext"] ?? settings["servers"]) is JsonArray servers ? servers.OfType<JsonObject>() : [settings];
    }

    private void ValidateProtocol()
    {
        if (Protocol is not ("VLESS REALITY" or "VLESS" or "VMess" or "HY2" or "Trojan" or "Shadowsocks" or "SOCKS5" or "HTTP"))
            throw new PanelException("当前 Xray 单核暂不支持该协议。");
        if (Protocol is not ("HTTP" or "SOCKS5") && string.IsNullOrWhiteSpace(Secret)) throw new PanelException("缺少认证口令或用户 ID。");
        if (Protocol is "HTTP" or "SOCKS5" && (string.IsNullOrEmpty(Username) != string.IsNullOrEmpty(Secret)))
            throw new PanelException("代理鉴权须同时提供用户名和密码。");
        if (Protocol is "VLESS" or "VLESS REALITY" or "VMess" && !Guid.TryParse(Secret,out _))
            throw new PanelException("缺少有效的用户 UUID。");
        if (Protection is not ("none" or "tls" or "reality") || Network is not ("raw" or "ws" or "grpc" or "xhttp" or "httpupgrade" or "hysteria"))
            throw new PanelException("此安全层或传输方式尚不支持编辑。");
        if (Protocol=="HY2" && (Network!="hysteria" || Protection!="tls") || Protocol!="HY2" && Network=="hysteria")
            throw new PanelException("HY2 需要 Hysteria 传输和 TLS。");
        if (Protection=="reality" && Network is not ("raw" or "grpc" or "xhttp"))
            throw new PanelException("此内核的 REALITY 仅支持 TCP、gRPC 和 XHTTP。");
        if (Protection=="reality" && (Protocol is not ("VLESS" or "VLESS REALITY") || string.IsNullOrWhiteSpace(PublicKey) ||
            ShortId.Length>16 || ShortId.Length%2!=0 || !ShortId.All(Uri.IsHexDigit))) throw new PanelException("请检查 REALITY 公钥和 Short ID。");
        if (Protocol is "VLESS" or "VLESS REALITY" && Flow.Length>0 &&
            (Network!="raw" || Protection=="none" || Flow is not ("xtls-rprx-vision" or "xtls-rprx-vision-udp443")))
            throw new PanelException("此 flow 需要 TCP 与 TLS 或 REALITY。");
        if (Protocol=="VMess" && Cipher is not (null or "" or "auto" or "aes-128-gcm" or "chacha20-poly1305" or "none" or "zero"))
            throw new PanelException("此 VMess 加密方式不受支持。");
        if (Mode is {Length:>0} && (Network=="grpc" && Mode is not ("gun" or "multi") ||
            Network=="xhttp" && Mode is not ("auto" or "packet-up" or "stream-up" or "stream-one")))
            throw new PanelException("此 gRPC 或 XHTTP 传输模式无效。");
        if (Protocol=="Shadowsocks") ValidateMethod(Cipher ?? "",Secret);
    }

    internal static void ValidateMethod(string method,string secret)
    {
        if (method is "aes-128-gcm" or "aes-256-gcm" or "chacha20-ietf-poly1305" or "chacha20-poly1305" or "xchacha20-ietf-poly1305") return;
        int size=method switch {"2022-blake3-aes-128-gcm"=>16,"2022-blake3-aes-256-gcm" or "2022-blake3-chacha20-poly1305"=>32,_=>0};
        if (size==0) throw new PanelException("Shadowsocks 加密方式不受支持。");
        foreach(string key in secret.Split(':'))
        {
            try { if(Convert.FromBase64String(key).Length==size) continue; } catch(FormatException) { }
            throw new PanelException("Shadowsocks-2022 密钥长度或 Base64 格式错误。");
        }
    }

    private JsonObject BuildOutbound()
    {
        var result=Original.DeepClone().AsObject();
        result["tag"]=Id;
        // Return the unmodified wire document when only a display name, binding or limit changed.
        if (XraySnapshot.ReadExit(Original,Id) is { } old && old.Protocol==Protocol && old.Host==Host && old.Port==Port &&
            old.Secret==Secret && old.Sni==Sni && old.Flow==Flow && old.Fingerprint==Fingerprint && old.ShortId==ShortId &&
            old.PublicKey==PublicKey && old.Network==Network && old.Protection==Protection &&
            (Username==null || Username==old.Username) && (Cipher==null || Cipher==old.Cipher) &&
            (TransportHost==null || TransportHost==old.TransportHost) && (Path==null || Path==old.Path) &&
            (ServiceName==null || ServiceName==old.ServiceName) && (Mode==null || Mode==old.Mode)) return result;
        string proto=Protocol switch {"VLESS REALITY" or "VLESS"=>"vless","VMess"=>"vmess","HY2"=>"hysteria","Trojan"=>"trojan","Shadowsocks"=>"shadowsocks","SOCKS5"=>"socks","HTTP"=>"http",_=>throw new PanelException("不支持的协议。")};
        result["protocol"]=proto;
        var settings=Child(result,"settings");
        JsonObject server;
        if ((settings["servers"] ?? settings["vnext"]) is JsonArray existing) server=existing[0]!.AsObject();
        else if (Original["settings"] != null || proto is "vless" or "hysteria") server=settings;
        else {server=new();settings[proto=="vmess"?"vnext":"servers"]=new JsonArray(server);}
        server["address"]=Host;server["port"]=Port;
        JsonObject User()
        {
            if(server["users"] is JsonArray {Count:>0} users) return users[0]!.AsObject();
            if(server==settings && proto is "vless" or "vmess") return server;
            var entry=new JsonObject();server["users"]=new JsonArray(entry);return entry;
        }

        var stream = Child(result,"streamSettings");
        if (Transport!=null || stream["network"]==null && stream["method"]==null) stream["network"]=Network;
        stream["security"]=Protection;
        if (proto is "vless" or "vmess")
        {
            var user=User();user["id"]=Secret;
            if(proto=="vless"){if(Protocol=="VLESS REALITY" || user["flow"]!=null || Flow!="")user["flow"]=Flow;user["encryption"]??="none";}
            else if (Cipher!=null) user["security"]=Cipher;
        }
        else if(proto=="hysteria")
        {
            settings["version"]=2;var transport=Child(stream,"hysteriaSettings");
            transport["version"]=2;transport["auth"]=Secret;
        }
        else if(proto is "trojan" or "shadowsocks")
        {
            server["password"]=Secret;
            if(proto=="shadowsocks")server["method"]=Cipher;
        }
        else if (!string.IsNullOrEmpty(Username))
        {
            var user=User();user["user"]=Username;user["pass"]=Secret;
        }
        else server.Remove("users");

        if (Protection=="reality")
        {
            var reality=Child(stream,"realitySettings");
            reality["serverName"]=Sni;reality["shortId"]=ShortId;reality["fingerprint"]=Fingerprint;
            reality.Remove("publicKey");reality["password"]=PublicKey;
        }
        if (Protection=="tls" && (proto=="hysteria" || Sni.Length>0 || stream["tlsSettings"]?["serverName"]!=null))
            Child(stream,"tlsSettings")["serverName"]=Sni;
        if (Network is "ws" or "xhttp" or "httpupgrade" or "grpc")
        {
            string field=Network=="xhttp" && stream["splithttpSettings"]!=null ? "splithttpSettings" : Network+"Settings";
            var transport=Child(stream,field);
            if (Network=="grpc")
            {
                if(ServiceName!=null) transport["serviceName"]=ServiceName;
                if(TransportHost!=null)transport["authority"]=TransportHost;
                if(Mode!=null)transport["multiMode"]=Mode=="multi";
            }
            else
            {
                if(Path!=null)transport["path"]=Path;
                if(TransportHost!=null){
                    if (transport["headers"] is JsonObject headers && headers.ContainsKey("Host")) headers["Host"]=TransportHost;
                    else transport["host"]=TransportHost;
                }
                if(Network=="xhttp" && Mode!=null)transport["mode"]=Mode;
            }
        }
        return result;
    }
}
