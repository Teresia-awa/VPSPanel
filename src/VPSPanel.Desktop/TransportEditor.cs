using System.ComponentModel;
using System.Windows;
using System.Text.Json.Nodes;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

internal sealed class TransportEditor : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    public static string[] Protocols => ["HY2","VLESS REALITY","VLESS","Trojan","VMess","Shadowsocks","SOCKS5","HTTP"];
    public string Protocol {get; private set;}="HY2";
    private string network="hysteria", protection="tls";
    public string Network {get=>network;set{if(value==null || network==value)return;network=value;Mode=null;Notify();}}
    public string Security {get=>protection;set{if(value==null || protection==value)return;protection=value;if(!Networks.Contains(network))network=Networks[0];Notify();}}
    public string[] Networks=>ProtectionNetworks();
    private string[] ProtectionNetworks()=>Security=="reality"?["raw","grpc","xhttp"]:Protocol switch{"HY2"=>["hysteria"],"SOCKS5" or "HTTP" or "Shadowsocks"=>["raw"],_=>["raw","ws","grpc","xhttp","httpupgrade"]};
    public string[] Securities=>Protocol switch{"VLESS REALITY"=>["reality"],"HY2" or "Trojan"=>["tls"],"VLESS"=>["none","tls","reality"],_=>["none","tls"]};
    public Visibility HttpFields=>Shown(Network is "ws" or "xhttp" or "httpupgrade");
    public Visibility AuthorityField=>Shown(Network is "ws" or "xhttp" or "httpupgrade" or "grpc");
    public Visibility GrpcField=>Shown(Network=="grpc");
    public Visibility ModeField=>Shown(Network is "xhttp" or "grpc");
    public Visibility CertificateField=>Shown(Security=="tls");
    public Visibility UserField=>Shown(Protocol is "SOCKS5" or "HTTP");
    public Visibility CipherField=>Shown(Protocol is "Shadowsocks" or "VMess");
    public Visibility TlsField=>Shown(Security!="none");
    public Visibility RealityField=>Shown(Security=="reality");
    public Visibility FlowField=>Shown(Protocol.StartsWith("VLESS"));
    public Visibility Hy2Field=>Shown(Protocol=="HY2");
    public string Pin {get;set;}="";
    public string Obfs {get;set;}="";
    public string MaskSecret {get;set;}="";
    private string initialPin="", initialObfs="", initialMask="";
    public JsonObject ApplyOptions(JsonObject source)
    {
        if (Pin==initialPin && Obfs==initialObfs && MaskSecret==initialMask) return source;
        var copy=source.DeepClone().AsObject();
        JsonObject Child(JsonObject parent,string name){
            if(parent[name] is JsonObject obj)return obj;
            var added=new JsonObject();parent[name]=added;return added;
        }
        var stream=Child(copy,"streamSettings");
        if (Security=="tls" && Pin!=initialPin){
            var tls=Child(stream,"tlsSettings");var pin=Pin.Trim().Replace(":","");
            if(pin.Length==0)tls.Remove("pinnedPeerCertSha256");
            else if(pin.Length==64 && pin.All(Uri.IsHexDigit))tls["pinnedPeerCertSha256"]=pin;
            else throw new PanelException("证书指纹须为 SHA-256。");
        }
        if(Protocol=="HY2" && (Obfs!=initialObfs || MaskSecret!=initialMask)){
            var mask=Child(stream,"finalmask");
            if(mask["udp"] is JsonArray chain && (chain.Count!=1 || chain[0]?["type"]?.ToString()!="salamander"))
                throw new PanelException("当前配置包含自定义混淆链，请保留原混淆参数。");
            if(Obfs.Length==0 && MaskSecret.Length==0)mask.Remove("udp");
            else {
                if(Obfs is not ("salamander" or "gecko") || MaskSecret.Length==0)throw new PanelException("请输入支持的 HY2 混淆类型和口令。");
                var args=new JsonObject{["password"]=MaskSecret};if(Obfs=="gecko")args["packetSize"]="512-1200";
                mask["udp"]=new JsonArray(new JsonObject{["type"]="salamander",["settings"]=args});
            }
        }
        return copy;
    }
    public string? HostHeader {get;set;}
    public string? Path {get;set;}
    public string? ServiceName {get;set;}
    public string? Mode {get;set;}
    public string? Username {get;set;}
    public string? Cipher {get;set;}
    private static Visibility Shown(bool b)=>b?Visibility.Visible:Visibility.Collapsed;
    private void Notify()=>PropertyChanged?.Invoke(this,new(null));
    public void Load(ExitProfile p)
    {
        Protocol=p.Protocol;network=p.Network;protection=p.Protection;
        var stream=p.Original["streamSettings"];
        initialPin=Pin=stream?["tlsSettings"]?["pinnedPeerCertSha256"]?.ToString()??"";
        var mask=stream?["finalmask"]?["udp"] is JsonArray {Count:1} masks ? masks[0] : null;
        initialObfs=Obfs=mask?["type"]?.ToString()=="salamander"?(mask["settings"]?["packetSize"]==null?"salamander":"gecko"):"";
        initialMask=MaskSecret=mask?["settings"]?["password"]?.ToString()??"";
        HostHeader=p.TransportHost;Path=p.Path;ServiceName=p.ServiceName;Mode=p.Mode;Username=p.Username;Cipher=p.Cipher;
        Notify();
    }
}
