using System.Text.RegularExpressions;

namespace VPSPanel.Core;

// For a host that explicitly grants the connected account noninteractive sudo.
// Uploads still use the authenticated user's own SFTP channel and private staging directory.
internal sealed class SudoTransport(ISshTransport inner) : ISshTransport,IFileUpload
{
    public Task<string> Command(string command,string input,CancellationToken token)=>
        inner.Command("sudo -n -- /bin/sh -c "+OpenSsh.Quote(command),input,token);
    public async Task<(string Json,bool Sftp)> ReadConfiguration(string path,CancellationToken token)
    {
        var json=await Command("cat -- "+OpenSsh.Quote(path),"",token);
        var (_,sftp)=await inner.ReadConfiguration("/etc/os-release",token);
        return(json.TrimStart('\uFEFF'),sftp);
    }
    public Task Upload(string file,string remote,CancellationToken ct)=>((IFileUpload)inner).Upload(file,remote,ct);
    public async Task<byte[]> ReadAsset(string remote,CancellationToken ct)
    {
        string tmp=(await inner.Command("umask 077; mktemp /var/tmp/vpspanel-read.XXXXXXXXXX","",ct)).Trim();
        if(!Regex.IsMatch(tmp,@"\A/var/tmp/vpspanel-read\.[a-zA-Z0-9]{10}\z"))throw new PanelException("读取材料的暂存文件无效。");
        try{
            await inner.Command("sudo -n cat -- "+OpenSsh.Quote(remote)+" > "+tmp,"",ct);
            return await ((IFileUpload)inner).ReadAsset(tmp,ct);
        }finally{await inner.Command("rm -f -- "+tmp,"",CancellationToken.None);}
    }
}
