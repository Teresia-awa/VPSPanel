param(
    [Parameter(Mandatory=$true)][string]$DesktopDirectory,
    [Parameter(Mandatory=$true)][string]$MaterialDirectory,
    [Parameter(Mandatory=$true)][string]$NoticesFrom,
    [Parameter(Mandatory=$true)][string]$Destination
)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$desktopName='VPSPanel-Desktop-win-x64.zip'
$linuxName='VPSPanel-Recovery-linux-x64.zip'
$version=([xml](Get-Content -Raw -LiteralPath (Join-Path $root 'src/VPSPanel.Desktop/VPSPanel.Desktop.csproj'))).Project.PropertyGroup.Version
$notes=Join-Path $root ("docs/releases/v"+$version+".md")
if(Test-Path -LiteralPath $Destination){throw 'Choose a new output directory.'}
$dst=[IO.Path]::GetFullPath($Destination)
$parent=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst)).FullName
$work=[IO.Directory]::CreateDirectory((Join-Path $parent ('.release-'+[guid]::NewGuid().ToString('N')))).FullName
function HashFile([string]$path){(Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()}
function ZipTree([string]$source,[string]$zip){
    [IO.Compression.ZipFile]::CreateFromDirectory($source,$zip)
    $archive=[IO.Compression.ZipFile]::OpenRead($zip)
    try{
        foreach($e in $archive.Entries){
            $input=$e.Open();$sha=[Security.Cryptography.SHA256]::Create()
            try{$hash=[BitConverter]::ToString($sha.ComputeHash($input)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose();$input.Dispose()}
            if($hash -ne (HashFile (Join-Path $source $e.FullName))){throw 'ZIP readback failed.'}
        }
    }finally{$archive.Dispose()}
}
try{
    $out=[IO.Directory]::CreateDirectory((Join-Path $work 'out')).FullName
    $desktop=[IO.Directory]::CreateDirectory((Join-Path $work 'desktop')).FullName
    $linux=[IO.Directory]::CreateDirectory((Join-Path $work 'linux/recovery-assets')).FullName
    $sums=Get-Content -LiteralPath (Join-Path $NoticesFrom 'SHA256SUMS.txt')
    foreach($name in $desktopName,$linuxName){
        $previous=Join-Path $NoticesFrom $name
        if($sums -notcontains ((HashFile $previous)+'  '+$name)){throw 'Previous distribution checksum mismatch.'}
        $archive=[IO.Compression.ZipFile]::OpenRead($previous)
        try{
            foreach($entry in $archive.Entries){
                if($entry.FullName -match '^(?:recovery-assets/)?licenses/([A-Za-z0-9_.-]+)$'){
                    $base=if($name -eq $desktopName){$desktop}else{$linux}
                    $licenses=[IO.Directory]::CreateDirectory((Join-Path $base licenses)).FullName
                    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $licenses $Matches[1]),$false)
                }elseif($name -eq $desktopName -and $entry.FullName -match '^[\w.-]+\.dll$' -and $entry.FullName -notlike 'VPSPanel.*'){
                    $stream=$entry.Open();$sha=[Security.Cryptography.SHA256]::Create()
                    try{$prior=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')}finally{$sha.Dispose();$stream.Dispose()}
                    if($prior -ne (HashFile (Join-Path $DesktopDirectory $entry.FullName))){throw 'Third-party binary changed. Review notices before packaging.'}
                }
            }
        }finally{$archive.Dispose()}
    }
    $info=Get-Content -Raw -LiteralPath (Join-Path $DesktopDirectory 'VPSPanel.Desktop.deps.json') | ConvertFrom-Json
    if($info.libraries.PSObject.Properties.Name -notcontains ('VPSPanel.Desktop/'+$version)){throw 'Desktop version mismatch.'}
    foreach($f in Get-ChildItem -LiteralPath $DesktopDirectory -File){
        if($f.Extension -in '.dll','.exe','.json'){Copy-Item -LiteralPath $f.FullName -Destination $desktop}
    }
    Copy-Item -LiteralPath (Join-Path $root LICENSE) -Destination $desktop
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot desktop-demo.cmd) -Destination (Join-Path $desktop '本地演示.cmd')
    $manifest=Get-Content -Raw -LiteralPath (Join-Path $MaterialDirectory assets.json) | ConvertFrom-Json
    foreach($n in 'xray','relay','geoip.dat','geosite.dat'){
        $p=Join-Path $MaterialDirectory $n
        if((HashFile $p) -ne $manifest.$n){throw 'Material checksum mismatch.'}
        Copy-Item -LiteralPath $p -Destination $linux
    }
    Copy-Item -LiteralPath (Join-Path $MaterialDirectory assets.json) -Destination $linux
    ZipTree $desktop (Join-Path $out $desktopName)
    ZipTree ([IO.Path]::GetDirectoryName($linux)) (Join-Path $out $linuxName)
    $lines=foreach($n in $desktopName,$linuxName){(HashFile (Join-Path $out $n))+'  '+$n}
    [IO.File]::WriteAllLines((Join-Path $out SHA256SUMS.txt),[string[]]$lines,[Text.UTF8Encoding]::new($false))
    Copy-Item -LiteralPath $notes -Destination (Join-Path $out ("ReleaseNotes-v"+$version+".md"))
    [IO.Directory]::Move($out,$dst)
}finally{
    $checked=(Resolve-Path -LiteralPath $work).Path
    if([IO.Path]::GetDirectoryName($checked) -eq $parent -and [IO.Path]::GetFileName($checked) -match '^\.release-[a-f0-9]{32}$'){
        Remove-Item -LiteralPath $checked -Recurse -Force
    }
}
