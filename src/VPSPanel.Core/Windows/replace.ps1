param([string]$Install,[int]$PreviousId,[long]$PreviousStart)
$ErrorActionPreference='Stop'
$phase='guard'
$root=[IO.Path]::GetFullPath($Install).TrimEnd('\')
$scratch=$PSScriptRoot
$parent=[IO.Directory]::GetParent($root).FullName
$token=[guid]::NewGuid().ToString('N')
$next=Join-Path $parent ('.vpspanel-next-'+$token)
$backup=Join-Path $parent ('.vpspanel-backup-'+$token)
$exe='VPSPanel.Desktop.exe'
$event=$null
$new=$null
$saved=$false
$switched=$false
$ready=$false
$oldExited=$false
$ownsLock=$false
$lock=$null
function Clean-Owned([string]$folder,[string]$expectedParent,[string]$expectedName){
    if([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($folder)) -ine $expectedParent -or [IO.Path]::GetFileName($folder) -cne $expectedName){throw 'Invalid cleanup location'}
    if([IO.Directory]::Exists($folder)){[IO.Directory]::Delete($folder,$true)}
}
function Check-Tree([string]$folder){
    foreach($f in [IO.Directory]::EnumerateFileSystemEntries($folder)){
        $a=[IO.File]::GetAttributes($f)
        if(($a -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse point in installation'}
        if(($a -band [IO.FileAttributes]::Directory) -ne 0){Check-Tree $f}
    }
}
try{
    if($env:VPSPANEL_DATA_DIR){throw 'Development environment'}
    if([IO.Path]::GetDirectoryName($scratch) -ine [IO.Path]::GetTempPath().TrimEnd('\') -or [IO.Path]::GetFileName($scratch) -notlike 'VPSPanel-update-*'){throw 'Invalid scratch directory'}
    $protected=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'VPSPanel'
    if($protected.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Shared profile location'}
    foreach($special in 'DesktopDirectory','MyDocuments','UserProfile','LocalApplicationData','ApplicationData','ProgramFiles','Windows'){
        if($root -ieq [Environment]::GetFolderPath($special)){throw 'Choose a dedicated application directory'}
    }
    for($d=[IO.DirectoryInfo]$root;$null -ne $d;$d=$d.Parent){
        if($d.FullName -ieq $protected -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Test-Path -LiteralPath (Join-Path $d.FullName 'VPSPanel.slnx')) -or (Test-Path -LiteralPath (Join-Path $d.FullName '.git'))){throw 'Protected directory'}
    }
    $lock=New-Object Threading.Mutex($false,'Local\VPSPanel.Desktop.Update')
    try{$ownsLock=$lock.WaitOne(0)}catch [Threading.AbandonedMutexException]{$ownsLock=$true}
    if(!$ownsLock){throw 'Another update is active'}
    $phase='wait'
    $old=Get-Process -Id $PreviousId -ErrorAction SilentlyContinue
    if($old -and $old.StartTime.ToUniversalTime().ToFileTimeUtc() -eq $PreviousStart){
        if($old.Path -ine (Join-Path $root $exe)){throw 'Unexpected old process'}
        if(!$old.WaitForExit(60000)){throw 'Old program still running'}
    }
    $oldExited=$true
    $phase='stage'
    Check-Tree $root
    $candidate=Join-Path $scratch 'candidate'
    Check-Tree $candidate
    [IO.Directory]::CreateDirectory($next) | Out-Null
    $files=Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $scratch 'files.json') | ConvertFrom-Json
    foreach($item in $files){
        $dest=[IO.Path]::GetFullPath((Join-Path $next $item.Name))
        if(!$dest.StartsWith($next+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid package path'}
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest)) | Out-Null
        [IO.File]::Copy((Join-Path $candidate $item.Name),$dest)
        $sha=[Security.Cryptography.SHA256]::Create();$source=[IO.File]::OpenRead($dest)
        try{$actual=[BitConverter]::ToString($sha.ComputeHash($source)).Replace('-','')}finally{$source.Dispose();$sha.Dispose()}
        if($actual -ine $item.Hash){throw 'Changed staged file'}
    }
    # Preserve installation-local materials and any files the user stored alongside the app.
    function Keep-AdditionalFiles([string]$from,[string]$to){
        foreach($entry in [IO.Directory]::EnumerateFileSystemEntries($from)){
            $dest=Join-Path $to ([IO.Path]::GetFileName($entry))
            if([IO.Directory]::Exists($entry)){
                [void][IO.Directory]::CreateDirectory($dest);Keep-AdditionalFiles $entry $dest
            }elseif(![IO.File]::Exists($dest)){[IO.File]::Copy($entry,$dest)}
        }
    }
    Keep-AdditionalFiles $root $next
    $phase='swap'
    [IO.Directory]::Move($root,$backup); $saved=$true
    [IO.Directory]::Move($next,$root); $switched=$true
    $phase='startup'
    $env:VPSPANEL_STARTUP_EVENT='Local\VPSPanelReady-'+$token
    $event=New-Object Threading.EventWaitHandle($false,[Threading.EventResetMode]::ManualReset,$env:VPSPANEL_STARTUP_EVENT)
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=Join-Path $root $exe
    $start.WorkingDirectory=$root
    $start.UseShellExecute=$false
    $new=[Diagnostics.Process]::Start($start)
    for($i=0;$i -lt 180 -and !$new.HasExited;$i++){if($event.WaitOne(250)){$ready=$true;break}}
    if(!$ready -or $new.HasExited){$ready=$false;throw 'Startup not confirmed'}
    Clean-Owned $backup $parent ('.vpspanel-backup-'+$token)
 }catch{
    [IO.File]::WriteAllText((Join-Path ([IO.Path]::GetTempPath()) ('VPSPanel-update-result-'+$token+'.txt')),($phase+' '+$_.Exception.GetType().Name+' '+$_.InvocationInfo.ScriptLineNumber))
    if(!$ready -and $saved){
        if($null -ne $new -and !$new.HasExited){$new.Kill();$new.WaitForExit()}
        if($switched){[IO.Directory]::Move($root,$next)}
        [IO.Directory]::Move($backup,$root)
    }
    if(!$ready -and $oldExited -and [IO.File]::Exists((Join-Path $root $exe))){
        Remove-Item Env:VPSPANEL_STARTUP_EVENT -ErrorAction SilentlyContinue
        $restart=New-Object Diagnostics.ProcessStartInfo
        $restart.FileName=Join-Path $root $exe;$restart.WorkingDirectory=$root;$restart.UseShellExecute=$false;$restart.CreateNoWindow=$true
        [void][Diagnostics.Process]::Start($restart)
    }
    exit 1
}finally{
    if($event){$event.Dispose()}
    if($ownsLock){$lock.ReleaseMutex()}
    if($lock){$lock.Dispose()}
    Clean-Owned $next $parent ('.vpspanel-next-'+$token)
    if([IO.Path]::GetFileName($scratch) -like 'VPSPanel-update-*'){Clean-Owned $scratch ([IO.Path]::GetTempPath().TrimEnd('\')) ([IO.Path]::GetFileName($scratch))}
}
