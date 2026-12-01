# Resolve the default without opening the Guard registry or reading the cache.
$guardProject = Join-Path $PSScriptRoot '../src/VPSPanel.Guard/VPSPanel.Guard.csproj'
$lines = @(& dotnet run --project $guardProject -c Debug --no-launch-profile -- asset-cache)
if ($LASTEXITCODE -ne 0 -or !$lines.Count) { throw 'Could not resolve the development asset cache.' }
$cache = $lines[-1]
if (![IO.Path]::IsPathRooted($cache)) { throw 'Expected an absolute asset cache path.' }
$cache
