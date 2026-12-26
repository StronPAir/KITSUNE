$ErrorActionPreference = 'Stop'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'KITSUNE'
if ($PSScriptRoot -ne $root -or ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Only run this script from the installed KITSUNE folder.'
}
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='KitsuneTunnel'"
$exe = Join-Path $root 'kitsune.exe'
if ($svc -and $svc.PathName -ne ('"' + $exe + '" --service')) { throw 'Another service owns this name.' }
if (($svc -and $svc.State -ne 'Stopped') -or (Get-Process -Name kitsune,xray -ErrorAction SilentlyContinue)) {
    throw 'Close KITSUNE and Xray first.'
}
if ((Test-Path -LiteralPath (Join-Path $root 'update.lock')) -or
    (Test-Path -LiteralPath (Join-Path $root 'update.pending'))) {
    throw 'Recover the interrupted component update first.'
}
if ($svc) {
    & "$env:SystemRoot\System32\sc.exe" delete KitsuneTunnel | Out-Null
    if ($LASTEXITCODE) { throw 'Service removal failed.' }
}
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$command = Get-ItemPropertyValue -LiteralPath $run -Name KitsuneDesktop04 -ErrorAction SilentlyContinue
if ($command -ceq ('"' + $exe + '" --startup')) {
    Remove-ItemProperty -LiteralPath $run -Name KitsuneDesktop04
}
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'KITSUNE.lnk'
if (Test-Path -LiteralPath $shortcut) {
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
    if ($link.TargetPath -eq $exe) { Remove-Item -LiteralPath $shortcut }
}
$files = @('kitsune.exe','xray.exe','geoip.dat','geosite.dat','wintun.dll','LICENSE','LICENSE-Wintun','LICENSE-softbuffer',
           'README.md','KITSUNE.md','CHANGELOG.md','VAULT.md','SUBSCRIPTIONS.md','ROUTING.md','UPDATE.md','LICENSE-quircs',
           'xray.exe.bak','geoip.dat.bak','geosite.dat.bak','uninstall.ps1')
foreach ($name in $files) {
    $path = Join-Path $root $name
    if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
}
$private = Join-Path $root 'private'
if ((Test-Path -LiteralPath $private -PathType Container) -and
    !((Get-Item -LiteralPath $private -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    [IO.File]::Delete((Join-Path $private 'session.bin'))
    [IO.File]::Delete((Join-Path $private 'session.tmp'))
    if (!(Get-ChildItem -LiteralPath $private -Force)) { [IO.Directory]::Delete($private,$false) }
}
if (!(Get-ChildItem -LiteralPath $root -Force)) { [IO.Directory]::Delete($root,$false) }
Write-Host 'Local user vault and unknown files retained.'
