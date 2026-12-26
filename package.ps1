[CmdletBinding()]
param([switch]$Rebuild)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:KITSUNE_PACKAGE_BUDGET -ne '1') {
    throw 'Packaging compiles the installer. Use build-light.ps1 -Mode package.'
}
$number = & "$PSScriptRoot\release-version.ps1"
$version = "KITSUNE-$number"
$artifacts = @($version,"$version-Portable.zip","$version-Setup.exe","SHA256SUMS-$number.txt")
$build = Join-Path $PSScriptRoot 'target\windows'
$workspace = Join-Path $build 'packages'
$null = New-Item -ItemType Directory -Force -Path $workspace
$binary = Join-Path $build 'release\kitsune.exe'
$files = @(& (Join-Path $workspace 'release-files.ps1'))
$tools = @('xray.exe','geoip.dat','geosite.dat','wintun.dll','LICENSE','LICENSE-Wintun','LICENSE-softbuffer','README.md')
$old = @($artifacts | Where-Object { Test-Path -LiteralPath (Join-Path $workspace $_) })
if ($old.Count -gt 0 -and !$Rebuild) { throw 'Release artifacts exist. Use -Rebuild to archive this build first.' }

function Assert-KitsuneArtifact([string]$Path) {
    $full = (Get-Item -LiteralPath $Path -Force)
    if ($full.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing a linked release path.' }
    if ([IO.Path]::GetDirectoryName($full.FullName) -ne $workspace -or $full.Name -notin $artifacts) {
        throw 'Unexpected release path.'
    }
}

foreach ($name in $old) { Assert-KitsuneArtifact (Join-Path $workspace $name) }
if ($old -contains $version) {
    foreach ($name in @('kitsune.exe','xray.exe')) {
        $path = Join-Path $workspace "$version\$name"
        if (Test-Path -LiteralPath $path) {
            # No writes. A mapped executable or an open handle cancels the rebuild.
            $test = [IO.File]::Open($path,'Open','ReadWrite','None')
            $test.Dispose()
        }
    }
}

$stage = Join-Path $build ('package-' + [Guid]::NewGuid().ToString('N'))
$folder = Join-Path $stage $version
$zip = Join-Path $stage $artifacts[1]
$setup = Join-Path $stage $artifacts[2]
$null = New-Item -ItemType Directory -Path $folder
foreach ($name in $files) {
    $source = if ($name -eq 'kitsune.exe') {
        $binary
    } elseif ($name -in $tools) {
        Join-Path $build "runtime\$name"
    } else {
        Join-Path $PSScriptRoot $name
    }
    Copy-Item -LiteralPath $source -Destination $folder
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($folder,$zip,'Optimal',$false)
$digest = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash

$sdk = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -Name KitsRoot10
$rc = Get-ChildItem -Path (Join-Path $sdk 'bin\*\x64\rc.exe') -File |
    Sort-Object -Property FullName -Descending | Select-Object -ExpandProperty FullName -First 1
if (!$rc) { throw 'Windows SDK rc.exe is required.' }
$res = Join-Path $stage 'kitsune.res'
$previousDigest = $env:KITSUNE_PAYLOAD_SHA256
Push-Location -LiteralPath $PSScriptRoot
try {
    & $rc /nologo /fo $res kitsune.rc
    if ($LASTEXITCODE) { throw 'Icon compilation failed.' }
    $env:KITSUNE_PAYLOAD_SHA256 = $digest
    & rustc setup.rs --edition=2024 -O -o $setup -C "link-arg=$res" -C 'link-arg=/MANIFEST:EMBED' -C 'link-arg=/MANIFESTUAC:level=''requireAdministrator'' uiAccess=''false'''
    if ($LASTEXITCODE) { throw 'Installer compilation failed.' }
} finally {
    $env:KITSUNE_PAYLOAD_SHA256 = $previousDigest
    Pop-Location
}

$out = [IO.File]::Open($setup,'Append','Write')
try {
    $source = [IO.File]::OpenRead($zip)
    try {
        $source.CopyTo($out)
        $out.Write([BitConverter]::GetBytes($source.Length),0,8)
        $out.Flush($true)
    } finally { $source.Dispose() }
} finally { $out.Dispose() }

$names = @($artifacts[1],$artifacts[2],"$version/kitsune.exe")
$lines = foreach ($name in $names) {
    '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $stage $name) -Algorithm SHA256).Hash,$name
}
[IO.File]::WriteAllLines((Join-Path $stage $artifacts[3]),[string[]]$lines,[Text.Encoding]::ASCII)

& (Join-Path $workspace 'verify-release.ps1') -ArtifactDirectory $stage
if ($old.Count -gt 0) {
    $archive = Join-Path $build ('archive-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $archive
    foreach ($name in $old) {
        $path = Join-Path $workspace $name
        Assert-KitsuneArtifact $path
        Move-Item -LiteralPath $path -Destination $archive
    }
    Write-Output "Previous release artifacts retained at $archive"
}
foreach ($name in $artifacts) {
    $path = [IO.Path]::GetFullPath((Join-Path $stage $name))
    if ([IO.Path]::GetDirectoryName($path) -ne $stage) { throw 'Invalid staging path.' }
    Move-Item -LiteralPath $path -Destination $workspace
}
& (Join-Path $workspace 'verify-release.ps1')
& (Join-Path $workspace 'publish-launchers.ps1')

