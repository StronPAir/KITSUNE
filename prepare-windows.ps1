# Stage a verified Xray distribution and separately supplied Geo data. No process launch.
[CmdletBinding()]
param([string]$Archive = (Join-Path $PSScriptRoot 'target/downloads/Xray-windows-64.zip'))
$ErrorActionPreference = 'Stop'
$expected = '1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d'
if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $expected) {
    throw 'Expected Xray-windows-64.zip from XTLS/Xray-core v26.11.9.'
}
$runtime = Join-Path $PSScriptRoot 'target/windows/runtime'
if (Test-Path -LiteralPath $runtime) { throw 'Archive the previous runtime directory first.' }
$stage = Join-Path $PSScriptRoot ('target/windows/stage-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Force -Path $stage
$zip = [IO.Compression.ZipFile]::OpenRead($Archive)
try {
    foreach ($name in 'xray.exe','wintun.dll','LICENSE','LICENSE-Wintun','README.md') {
        $entry = $zip.GetEntry($name)
        if (!$entry -or !$entry.Length) { throw "Missing $name" }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $stage $name))
    }
} finally { $zip.Dispose() }
foreach ($name in 'geoip.dat','geosite.dat') {
    $source = Get-Item -LiteralPath (Join-Path $PSScriptRoot $name)
    if (!$source.Length) { throw "Empty $name" }
    Copy-Item -LiteralPath $source.FullName -Destination $stage
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vendor/softbuffer/LICENSE-MIT') -Destination (Join-Path $stage 'LICENSE-softbuffer')
[IO.Directory]::Move($stage,$runtime)
