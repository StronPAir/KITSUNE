# Static verification. Does not launch any EXE, use a vault, or access the network.
param([string]$ArtifactDirectory = (Join-Path $PSScriptRoot 'target\windows\packages'))
$number = & "$PSScriptRoot\release-version.ps1"
$ErrorActionPreference = 'Stop'
$root = Join-Path $ArtifactDirectory "KITSUNE-${number}"
$zip = Join-Path $ArtifactDirectory "KITSUNE-${number}-Portable.zip"
$setup = Join-Path $ArtifactDirectory "KITSUNE-${number}-Setup.exe"
$tools = @('xray.exe','geoip.dat','geosite.dat','wintun.dll','LICENSE','LICENSE-Wintun','LICENSE-softbuffer','README.md')
$files = @(& (Join-Path $PSScriptRoot 'release-files.ps1'))
if (@(Get-ChildItem -LiteralPath $root -Force).Count -ne $files.Count) { throw 'Unexpected release directory contents.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    if ($package.Entries.Count -ne $files.Count) { throw 'Unexpected file count.' }
    foreach ($name in $files) {
        $entry = $package.GetEntry($name)
        if (!$entry -or !$entry.Length) { throw "Missing $name" }
        $stream = $entry.Open()
        try {
            $inside = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        } finally { $stream.Dispose() }
        $source = if ($name -eq 'kitsune.exe') {
            'target\windows\release\kitsune.exe'
        } elseif ($name -in $tools) {
            "target\windows\runtime\$name"
        } else {
            $name
        }
        foreach ($path in @((Join-Path $root $name),(Join-Path $PSScriptRoot $source))) {
            if ($inside -ne (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash) { throw "Mismatch $name" }
        }
    }
} finally { $package.Dispose() }

$reader = [IO.BinaryReader]::new([IO.File]::OpenRead($setup))
try {
    $stream = $reader.BaseStream
    $null = $stream.Seek(-8,'End')
    $size = $reader.ReadInt64()
    $offset = $stream.Length - 8 - $size
    if ($size -ne (Get-Item -LiteralPath $zip).Length -or $offset -le 0 -or $offset -gt 16MB) {
        throw 'Invalid installer length.'
    }
    $stream.Position = 0
    $stub = [Text.Encoding]::ASCII.GetString($reader.ReadBytes([int]$offset))
    $sha = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $buffer = [byte[]]::new(1MB)
        while ($size -gt 0) {
            $count = $stream.Read($buffer,0,[int][Math]::Min([long]$buffer.Length,$size))
            if (!$count) { throw 'Truncated installer.' }
            $sha.AppendData($buffer,0,$count)
            $size -= $count
        }
        $actual = [BitConverter]::ToString($sha.GetHashAndReset()).Replace('-','')
    } finally { $sha.Dispose() }
} finally { $reader.Dispose() }
if ($actual -ne (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash) { throw 'Installer payload mismatch.' }
if (!$stub.Contains($actual)) { throw 'Installer stub digest mismatch.' }

$names = @("KITSUNE-${number}-Portable.zip","KITSUNE-${number}-Setup.exe","KITSUNE-${number}/kitsune.exe")
$lines = @(Get-Content -LiteralPath (Join-Path $ArtifactDirectory "SHA256SUMS-${number}.txt") -Encoding ASCII)
if ($lines.Count -ne $names.Count) { throw 'Invalid digest list.' }
foreach ($name in $names) {
    $expected = '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $ArtifactDirectory $name) -Algorithm SHA256).Hash,$name
    if ($expected -cnotin $lines) { throw "Digest mismatch for $name" }
}
'Verified source files, ZIP, embedded payload, compiled digest and SHA-256 list.'
