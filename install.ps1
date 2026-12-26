$ErrorActionPreference = 'Stop'
$programs = [Environment]::GetFolderPath('ProgramFiles')
$root = Join-Path $programs 'KITSUNE'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'KITSUNE.lnk'
if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $shortcut) -or
    (Get-Service -Name KitsuneTunnel -ErrorAction SilentlyContinue)) {
    throw 'Another installation already exists. Its files and service were left alone.'
}
if (Get-Process -Name kitsune,xray -ErrorAction SilentlyContinue) {
    throw 'Close KITSUNE and Xray before installing.'
}
if ($env:KITSUNE_PAYLOAD_SHA256 -notmatch '^[A-F0-9]{64}$') { throw 'Missing package digest.' }
$files = __KITSUNE_RELEASE_FILES__
$stage = Join-Path $programs ('KITSUNE-stage-' + [Guid]::NewGuid().ToString('N'))
$owned = $null
$registered = $false
$shortcutCreated = $false
try {
    $null = New-Item -ItemType Directory -Path $stage
    $owned = $stage
    $archive = Join-Path $stage 'package.zip'
    $infile = [IO.File]::OpenRead($env:KITSUNE_INSTALLER)
    try {
        $null = $infile.Seek(-8,'End')
        $size = (New-Object IO.BinaryReader($infile)).ReadInt64()
        if ($size -le 0 -or $size -ge ($infile.Length - 8)) { throw 'Invalid package length.' }
        $null = $infile.Seek(-8-$size,'End')
        $out = [IO.File]::Open($archive,'CreateNew','Write','None')
        try {
            $buf = New-Object byte[] 1048576
            while ($size -gt 0) {
                $n = $infile.Read($buf,0,[int][Math]::Min([long]$buf.Length,$size))
                if (!$n) { throw 'Truncated package.' }
                $out.Write($buf,0,$n)
                $size -= $n
            }
        } finally { $out.Dispose() }
    } finally { $infile.Dispose() }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -cne $env:KITSUNE_PAYLOAD_SHA256) {
        throw 'Package hash mismatch. Nothing was installed.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        if ($zip.Entries.Count -ne $files.Count) { throw 'Invalid package contents.' }
        foreach ($name in $files) {
            $entry = $zip.GetEntry($name)
            if (!$entry -or !$entry.Length) { throw 'Package entry missing.' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $stage $name))
        }
    } finally { $zip.Dispose() }
    Remove-Item -LiteralPath $archive
    $private = Join-Path $stage 'private'
    $null = New-Item -ItemType Directory -Path $private
    & "$env:SystemRoot\System32\icacls.exe" $private /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot restrict the service directory.' }
    [IO.Directory]::Move($stage,$root)
    $owned = $root
    $exe = Join-Path $root 'kitsune.exe'
    $null = New-Service -Name KitsuneTunnel -BinaryPathName ('"'+$exe+'" --service') -StartupType Manual -DisplayName 'KITSUNE Tunnel'
    $registered = $true
    if (Test-Path -LiteralPath $shortcut) { throw 'Shortcut already exists.' }
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
    $link.TargetPath = $exe
    $link.WorkingDirectory = $root
    $link.Save()
    $shortcutCreated = $true
    $bytes = [IO.File]::ReadAllBytes($shortcut)
    $bytes[21] = $bytes[21] -bor 32
    [IO.File]::WriteAllBytes($shortcut,$bytes)
    Write-Host 'KITSUNE installed. The service is stopped.'
} catch {
    $failure = $_
    if ($shortcutCreated) { Remove-Item -LiteralPath $shortcut -ErrorAction SilentlyContinue }
    if ($registered) {
        if ((Get-Service -Name KitsuneTunnel).Status -ne 'Stopped') { throw $failure }
        & "$env:SystemRoot\System32\sc.exe" delete KitsuneTunnel | Out-Null
        if ($LASTEXITCODE) { throw $failure }
    }
    if ($owned -and ($owned -eq $stage -or $owned -eq $root)) {
        foreach ($file in ($files + 'package.zip')) {
            [IO.File]::Delete((Join-Path $owned $file))
        }
        $private = Join-Path $owned 'private'
        if ([IO.Directory]::Exists($private)) { [IO.Directory]::Delete($private,$false) }
        [IO.Directory]::Delete($owned,$false)
    }
    throw $failure
}
