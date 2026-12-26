# Embedded in the client. Never runs at startup. No customer data or URLs enter the script.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$channel = '__CHANNEL__'
if ($channel -notin @('check','xray','geo')) { throw 'Unknown channel.' }
$root = (Get-Location).ProviderPath
$pending = Join-Path $root 'update.pending'
$repos = @{ xray = 'XTLS/Xray-core'; geo = 'Loyalsoldier/v2ray-rules-dat' }
$components = @{ xray = @('xray.exe'); geo = @('geoip.dat','geosite.dat') }

function Get-KitsuneRelease([string]$ChannelName) {
    $repo = $repos[$ChannelName]
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -UserAgent 'KITSUNE/0.6' -TimeoutSec 20
    if ($release.tag_name -notmatch '^[A-Za-z0-9._-]{1,64}$' -or $release.draft -or $release.prerelease) {
        throw 'Invalid release.'
    }
    return $release
}

function Get-KitsuneDigest([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Sync-KitsuneFile([string]$Path) {
    $stream = [IO.File]::Open($Path,'Open','Write','None')
    try { $stream.Flush($true) } finally { $stream.Dispose() }
}

function Save-KitsuneAsset([string]$Url,[string]$Path,[long]$Length,[long]$Offset,[long]$Total) {
    $request = [Net.HttpWebRequest]::Create($Url)
    $request.UserAgent = 'KITSUNE/0.6'
    $request.Timeout = 30000
    $request.ReadWriteTimeout = 15000
    $request.MaximumAutomaticRedirections = 5
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $response = $request.GetResponse()
    try {
        if ($response.ResponseUri.Scheme -ne 'https' -or [int]$response.StatusCode -ne 200) { throw 'Download failed.' }
        $inputStream = $response.GetResponseStream()
        $outputStream = [IO.File]::Open($Path,'CreateNew','Write','None')
        try {
            $buffer = New-Object byte[] 65536
            [long]$received = 0
            $last = -1
            while (($n = $inputStream.Read($buffer,0,$buffer.Length)) -gt 0) {
                $received += $n
                if ($received -gt $Length -or $clock.Elapsed.TotalSeconds -gt 120) { throw 'Download limit.' }
                $outputStream.Write($buffer,0,$n)
                $percent = [int][Math]::Floor(100.0 * ($Offset + $received) / $Total)
                if ($percent -gt $last) {
                    [Console]::Out.WriteLine("K04-DOWNLOAD $percent")
                    $last = $percent
                }
            }
            if ($received -ne $Length) { throw 'Truncated download.' }
        } finally { $outputStream.Dispose() }
    } finally { $response.Dispose() }
}

function Get-KitsuneAsset($Release,[string]$FileName) {
    $asset = @($Release.assets | Where-Object { $_.name -ceq $FileName })
    if ($asset.Count -ne 1 -or $asset[0].digest -notmatch '^sha256:[0-9A-Fa-f]{64}$' -or
        $asset[0].size -le 0 -or $asset[0].size -gt 150MB) { throw 'Missing digest or invalid asset.' }
    return $asset[0]
}

if ($channel -eq 'check') {
    if ((Test-Path -LiteralPath $pending) -or (Test-Path -LiteralPath (Join-Path $root 'update.lock'))) {
        throw 'Update in progress or recovery required.'
    }
    $latestXray = Get-KitsuneRelease 'xray'
    $latestGeo = Get-KitsuneRelease 'geo'
    $version = (& (Join-Path $root 'xray.exe') version | Out-String)
    if ($LASTEXITCODE -or $version -notmatch '^Xray\s+([0-9A-Za-z._-]{1,40})') { throw 'Unknown Xray version.' }
    $installedXray = $Matches[1]
    $ip = Get-KitsuneDigest (Join-Path $root 'geoip.dat')
    $site = Get-KitsuneDigest (Join-Path $root 'geosite.dat')
    $installedGeo = $ip.Substring(0,8) + '/' + $site.Substring(0,8)
    if ((Get-KitsuneAsset $latestGeo 'geoip.dat').digest -eq "sha256:$ip" -and
        (Get-KitsuneAsset $latestGeo 'geosite.dat').digest -eq "sha256:$site") {
        $installedGeo = $latestGeo.tag_name
    }
    Write-Output ('Xray {0} -> {1} | Geo {2} -> {3}' -f $installedXray,$latestXray.tag_name,$installedGeo,$latestGeo.tag_name)
    return
}

function Assert-KitsuneOffline {
    if (Get-Process -Name xray -ErrorAction SilentlyContinue) { throw 'An Xray process is running.' }
    $service = Get-Service -Name KitsuneTunnel -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') { throw 'The tunnel service is running.' }
}

function Test-KitsuneCandidate([string]$Folder) {
    # Use the candidate's own assets, without a profile or any network listeners.
    $config = '{"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"direct"},{"type":"field","domain":["geosite:cn"],"outboundTag":"direct"}]}}'
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $Folder 'xray.exe'
    $start.WorkingDirectory = $Folder
    $start.Arguments = 'run -test -c stdin:'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.EnvironmentVariables['XRAY_LOCATION_ASSET'] = $Folder
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $test = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $test.StandardOutput.ReadToEndAsync()
        $stderr = $test.StandardError.ReadToEndAsync()
        $test.StandardInput.WriteLine($config)
        $test.StandardInput.Close()
        if (!$test.WaitForExit(30000)) {
            # Only the staged -test child owned by this invocation.
            $test.Kill()
            $null = $test.WaitForExit(3000)
            throw 'Candidate check timed out.'
        }
        if ($test.ExitCode -ne 0) { throw 'Xray rejected the component set.' }
        $null = $stdout.GetAwaiter().GetResult()
        $null = $stderr.GetAwaiter().GetResult()
    } finally { $test.Dispose() }
}

function Restore-KitsuneComponents {
    if ((Get-Item -LiteralPath $pending).Length -gt 4096) { throw 'Invalid recovery record length.' }
    $record = [IO.File]::ReadAllText($pending) | ConvertFrom-Json
    if ($record.channel -isnot [string] -or $record.channel -notin @('xray','geo')) { throw 'Invalid recovery record.' }
    Assert-KitsuneOffline
    foreach ($name in $components[$record.channel]) {
        $backup = Join-Path $root "$name.bak"
        if ($record.old.$name -isnot [string] -or $record.old.$name -notmatch '^[0-9A-F]{64}$' -or
            (Get-KitsuneDigest $backup) -ne $record.old.$name) {
            throw 'Invalid recovery data.'
        }
    }
    foreach ($name in $components[$record.channel]) {
        $dest = Join-Path $root $name
        if ([IO.File]::Exists($dest) -and (Get-KitsuneDigest $dest) -eq $record.old.$name) { continue }
        $recovered = Join-Path $stage "recover-$name"
        [IO.File]::Copy("$dest.bak",$recovered)
        Sync-KitsuneFile $recovered
        Assert-KitsuneOffline
        if ([IO.File]::Exists($dest)) {
            [IO.File]::Replace($recovered,$dest,(Join-Path $stage "failed-$name"))
        } else {
            [IO.File]::Move($recovered,$dest)
        }
        if ((Get-KitsuneDigest $dest) -ne $record.old.$name) { throw 'Recovery verification failed.' }
    }
    [IO.File]::Delete($pending)
}

Assert-KitsuneOffline
$lockPath = Join-Path $root 'update.lock'
$lock = [IO.FileStream]::new($lockPath,'OpenOrCreate','ReadWrite','None',4096,'DeleteOnClose')
$stage = Join-Path $root ('update-' + [Guid]::NewGuid().ToString('N'))
$created = $false
try {
    $null = New-Item -ItemType Directory -Path $stage
    $created = $true
    if ([IO.File]::Exists($pending)) {
        Restore-KitsuneComponents
        throw 'Previous component versions restored. Request the update again.'
    }
    $release = Get-KitsuneRelease $channel
    $downloads = if ($channel -eq 'xray') { @('Xray-windows-64.zip') } else { $components.geo }
    [long]$total = 0
    [long]$offset = 0
    foreach ($name in $downloads) { $total += (Get-KitsuneAsset $release $name).size }
    foreach ($name in $downloads) {
        $asset = Get-KitsuneAsset $release $name
        $url = 'https://github.com/{0}/releases/download/{1}/{2}' -f $repos[$channel],$release.tag_name,$name
        if ($asset.browser_download_url -cne $url) { throw 'Unexpected release URL.' }
        $path = Join-Path $stage $name
        Save-KitsuneAsset $url $path $asset.size $offset $total
        $offset += $asset.size
        if ((Get-Item -LiteralPath $path).Length -ne $asset.size -or
            ('sha256:' + (Get-KitsuneDigest $path)) -ne $asset.digest) { throw 'Component digest mismatch.' }
    }
    if ($channel -eq 'xray') {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead((Join-Path $stage 'Xray-windows-64.zip'))
        try {
            $entry = $archive.GetEntry('xray.exe')
            if (!$entry -or $entry.Length -lt 1MB -or $entry.Length -gt 200MB) { throw 'Invalid Xray package.' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $stage 'xray.exe'))
        } finally { $archive.Dispose() }
        foreach ($name in $components.geo) { [IO.File]::Copy((Join-Path $root $name),(Join-Path $stage $name)) }
    } else {
        [IO.File]::Copy((Join-Path $root 'xray.exe'),(Join-Path $stage 'xray.exe'))
    }

    $expected = @{}
    foreach ($name in $components[$channel]) { $expected[$name] = Get-KitsuneDigest (Join-Path $stage $name) }
    Test-KitsuneCandidate $stage
    Assert-KitsuneOffline
    $old = @{}
    foreach ($name in $components[$channel]) {
        $path = Join-Path $root $name
        $old[$name] = Get-KitsuneDigest $path
        $backup = Join-Path $stage "backup-$name"
        [IO.File]::Copy($path,$backup)
        Sync-KitsuneFile $backup
        if ((Get-KitsuneDigest $backup) -ne $old[$name]) { throw 'Backup verification failed.' }
        if ([IO.File]::Exists("$path.bak")) {
            [IO.File]::Replace($backup,"$path.bak",(Join-Path $stage "previous-$name"))
        } else {
            [IO.File]::Move($backup,"$path.bak")
        }
        Sync-KitsuneFile (Join-Path $stage $name)
    }
    $record = Join-Path $stage 'journal'
    $data = @{ channel=$channel; old=$old } | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($record,$data)
    Sync-KitsuneFile $record
    [IO.File]::Move($record,$pending)
    try {
        foreach ($name in $components[$channel]) {
            Assert-KitsuneOffline
            $dest = Join-Path $root $name
            [IO.File]::Replace((Join-Path $stage $name),$dest,(Join-Path $stage "old-$name"))
        }
        foreach ($name in $components[$channel]) {
            if ((Get-KitsuneDigest (Join-Path $root $name)) -ne $expected[$name]) { throw 'Installed file mismatch.' }
        }
        [IO.File]::Delete($pending)
    } catch {
        Restore-KitsuneComponents
        throw
    }
} finally {
    try {
    if ($created -and [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)) -eq $root) {
        foreach ($item in (Get-ChildItem -LiteralPath $stage -File)) {
            Remove-Item -LiteralPath $item.FullName -ErrorAction SilentlyContinue
        }
        if (!(Get-ChildItem -LiteralPath $stage -Force)) { [IO.Directory]::Delete($stage,$false) }
    }
    } finally { $lock.Dispose() }
}
