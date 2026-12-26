[CmdletBinding()]
param([switch]$Still,[switch]$Measure,[switch]$Record)
$ErrorActionPreference='Stop'
if ($Record -and ($Still -or $Measure)) { throw 'Use -Record separately.' }
Set-Location -LiteralPath $PSScriptRoot
$exe=Join-Path $PSScriptRoot 'target\windows\release\kitsune.exe'
$dir=Join-Path $PSScriptRoot 'target\k04\preview'
$dest=Join-Path $PSScriptRoot 'target\windows\screenshots'
$null=New-Item -ItemType Directory -Force $dir,$dest
function Start-KitsunePreview([string]$Mode){
 $argsList=@('--preview')
 if($Mode){$argsList+=$Mode}
 $proc=Start-Process -FilePath $exe -WorkingDirectory $PSScriptRoot -ArgumentList $argsList -PassThru -WindowStyle Hidden
 $watch=[Diagnostics.Stopwatch]::StartNew()
 $samples=while(!$proc.HasExited){
   if ($watch.Elapsed.TotalMinutes -gt 3) { throw 'Preview timeout. Check the preview process before retrying.' }
   $proc.Refresh()
   try {
    if(!$proc.HasExited){
     [pscustomobject]@{sec=$watch.Elapsed.TotalSeconds;ws=$proc.WorkingSet64/1MB;private=$proc.PrivateMemorySize64/1MB;cpu=$proc.TotalProcessorTime.TotalSeconds}
    }
   } catch { if (!$proc.HasExited) { throw } }
   $null = $proc.WaitForExit(250)
 }
 if($proc.ExitCode -ne 0){throw "Preview $Mode failed ($($proc.ExitCode))"}
 $samples | ConvertTo-Json | Set-Content "$dir/measure-$Mode.json"
 if ($Mode -eq 'bench') {
   # Exclude startup, the expected visibility change and shutdown.
   $summary=foreach($phase in @('open','hidden')){
     $lo=if($phase -eq 'open'){2}else{10}
     $group=@($samples | Where-Object { $_.sec -ge $lo -and $_.sec -lt ($lo+5) })
     if ($group.Count -lt 2) {throw 'Insufficient benchmark samples.'}
     $elapsed=$group[-1].sec-$group[0].sec
     $cpu=$group[-1].cpu-$group[0].cpu
     [pscustomobject]@{
       phase=$phase
       samples=$group.Count
       seconds=[Math]::Round($elapsed,3)
       avgWorkingSetMiB=[Math]::Round(($group | Measure-Object ws -Average).Average,2)
       maxWorkingSetMiB=[Math]::Round(($group | Measure-Object ws -Maximum).Maximum,2)
       avgPrivateMiB=[Math]::Round(($group | Measure-Object private -Average).Average,2)
       cpuPercent=[Math]::Round(100*$cpu/$elapsed/[Environment]::ProcessorCount,3)
     }
   }
   $summary | ConvertTo-Json | Set-Content -LiteralPath "$dir/summary-bench.json"
   $summary
 }
}
if($Measure){
 $started=[DateTime]::UtcNow
 Start-KitsunePreview 'bench'
 if ((Get-Item -LiteralPath "$dir/ready-ms.txt").LastWriteTimeUtc -lt $started) {throw 'No new startup sample.'}
 return
}
$started=[DateTime]::UtcNow
Start-KitsunePreview ''
$shots=@(Get-ChildItem -LiteralPath $dir -File -Filter *.png | Where-Object {
 $_.LastWriteTimeUtc -ge $started -and $_.Length -gt 0 -and $_.Name -match '^(ru|en)-[a-z]+\.png$'
})
$expected = @('home','online','servers','subscriptions','routing','stats','activity','general','tunnel','apps','updates','appearance','motion','data','proxy','grouped','error','narrow','light','compact','retry','download','recovered','checking','connection','dns','routesources','feed','security','keys','alerts','performance','about','midnight','sakura','crimson','neon','cyber','arctic','emerald','amoled','system','collapsed','longname','services')
foreach ($language in @('ru','en')) {
 foreach ($page in $expected) {
  if ("$language-$page.png" -notin $shots.Name) { throw "Missing $language $page screenshot" }
 }
}
if($shots.Count -ne (2*$expected.Count)){throw 'Unexpected screenshot set'}
$shots | Copy-Item -Destination $dest -Force
if(!$Record){return}
$null=Get-Command ffmpeg.exe -CommandType Application
$started=[DateTime]::UtcNow
Start-KitsunePreview 'record'
$raw=Get-Item -LiteralPath "$dir/reel.rgba"
$dimensions=Get-Item -LiteralPath "$dir/reel.size"
$size=(Get-Content -LiteralPath $dimensions.FullName -Raw).Trim()
if ($raw.LastWriteTimeUtc -lt $started -or $dimensions.LastWriteTimeUtc -lt $started -or
    $size -notmatch '^([1-9][0-9]{0,4})x([1-9][0-9]{0,4})$' -or
    $raw.Length -ne ([long]$Matches[1] * [long]$Matches[2] * 4 * 196)) { throw 'Invalid video frame data.' }
ffmpeg.exe -v error -y -threads 1 -f rawvideo -pix_fmt rgba -s $size -framerate 25 -i "$dir/reel.rgba" -c:v libx264 -threads 1 -preset veryfast -crf 18 -vf "pad=ceil(iw/2)*2:ceil(ih/2)*2" -pix_fmt yuv420p -movflags +faststart "$dest/KITSUNE.mp4"
if($LASTEXITCODE){throw 'Video encoding failed'}
$timing=Get-Item -LiteralPath "$dir/reel-us.txt"
$times=@(Get-Content -LiteralPath $timing.FullName)
if ($timing.LastWriteTimeUtc -lt $started -or $times.Count -ne 196) {throw 'Missing frame timestamps.'}
$gaps=for ($i=1; $i -lt $times.Count; $i++) {
    $gap=([long]$times[$i] - [long]$times[$i-1])/1000.0
    if ($gap -le 0) {throw 'Invalid frame interval.'}
    $gap
}
$ordered=@($gaps | Sort-Object)
[pscustomobject]@{
    mode='preview record with snapshot and disk I/O'
    frames=$times.Count
    timerMs=40
    playbackFps=25
    captureFps=[Math]::Round(1000000.0*$gaps.Count/([long]$times[-1]-[long]$times[0]),2)
    medianMs=$ordered[97]
    p95Ms=$ordered[[Math]::Ceiling($gaps.Count*0.95)-1]
    maxMs=$ordered[-1]
    over80ms=@($gaps | Where-Object {$_ -gt 80}).Count
} | ConvertTo-Json | Set-Content -LiteralPath "$dest/capture.json"
Remove-Item -LiteralPath "$dir/reel.rgba"
