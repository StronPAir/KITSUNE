# Source-only checks. No executable, network or user profile is needed.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$files = @(Get-ChildItem -LiteralPath $PSScriptRoot -File -Filter '*.ps1')
foreach ($file in $files) {
    $errors=$null
    [void][Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$null,[ref]$errors)
    if ($errors) {throw "$($file.Name) $errors"}
}
$preview=Get-Content -Raw -Encoding utf8 src/preview.rs
$demo=Get-Content -Raw -Encoding utf8 src/demo.rs
$app=Get-Content -Raw -Encoding utf8 src/app.slint
$script=Get-Content -Raw -Encoding utf8 preview.ps1
$isolated = ($demo+$preview).Replace('engine::services::CHOICES','CHOICES')
if ($isolated -match '(desktop|service|store|engine|worker|startup|tray|native|reqwest|tokio)::|Command::new') {throw 'Inspect new demo or preview dependencies'}
if ($demo -match 'fs::|std::net::|on_drop_file|files::dialog') {throw 'Review demo input and output'}
$cases=[regex]::Match($preview,'(?s)let name = \[(.*?)\]\[k\]').Groups[1].Value
$names=[regex]::Matches($cases,'"([a-z]+)"') | ForEach-Object {$_.Groups[1].Value}
$expected=[regex]::Match($script,'\$expected = @\((.+)\)').Groups[1].Value.Replace("'","").Split(',')
if ($names.Count -ne 45 -or ($names -join ',') -cne ($expected -join ',') -or ($names | Sort-Object -Unique).Count -ne 45) {throw 'Shot manifest mismatch'}
$categories=[regex]::Matches($app,'if section==(\d+):') | ForEach-Object {[int]$_.Groups[1].Value}
if (($categories | Sort-Object) -join ',' -ne ((0..17) -join ',')) {throw 'Missing or duplicate section'}
$tests=0
foreach ($file in (Get-ChildItem -LiteralPath src -Recurse -Filter '*.rs')) {
    $tests+=@(Select-String -LiteralPath $file.FullName -Pattern '#\[test\]').Count
}
"Parsed $($files.Count) scripts. Matched $($names.Count*2) screenshots and $($categories.Count) settings sections. Found $tests Rust tests. No runtime tests performed."
