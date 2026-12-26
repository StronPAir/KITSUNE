# Called after the release directory, ZIP and installer pass static verification.
[CmdletBinding()]
param([switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$version = & "$PSScriptRoot\release-version.ps1"
$workspace = Join-Path $PSScriptRoot 'target\windows\packages'
$folder = "KITSUNE-$version"
$exe = Get-Item -LiteralPath (Join-Path $workspace "$folder\kitsune.exe")
$digest = (Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash
$checks = Get-Content -LiteralPath (Join-Path $workspace "SHA256SUMS-$version.txt")
if ("$digest  $folder/kitsune.exe" -cnotin $checks) { throw 'Release EXE does not match the published digest.' }

# The first lines must stay ASCII. cmd.exe switches to UTF-8 before any Russian text.
$header = @'
@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0__FOLDER__" || exit /b 1
if not exist ".\kitsune.exe" exit /b 1
'@
$normal = @'
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; if (Get-Process | Where-Object { $_.ProcessName -match '^(kitsune|xray|incy)' }) { exit 10 }; exit 0"
if not "%errorlevel%"=="0" (
    echo Возможно, уже работает KITSUNE, Xray или INCY, либо проверка недоступна.
    echo Запуск отменён. Текущее подключение оставлено без изменений.
    echo Для просмотра интерфейса используйте «ПОСМОТРЕТЬ ДИЗАЙН.cmd».
    pause
    exit /b 1
)
start "" ".\kitsune.exe"
'@
$demo = 'start "" ".\kitsune.exe" --demo'
$info = @"
KITSUNE $version
Файл программы — $($exe.FullName)
Дата сборки EXE — $($exe.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss zzz'))
SHA-256 — $digest

Безопасная демонстрация — $workspace\ПОСМОТРЕТЬ ДИЗАЙН.cmd
Обычный запуск — $workspace\ЗАПУСТИТЬ KITSUNE $version.cmd
При работающем VPN используйте только демонстрацию.

Файлы программы, Portable ZIP, содержимое установщика и суммы SHA-256 сверены.
Проверка состава пакета не подтверждает работу туннеля или установщика.
"@
$outputs = [ordered]@{
    "ЗАПУСТИТЬ KITSUNE $version.cmd" = "$header`n$normal"
    'ПОСМОТРЕТЬ ДИЗАЙН.cmd' = "$header`n$demo"
    'ГДЕ EXE.txt' = $info
}
foreach ($name in $outputs.Keys) {
    $path = Join-Path $workspace $name
    $content = ($outputs[$name].Replace('__FOLDER__',$folder) + "`n") -replace '\r?\n',"`r`n"
    if (!$VerifyOnly) {
        $tmp = Join-Path $workspace ([IO.Path]::GetRandomFileName())
        [IO.File]::WriteAllText($tmp,$content,[Text.UTF8Encoding]::new($false))
        [IO.File]::Move($tmp,$path,$true)
    }
    if ([IO.File]::ReadAllText($path) -cne $content) { throw "Incorrect launcher or release details in $path" }
}
Write-Output "Verified launchers for $($exe.FullName)"

