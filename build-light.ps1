[CmdletBinding()]
param([ValidateSet('build','test','test-build','xray','clippy','package')]$Mode='build',[switch]$Rebuild)
if ($Rebuild -and $Mode -ne 'package') { throw '-Rebuild is for packaging only.' }
if ($PSVersionTable.PSVersion.Major -lt 7 -or ![Environment]::Is64BitProcess) { throw 'Use a dedicated x64 PowerShell 7 process.' }
if ($MyInvocation.InvocationName -eq '.') { throw 'Do not dot-source build-light.ps1.' }
# Keep simultaneous invocations out of the same cache and memory budget.
$gate = [Threading.Mutex]::new($false,'Local\KITSUNE.Build')
try {
 try { $locked = $gate.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
 if (!$locked) { throw 'Another KITSUNE build is already active.' }
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:CARGO_TARGET_DIR=Join-Path $PSScriptRoot 'target\windows'
if ($Mode -in 'build','test','test-build','xray') { $env:CARGO_PROFILE_RELEASE_LTO='off' }
$env:CARGO_BUILD_JOBS='1'
$env:RAYON_NUM_THREADS='1'
$env:LLVM_PARALLEL_LINK_JOBS='1'
$env:CARGO_PROFILE_TEST_DEBUG='0'
$env:CARGO_INCREMENTAL='0'
$null=New-Item -ItemType Directory -Force -Path $env:CARGO_TARGET_DIR
$env:KITSUNE_TEST_XRAY=Join-Path $PSScriptRoot 'target\windows\runtime\xray.exe'
$self=Get-Process -Id $PID
$self.PriorityClass='Idle'
if ([Environment]::ProcessorCount -gt 1) { $self.ProcessorAffinity=2 }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class BuildBudget {
 [DllImport("kernel32.dll")] static extern IntPtr CreateJobObjectW(IntPtr p,IntPtr name);
 [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr h,int cls,IntPtr data,int size);
 [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr h,IntPtr p);
 [DllImport("kernel32.dll")] static extern bool GlobalMemoryStatusEx([In,Out] long[] data);
 [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr h,uint code);
 static IntPtr job;
 public static long Free(){
  long[] data=new long[8]; data[0]=64;
  return GlobalMemoryStatusEx(data)?data[2]/1048576:0;
 }
 public static void Limit(IntPtr p,long limit){
  if(IntPtr.Size!=8)throw new Exception("x64 required");
  job=CreateJobObjectW(IntPtr.Zero,IntPtr.Zero);
  IntPtr info=Marshal.AllocHGlobal(144);
  try{
   Marshal.Copy(new byte[144],0,info,144);
   Marshal.WriteInt32(info,16,0x2200);
   Marshal.WriteInt64(info,120,limit*1048576);
   if(!SetInformationJobObject(job,9,info,144)||!AssignProcessToJobObject(job,p))
    throw new Exception("Unable to enforce the build budget");
  }finally{Marshal.FreeHGlobal(info);}
 }
 public static void StopBuild(){TerminateJobObject(job,71);}
}
'@
$emergencyMiB=if ($Mode -eq 'build') { 600 } else { 1100 }
$startMiB=if ($Mode -eq 'build') { $emergencyMiB } else { 2000 }
$free=[BuildBudget]::Free()
if($free -lt $startMiB){Write-Output "Build deferred. Available RAM $free MiB";exit 72}
$limit=if ($Mode -eq 'build') { [long]3072 } else { [long]1700 }
Write-Output "Available $free MiB. Build limit $limit MiB. One CPU."
# Run only in a dedicated PowerShell process. Descendants inherit its job.
[BuildBudget]::Limit($self.Handle,$limit)
$a=switch($Mode){
 'package' {
   $env:KITSUNE_PACKAGE_BUDGET='1'
   $opts='-NoLogo -NoProfile -NonInteractive -File .\package.ps1'
   if($Rebuild){$opts+=' -Rebuild'}
   $opts
 }
 'build' {'build --release --locked --offline -j 1'}
 'test-build' {'test --no-run --release --locked --offline -j 1'}
 'test' {'test --release --locked --offline -j 1 -- --test-threads=1'}
 'xray' {'test --release --locked --offline -j 1 -- --ignored --test-threads=1'}
 'clippy' {'clippy --release --locked --offline -j 1 --no-deps'}
}
$file=Join-Path $env:CARGO_TARGET_DIR "$Mode.log"
$program = if ($Mode -eq 'package') { Join-Path $PSHOME 'pwsh.exe' } else { 'cargo.exe' }
if ([BuildBudget]::Free() -lt $startMiB) { Write-Output 'Build deferred. Available RAM fell during preflight.';exit 72 }
$child=Start-Process -FilePath $program -ArgumentList $a -RedirectStandardError $file -RedirectStandardOutput "$file.out" -WindowStyle Hidden -PassThru
while(!$child.WaitForExit(250)){
 $remainingMiB=[BuildBudget]::Free()
 if($remainingMiB -lt $emergencyMiB){
  try {
   "$(Get-Date -Format s) $Mode stopped. Available $remainingMiB MiB, minimum $emergencyMiB MiB." | Set-Content "$file.limit"
  } finally { [BuildBudget]::StopBuild() }
 }
}
Get-Content $file -Tail 10
$result=$child.ExitCode
} finally {
 if ($locked) { $gate.ReleaseMutex() }
 $gate.Dispose()
}
exit $result
