# Operation Night Shift - emulation launcher (the simulation harness)
# Run while signed in as it.contractor, from an ELEVATED PowerShell (Run as administrator):
#   cd <repo>\lab\simulation
#   Set-ExecutionPolicy -Scope Process Bypass -Force
#   .\launch.ps1
# It encodes payload.ps1 to Base64 (UTF-16LE), starts it with -EncodedCommand, waits,
# then checks that every phase left its artifact. Takes about 2 minutes.
# In the investigation, this launcher's own 4104 event is the "harness" - exclude it from the attacker timeline.

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an elevated (Administrator) PowerShell window.' -ForegroundColor Red; exit 1 }

$payload = Get-Content -Path (Join-Path $here 'payload.ps1') |
    Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() -ne '' } |
    Out-String
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))

$start = (Get-Date).ToUniversalTime()
Write-Host ("Attack window START (UTC): {0:yyyy-MM-dd HH:mm:ss}" -f $start) -ForegroundColor Cyan
Write-Host ("Running as: {0}" -f [Security.Principal.WindowsIdentity]::GetCurrent().Name)
Write-Host 'Payload running hidden - please wait about 2 minutes...'

Start-Process -FilePath 'powershell.exe' `
    -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $enc" `
    -Wait

$end = (Get-Date).ToUniversalTime()
Write-Host ("Attack window END   (UTC): {0:yyyy-MM-dd HH:mm:ss}" -f $end) -ForegroundColor Cyan

# --- Did every phase leave its artifact? ------------------------------------------------
$isAdminMember = $false
try {
    $isAdminMember = [bool](Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.Name -like '*\svc_backup' })
} catch { }

$checks = [ordered]@{
    'Phase 2  diag.txt (discovery output)' = Test-Path 'C:\ProgramData\WinUpdCache\diag.txt'
    'Phase 3  svc_backup account exists'   = [bool](Get-LocalUser -Name 'svc_backup' -ErrorAction SilentlyContinue)
    'Phase 3  svc_backup is an admin'      = $isAdminMember
    'Phase 4  WindowsUpdateCacheSync task' = [bool](Get-ScheduledTask -TaskName 'WindowsUpdateCacheSync' -ErrorAction SilentlyContinue)
    'Phase 4  hb.log (task actually ran)'  = Test-Path 'C:\ProgramData\WinUpdCache\hb.log'
    'Phase 5  wuc_cache.zip (staged data)' = Test-Path 'C:\ProgramData\WinUpdCache\wuc_cache.zip'
    'Phase 5  stage folder deleted'        = -not (Test-Path 'C:\ProgramData\WinUpdCache\stage')
}
foreach ($k in $checks.Keys) {
    if ($checks[$k]) { Write-Host "  PASS  $k" -ForegroundColor Green }
    else             { Write-Host "  FAIL  $k" -ForegroundColor Red }
}

$note = Join-Path $here 'attack_window.txt'
@(
    "START_UTC=$($start.ToString('yyyy-MM-dd HH:mm:ss'))"
    "END_UTC=$($end.ToString('yyyy-MM-dd HH:mm:ss'))"
    "OPERATOR=$([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
    "HOST=$env:COMPUTERNAME"
) | Out-File -FilePath $note -Encoding utf8
Write-Host "Saved the attack window to $note - use it for the Splunk time range." -ForegroundColor Cyan
