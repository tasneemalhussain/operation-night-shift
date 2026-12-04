# Operation Night Shift - preserve evidence after the simulation
# Run as your ANALYST account from an elevated PowerShell, AFTER Splunk has ingested the events
# and BEFORE any clean-up:
#   Set-ExecutionPolicy -Scope Process Bypass -Force
#   .\collect_evidence.ps1
# Output: .\Evidence_<UTC timestamp>Z\  (raw_logs, artifacts, host_state, SHA256_manifest.csv)

$ErrorActionPreference = 'Continue'
$here  = Split-Path -Parent $MyInvocation.MyCommand.Path
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
$out   = Join-Path $here ("Evidence_{0}Z" -f $stamp)
$logs  = Join-Path $out 'raw_logs'
$art   = Join-Path $out 'artifacts'
$state = Join-Path $out 'host_state'
New-Item -ItemType Directory -Path $logs, $art, $state -Force | Out-Null

# --- 1. Raw event logs (EVTX) -------------------------------------------------------------
Write-Host '[1/4] Exporting event logs (EVTX)' -ForegroundColor Cyan
$channels = [ordered]@{
    'Security'                                    = 'Security.evtx'
    'Microsoft-Windows-Sysmon/Operational'        = 'Sysmon-Operational.evtx'
    'Microsoft-Windows-PowerShell/Operational'    = 'PowerShell-Operational.evtx'
    'Windows PowerShell'                          = 'Windows-PowerShell.evtx'
    'Microsoft-Windows-TaskScheduler/Operational' = 'TaskScheduler-Operational.evtx'
    'System'                                      = 'System.evtx'
}
foreach ($c in $channels.Keys) {
    wevtutil epl "$c" (Join-Path $logs $channels[$c]) /ow:true
    Write-Host "  + $c"
}

# --- 2. Attacker artifacts (copied, originals left in place) -------------------------------
Write-Host '[2/4] Copying attacker artifacts' -ForegroundColor Cyan
if (Test-Path 'C:\ProgramData\WinUpdCache') {
    Copy-Item -Path 'C:\ProgramData\WinUpdCache\*' -Destination $art -Recurse -Force
}
schtasks /query /tn 'WindowsUpdateCacheSync' /xml | Out-File -FilePath (Join-Path $art 'WindowsUpdateCacheSync_task_query.xml') -Encoding utf8
if (Test-Path 'C:\Windows\System32\Tasks\WindowsUpdateCacheSync') {
    Copy-Item 'C:\Windows\System32\Tasks\WindowsUpdateCacheSync' (Join-Path $art 'WindowsUpdateCacheSync_taskfile.xml')
}
if (Test-Path 'C:\PSTranscripts') {
    Copy-Item 'C:\PSTranscripts' (Join-Path $art 'PSTranscripts') -Recurse -Force
}

# --- 3. Host state and logging configuration ------------------------------------------------
Write-Host '[3/4] Recording host state and logging configuration' -ForegroundColor Cyan
Get-LocalUser | Select-Object Name, Enabled, SID, Description, PasswordLastSet, LastLogon |
    Export-Csv (Join-Path $state 'local_users.csv') -NoTypeInformation
try {
    Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name, SID, PrincipalSource |
        Export-Csv (Join-Path $state 'local_administrators.csv') -NoTypeInformation
} catch { "Get-LocalGroupMember failed: $_" | Out-File (Join-Path $state 'local_administrators_error.txt') }
Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' } | Select-Object TaskName, State, Author, @{n='Action';e={($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '}} |
    Export-Csv (Join-Path $state 'root_scheduled_tasks.csv') -NoTypeInformation
auditpol /get /category:* | Out-File (Join-Path $state 'auditpol.txt') -Encoding utf8
Sysmon64.exe -c 2>&1 | Out-File (Join-Path $state 'sysmon_active_config.txt') -Encoding utf8
reg export 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell' (Join-Path $state 'powershell_logging_policy.reg') /y | Out-Null
reg export 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' (Join-Path $state 'cmdline_4688_policy.reg') /y | Out-Null
Get-ComputerInfo -Property CsName, WindowsProductName, OsVersion, OsBuildNumber, TimeZone -ErrorAction SilentlyContinue |
    Format-List | Out-File (Join-Path $state 'system_info.txt') -Encoding utf8

# --- 4. SHA256 manifest (chain of custody) --------------------------------------------------
Write-Host '[4/4] Hashing everything collected' -ForegroundColor Cyan
$files = @(Get-ChildItem -Path $out -Recurse -File)   # list first, so the manifest never hashes itself
$files |
    Get-FileHash -Algorithm SHA256 |
    Select-Object @{n='File';e={$_.Path.Substring($out.Length + 1)}}, Hash, @{n='CollectedUTC';e={$stamp}} |
    Export-Csv (Join-Path $out 'SHA256_manifest.csv') -NoTypeInformation

Write-Host ''
Write-Host "Evidence saved to: $out" -ForegroundColor Green
Write-Host 'Copy this folder off the VM before you revert any snapshot. Keep SHA256_manifest.csv with it.'
