# Operation Night Shift - enable host telemetry on FIN-WS01
# Run ONCE from an elevated (Administrator) PowerShell:
#   Set-ExecutionPolicy -Scope Process Bypass -Force
#   .\enable_logging.ps1
# If Sysmon64.exe is in this folder, Sysmon is installed (or its config updated) too.

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Set-RegValue {
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord')
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Please run this from an elevated (Administrator) PowerShell.' -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------------------
Write-Host '[1/5] Advanced audit policy' -ForegroundColor Cyan
# Make subcategory settings win over legacy category settings
Set-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -Value 1

# Subcategory GUIDs are used so this works on any Windows display language
$subcategories = [ordered]@{
    'Logon'                      = '{0CCE9215-69AE-11D9-BED3-505054503030}'  # 4624/4625
    'Logoff'                     = '{0CCE9216-69AE-11D9-BED3-505054503030}'  # 4634/4647
    'Special Logon'              = '{0CCE921B-69AE-11D9-BED3-505054503030}'  # 4672
    'Process Creation'           = '{0CCE922B-69AE-11D9-BED3-505054503030}'  # 4688
    'User Account Management'    = '{0CCE9235-69AE-11D9-BED3-505054503030}'  # 4720/4722/4724/4738
    'Security Group Management'  = '{0CCE9237-69AE-11D9-BED3-505054503030}'  # 4732
    'Other Object Access Events' = '{0CCE9227-69AE-11D9-BED3-505054503030}'  # 4698/4699/4702
}
foreach ($name in $subcategories.Keys) {
    $guid = $subcategories[$name]
    auditpol /set "/subcategory:$guid" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host "  ! failed: $name" -ForegroundColor Yellow } else { Write-Host "  + $name" }
}

# ---------------------------------------------------------------------------
Write-Host '[2/5] Include the command line in Security 4688' -ForegroundColor Cyan
Set-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1

# ---------------------------------------------------------------------------
Write-Host '[3/5] PowerShell logging (Script Block 4104, Module 4103, Transcription)' -ForegroundColor Cyan
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
Set-RegValue -Path "$ps\ScriptBlockLogging" -Name 'EnableScriptBlockLogging' -Value 1
Set-RegValue -Path "$ps\ModuleLogging"      -Name 'EnableModuleLogging'      -Value 1
Set-RegValue -Path "$ps\ModuleLogging\ModuleNames" -Name '*' -Value '*' -Type 'String'
New-Item -ItemType Directory -Path 'C:\PSTranscripts' -Force | Out-Null
Set-RegValue -Path "$ps\Transcription" -Name 'EnableTranscripting'    -Value 1
Set-RegValue -Path "$ps\Transcription" -Name 'EnableInvocationHeader' -Value 1
Set-RegValue -Path "$ps\Transcription" -Name 'OutputDirectory'        -Value 'C:\PSTranscripts' -Type 'String'

# ---------------------------------------------------------------------------
Write-Host '[4/5] Event log sizes and Task Scheduler Operational log' -ForegroundColor Cyan
wevtutil sl Security /ms:536870912
wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true /ms:67108864

# ---------------------------------------------------------------------------
Write-Host '[5/5] Sysmon' -ForegroundColor Cyan
$sysmonExe = Join-Path $here 'Sysmon64.exe'
$sysmonCfg = Join-Path $here 'sysmon-fc405.xml'
if (Test-Path $sysmonExe) {
    if (Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue) {
        & $sysmonExe -c $sysmonCfg
    } else {
        & $sysmonExe -accepteula -i $sysmonCfg
    }
    Start-Sleep -Seconds 3
    wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456
} else {
    Write-Host '  Sysmon64.exe not found next to this script - copy it here and run the script again.' -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
Write-Host ''
Write-Host 'Current audit settings:' -ForegroundColor Green
auditpol /get "/subcategory:$($subcategories.Values -join ',')"
Write-Host ''
Write-Host 'Done. Restart the VM once so every setting is applied.' -ForegroundColor Green
