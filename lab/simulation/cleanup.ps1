# Operation Night Shift - remove the simulated intrusion
# Run this ONLY after collect_evidence.ps1 has preserved the evidence.
# It removes what the payload left (task, svc_backup, C:\ProgramData\WinUpdCache). It does not remove
# the lab baseline (it.contractor, the fake finance files) or the logging settings.
# For a full reset, revert the VM to the "pre-attack" or "clean-os" snapshot instead.
# Run from an elevated PowerShell.

$ErrorActionPreference = 'Continue'
schtasks /delete /tn 'WindowsUpdateCacheSync' /f
if (Get-LocalUser -Name 'svc_backup' -ErrorAction SilentlyContinue) { Remove-LocalUser -Name 'svc_backup' }
Remove-Item -Path 'C:\ProgramData\WinUpdCache' -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'Simulated persistence and staged data removed.' -ForegroundColor Green
