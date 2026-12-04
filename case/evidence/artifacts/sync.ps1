Add-Content -Path 'C:\ProgramData\WinUpdCache\hb.log' -Value ((Get-Date).ToUniversalTime().ToString('o') + ' cache sync')
