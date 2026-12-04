# Start the app + tunnel automatically when you log in to Windows.
# Run once in PowerShell:   .\install_autostart.ps1      (if "Access denied": open PowerShell as Administrator)
$ErrorActionPreference = "Stop"
$dir = $PSScriptRoot
$name = "TowerDumpAnalyzer"
$arg = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$dir\run_public.ps1`" -Log"
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings `
    -Description "Starts Tower Dump Analyzer with a public tunnel at logon" -Force | Out-Null
Write-Host "Auto-start installed. The app will start (hidden) the next time you log in." -ForegroundColor Green
Write-Host "Current public address is saved in:  $dir\public_address.txt"
Write-Host "Log file:  $dir\logs\run_public.log"
Write-Host "Start it now without rebooting:  Start-ScheduledTask -TaskName $name"
Write-Host "Remove auto-start later:  .\uninstall_autostart.ps1"
