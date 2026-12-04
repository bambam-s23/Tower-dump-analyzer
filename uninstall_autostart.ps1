# Remove the Windows auto-start task created by install_autostart.ps1
$name = "TowerDumpAnalyzer"
Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "Auto-start removed." -ForegroundColor Green
