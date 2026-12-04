# Starts the app + public tunnel. Use -Log to write output to logs\run_public.log (used by auto-start).
param([switch]$Log, [string]$Mode = "")
Set-Location -LiteralPath $PSScriptRoot
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
$py = $null
foreach ($d in @("venv", ".venv")) {
    $c = Join-Path $PSScriptRoot "$d\Scripts\python.exe"
    if (Test-Path $c) { $py = $c; break }
}
if (-not $py) { $py = "python" }
$argsList = @("$PSScriptRoot\run_public.py")
if ($Mode) { $argsList += @("--mode", $Mode) }
if ($Log) {
    New-Item -ItemType Directory -Force -Path "$PSScriptRoot\logs" | Out-Null
    & $py @argsList *>> "$PSScriptRoot\logs\run_public.log"
} else {
    & $py @argsList
}
