# Start (or resume) a live cloud run in two windows: the scenario and the connector.
#
#   powershell -ExecutionPolicy Bypass -File cloud\run.ps1                 # start day1
#   powershell -ExecutionPolicy Bypass -File cloud\run.ps1 -Resume         # continue after a pause
#
# With the employee computers (hosts/DESIGN.md): first normal work only, then the test
#   powershell -ExecutionPolicy Bypass -File cloud\run.ps1 -Computers -Run long-base -Hours 24 -LeakShare 0 -Seed 7
#   powershell -ExecutionPolicy Bypass -File cloud\run.ps1 -Computers -Run long-eval -Hours 24
#
# Start it from your own PowerShell window: the run then does not depend on any other app.
# The PC stays awake while the scenario window is open (closing a laptop's lid can still
# put it to sleep). -Resume needs the same -Run and -Computers as the start.
#
# Pause: press Ctrl+C in BOTH windows (scenario first). Restarting the PC is fine too:
# open Docker Desktop, wait for "Engine running", then run the -Resume command.
param(
    [string]$Run = 'day1',
    [int]$Episodes = 320,
    [double]$Hours = 24,
    [double]$LeakShare = 0.25,
    [int]$Seed = 42,
    [switch]$Computers,   # employees work on their own computers (scenario_hosts.py)
    [switch]$Resume,
    [switch]$Check        # only check Docker and Nextcloud, start nothing
)
# Docker prints normal status lines on stderr, which Windows PowerShell 5.1 turns into
# errors under 'Stop'; exit codes are checked by hand instead.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root '.venv\Scripts\python.exe'
$docker = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'

function Fail($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }

$hostsFile = if ($Computers) { "-f `"$root\cloud\docker-compose.hosts.yml`"" } else { '' }
$script = if ($Computers) { 'scenario_hosts.py' } else { 'scenario.py' }

# Docker and Nextcloud must be up before anything starts
cmd /c "`"$docker`" info >nul 2>&1"
if ($LASTEXITCODE -ne 0) { Fail 'Docker is not running: open Docker Desktop, wait for "Engine running", then run this again.' }
cmd /c "`"$docker`" compose -f `"$root\cloud\docker-compose.yml`" $hostsFile --env-file `"$root\cloud\.env`" up -d >nul 2>&1"
if ($LASTEXITCODE -ne 0) { Fail 'Could not start the Nextcloud containers (docker compose up failed).' }
Write-Host 'Docker is running. Waiting for Nextcloud...'
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    try { if ((Invoke-WebRequest -UseBasicParsing http://localhost:8080/status.php -TimeoutSec 5).Content -match '"installed":true') { $ready = $true; break } } catch {}
    Start-Sleep 5
}
if (-not $ready) { Fail 'Nextcloud did not come up at http://localhost:8080 within 5 minutes.' }
Write-Host 'Nextcloud is up.'
if ($Check) { Write-Host 'Check only: everything is ready, nothing was started.'; exit 0 }

$resumeArg = if ($Resume) { '--resume' } else { '' }
$scenario = "Set-Location '$root'; `$host.UI.RawUI.WindowTitle = 'DLP run $Run - scenario'; & '$py' -W ignore cloud\$script --run $Run --episodes $Episodes --mode live --hours $Hours --leak-share $LeakShare --seed $Seed $resumeArg"
$connector = "Set-Location '$root'; `$host.UI.RawUI.WindowTitle = 'DLP run $Run - connector'; & '$py' -W ignore cloud\connector.py --run $Run --follow"
Start-Process powershell -ArgumentList '-NoExit', '-Command', $scenario
Start-Sleep 15                       # let the scenario create (or reopen) the run first
Start-Process powershell -ArgumentList '-NoExit', '-Command', $connector
Write-Host "Started run '$Run' in two windows. Leave them open; Ctrl+C in both pauses it."
