# =============================================================================
# SECURE / normal mode (not attack lab). For attacks use: .\start_attack_lab.ps1
# =============================================================================
# Does NOT load docker-compose.attacks.yml - simulators use MODE: normal from docker-compose.yml
# Recreates the five attack-overlay services to drop old MODE env vars.
# Optionally calls POST /demo/reset-security-state (alerts + isolation + benign MQTT).
#
# Run from infra folder:
#   .\start_secure_lab.ps1
#   .\start_secure_lab.ps1 -SkipResetApi
#   .\start_secure_lab.ps1 -RecreateGlass
#
param(
    [switch]$SkipResetApi,
    [switch]$RecreateGlass
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

Write-Host ''
Write-Host 'SECURE mode (no attacks compose overlay)' -ForegroundColor Cyan
Write-Host 'CyberTwin - SECURE LAB' -ForegroundColor Cyan

docker compose --profile simulators up -d
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$recreate = @(
    'iot_lock',
    'iot_lock_garage',
    'iot_cam_in',
    'iot_therm1',
    'iot_motion'
)
if ($RecreateGlass) { $recreate += 'iot_glass' }

Write-Host ''
Write-Host "Recreating simulators (drop attack MODE): $($recreate -join ', ')" -ForegroundColor Cyan
docker compose --profile simulators up -d --force-recreate @recreate
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipResetApi) {
    Write-Host ''
    Write-Host 'Calling reset-security-state API...' -ForegroundColor Cyan
    $resetScript = Join-Path $PSScriptRoot 'scripts\reset-demo-api.ps1'
    if (Test-Path -LiteralPath $resetScript) {
        & $resetScript
        if ($LASTEXITCODE -ne 0) {
            Write-Host 'API reset failed (backend down or bad credentials). Use -SkipResetApi or fix scripts\reset-demo-api.ps1' -ForegroundColor Yellow
        }
    } else {
        Write-Host 'MISSING scripts\reset-demo-api.ps1 - skip API reset.' -ForegroundColor Yellow
    }
}

Write-Host ''
Write-Host 'Done. Secure / normal MQTT profile is active.' -ForegroundColor Green
Write-Host 'For attacks run: .\start_attack_lab.ps1' -ForegroundColor DarkGray
Write-Host ''
