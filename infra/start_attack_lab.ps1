# =============================================================================
# Attack lab only — NOT secure mode.
# Applies: docker compose ... docker-compose.attacks.yml
# Secure: .\start_secure_lab.ps1
# =============================================================================
#
# cd c:\Projects\CyberTwin\infra
# .\start_attack_lab.ps1

param()

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

Write-Host ''
Write-Host 'CyberTwin ATTACK LAB (attacks compose + profile simulators)' -ForegroundColor Yellow

# Demo reset publishes OFF on .../control; old Python proc keeps DEVICE_ENABLED=false without recreate.

docker compose -f docker-compose.yml -f docker-compose.attacks.yml --profile simulators up -d
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$attackSims = @(
  'iot_lock',
  'iot_lock_garage',
  'iot_cam_in',
  'iot_therm1',
  'iot_motion'
)
Write-Host 'Force-recreating 5 lab simulators (clears CONTROL OFF pause)' -ForegroundColor DarkGray

docker compose -f docker-compose.yml -f docker-compose.attacks.yml --profile simulators up -d --force-recreate @attackSims
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ''
Write-Host 'Done. Attack MQTT should flow from the overlay devices.' -ForegroundColor Green
Write-Host 'To go secure again: .\start_secure_lab.ps1' -ForegroundColor DarkGray
Write-Host ''
