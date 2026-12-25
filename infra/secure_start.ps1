# CyberTwin - Secure stack baseline (MQTT + Postgres + IoT simulators, MODE from docker-compose.yml only).
# Run from any folder; script cd's to infra/.
# Simulators require Compose profile 'simulators' or MQTT traffic stays empty.
#
# Attack overlay: .\start_attack_lab.ps1 OR:
#   docker compose -f docker-compose.yml -f docker-compose.attacks.yml --profile simulators up -d

$ErrorActionPreference = 'Stop'

Set-Location -Path $PSScriptRoot

Write-Host ''
Write-Host 'Running Integrity Verification...' -ForegroundColor Cyan

python scripts/verify_integrity.py

if ($LASTEXITCODE -ne 0) {
    Write-Host ''
    Write-Host 'WARNING: System integrity issues detected!' -ForegroundColor Yellow
}

Write-Host ''

$choice = Read-Host 'Do you want to update trusted hashes? (y/n)'

if ($choice -eq 'y') {

    Write-Host ''
    Write-Host 'Updating Trusted Hashes...' -ForegroundColor Yellow

    python scripts/update_hashes.py
}

Write-Host ''
Write-Host 'Starting CyberTwin Environment (profile simulators: IoT MQTT publishers)' -ForegroundColor Green

docker compose -f docker-compose.yml --profile simulators up -d
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ''
Write-Host 'Running Forensic Chain Verification...' -ForegroundColor Cyan
Write-Host 'Requires on host: pip install psycopg2-binary; Postgres reachable on localhost port 5432.' -ForegroundColor DarkGray

python scripts/verify_forensic_chain.py

if ($LASTEXITCODE -ne 0) {
    Write-Host ''
    Write-Host 'WARNING: Forensic chain integrity issues detected!' -ForegroundColor Yellow
}

Write-Host ''
Write-Host 'Next steps:' -ForegroundColor DarkGray
Write-Host '  Secure baseline running (docker-compose.yml only, no docker-compose.attacks.yml).' -ForegroundColor DarkGray
Write-Host '  Attack mode: .\start_attack_lab.ps1' -ForegroundColor DarkGray
Write-Host ''
