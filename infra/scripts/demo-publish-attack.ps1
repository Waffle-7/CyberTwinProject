# Demo: publish a synthetic MQTT attack payload. The mqtt-bridge will:
#  - insert a security alert
#  - auto-set is_network_isolated=1 on that device (see infra/bridge.js)
#
# Prereq: stack up with broker, e.g. from repo infra/:
#   docker compose --profile simulators up -d
#
# Default container name from docker-compose.yml: cybertwin-mqtt

param(
  [string]$Topic = "cybertwin/lock/main/state",
  [string]$AttackType = "dos"
)

$payload = "{`"status`":`"Attack`",`"attack_type`":`"$AttackType`"}"
docker exec cybertwin-mqtt mosquitto_pub -h 127.0.0.1 -p 1883 -t $Topic -m $payload

Write-Host "Published attack demo to $Topic ($AttackType). Check dashboard alerts and device isolation for lock.main (or matching device)."
