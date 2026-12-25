#!/usr/bin/env bash
# Same as demo-publish-attack.ps1 — synthetic attack over MQTT for live demos.
# Usage: ./demo-publish-attack.sh [topic] [attack_type]
# Example: ./demo-publish-attack.sh 'cybertwin/lock/main/state' dos

TOPIC="${1:-cybertwin/lock/main/state}"
ATK="${2:-dos}"
PAYLOAD="{\"status\":\"Attack\",\"attack_type\":\"${ATK}\"}"

docker exec cybertwin-mqtt mosquitto_pub -h 127.0.0.1 -p 1883 -t "$TOPIC" -m "$PAYLOAD"
echo "Published attack demo to ${TOPIC} (${ATK})."
