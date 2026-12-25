"""
After DB demo reset, push benign MQTT snapshots and pause attack simulators so the
bridge cannot immediately re-open alerts / re-isolate devices.

Matches docker-compose attack nodes (see infra/attack-demo-allowlist.json → cybertwin/... topics).
"""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Tuple

logger = logging.getLogger(__name__)

# Same five lab topics as docker-compose.attacks.yml + infra/attack-demo-allowlist.json
_LAB_CYBERTWIN_STATE_TOPICS: Tuple[str, ...] = (
    "cybertwin/lock/main/state",
    "cybertwin/lock/garage/state",
    "cybertwin/camera/indoor/state",
    "cybertwin/thermostat1/state",
    "cybertwin/sensor/motion/state",
)


def _secure_json_for_topic(state_topic: str) -> dict:
    t = state_topic.lower()
    if "lock" in t:
        st = "LOCKED"
    elif "thermostat" in t or "aqara" in t:
        st = 22.0
    else:
        st = "OFF"
    return {
        "state": st,
        "status": "Normal",
        "attack_type": "none",
    }


def publish_lab_secure_mqtt_reset() -> bool:
    """
    Publish benign device JSON on each lab topic, then pause publishers via .../control OFF
    (simulator.py). Returns True if MQTT steps completed without connection/publish errors.
    """
    if os.getenv("CYBERTWIN_DEMO_RESET_MQTT", "1").strip().lower() in ("0", "false", "no"):
        logger.info("CYBERTWIN_DEMO_RESET_MQTT disabled — skipping MQTT lab reset")
        return False

    try:
        import paho.mqtt.client as mqtt  # type: ignore[import-untyped]
    except ImportError:
        logger.warning("paho-mqtt not installed — install paho-mqtt or skip MQTT reset")
        return False

    host = (os.getenv("MQTT_BROKER") or os.getenv("CYBERTWIN_MQTT_HOST") or "mqtt").strip()
    try:
        port = int((os.getenv("MQTT_PORT") or os.getenv("CYBERTWIN_MQTT_PORT") or "1883").strip())
    except ValueError:
        port = 1883

    client_id = (os.getenv("CYBERTWIN_DEMO_RESET_MQTT_CLIENT_ID") or "cybertwin-backend-demo-reset").strip()
    cid = client_id[:22] if len(client_id) > 22 else client_id

    client = mqtt.Client(client_id=cid, protocol=mqtt.MQTTv311)
    client.connect(host, port, keepalive=10)
    client.loop_start()
    try:
        for topic in _LAB_CYBERTWIN_STATE_TOPICS:
            body = _secure_json_for_topic(topic)
            client.publish(topic, json.dumps(body), qos=0, retain=False)
            time.sleep(0.02)
        # Let the broker deliver state payloads before pause (ordering vs. simulator loop).
        time.sleep(0.08)
        for topic in _LAB_CYBERTWIN_STATE_TOPICS:
            client.publish(f"{topic}/control", "OFF", qos=0, retain=False)
            time.sleep(0.02)
        time.sleep(0.05)
    except Exception:
        logger.exception("MQTT demo reset publish failed (%s:%s)", host, port)
        return False
    finally:
        try:
            client.loop_stop()
            client.disconnect()
        except Exception:
            pass

    logger.info(
        "MQTT lab reset: benign snapshots + control OFF for %d topics (host=%s port=%s)",
        len(_LAB_CYBERTWIN_STATE_TOPICS),
        host,
        port,
    )
    return True
