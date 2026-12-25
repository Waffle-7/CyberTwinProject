import json
import logging
import os
import time
import warnings

import joblib
import numpy as np
import paho.mqtt.client as mqtt
from forensic_persistence import record_forensic_attack
from response_system import RealResponseSystem

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(name)s | %(message)s")

warnings.filterwarnings(
    "ignore",
    message=r"(X does not have valid feature names, but .* was fitted with feature names|X has feature names, but .* was fitted without feature names)",
    category=UserWarning,
)

# --- 1. تحميل الموديلات والمنفذ ---
l1_model = joblib.load('layer1_anomaly_model.joblib')
l1_scaler = joblib.load('scaler_layer1.joblib')
l2_model = joblib.load('layer2_attack_classifier.joblib')
l2_scaler = joblib.load('scaler_layer2.joblib')
le = joblib.load('label_encoder_layer2.joblib')

# إنشاء كائن الاستجابة الحقيقي (كود الدكتورة)
enforcer = RealResponseSystem()

# --- 2. أسماء الميزات الصحيحة (10 ميزات) ---
FEATURE_NAMES = [
    'Destination Port', 'Flow Duration', 'Total Length of Fwd Packets',
    'Init_Win_bytes_forward', 'Bwd Packet Length Std', 'Fwd Packets/s',
    'Bwd Packets/s', 'Total Fwd Packets', 'Fwd IAT Total', 'ACK Flag Count'
]


def preprocess_for_ai(payload_json):
    try:
        data_dict = json.loads(payload_json)
        features_list = [float(data_dict.get(col, 0.0)) for col in FEATURE_NAMES]
        return np.array(features_list).reshape(1, -1)
    except Exception:
        return np.zeros((1, 10))


# Docker Compose: MQTT_BROKER=mqtt. Host dev: 127.0.0.1 / localhost
MQTT_BROKER = os.environ.get("MQTT_BROKER", "127.0.0.1").strip()
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
MQTT_TOPIC_FILTER = os.environ.get("MQTT_TOPIC_FILTER", "cybertwin/#").strip() or "cybertwin/#"

# When "1", publish OFF to `{topic}/control` after handling an attack so the IoT simulator stops.
# Default "0" keeps simulators running so mqtt_bridge can persist open alerts before the UI polls.
_PAUSE_SIMULATOR_ON_ATTACK = os.environ.get("CYBERTWIN_PAUSE_SIMULATOR_ON_ATTACK", "0").strip() == "1"


def _maybe_publish_simulator_control_off(client: mqtt.Client, topic: str) -> None:
    if _PAUSE_SIMULATOR_ON_ATTACK:
        client.publish(f"{topic}/control", "OFF")


# --- 3. منطق الاستقبال والاستجابة الفعلية ---
def on_message(client, userdata, message):
    payload = message.payload.decode("utf-8")
    topic = message.topic
    if topic.endswith("/control"):
        return

    try:
        payload_dict = json.loads(payload)
    except Exception:
        payload_dict = {}

    source_ip = payload_dict.get('Source IP', '0.0.0.0')
    declared_attack = str(payload_dict.get("attack_type", "none")).strip().lower()
    declared_status = str(payload_dict.get("status", "")).strip().lower()

    # مسار حسم مباشر لرسائل السيميوليتر: إذا الرسالة نفسها معلنة كـ Attack نطبق العزل فوراً.
    if declared_status == "attack" and declared_attack not in {"", "none", "normal", "benign"}:
        print(f"🚨 [CyberTwin] Declared {declared_attack} on {topic}. Executing immediate response...")
        enforcer.auto_respond(declared_attack, source_ip)
        record_forensic_attack(
            attack_classification_raw=declared_attack,
            mqtt_topic=topic,
            payload_dict=payload_dict,
            detection_source="simulator_declared",
            enforcer=enforcer,
        )
        _maybe_publish_simulator_control_off(client, topic)
        return

    # خطوة التحضير
    data = preprocess_for_ai(payload)

    # المرحلة الأولى: كشف الشذوذ (Layer 1)
    data_l1 = l1_scaler.transform(data)
    if l1_model.predict(data_l1)[0] == -1:
        # المرحلة الثانية: تصنيف الهجوم (Layer 2)
        data_l2 = l2_scaler.transform(data)
        prediction_l2 = l2_model.predict(data_l2)
        attack_type = le.inverse_transform(prediction_l2)[0]

        # جلب IP المصدر
        source_ip = payload_dict.get('Source IP', '0.0.0.0')
        attack_lower = attack_type.lower()

        # --- تعديل المنطق هنا ---
        if attack_lower not in ["normal", "benign"]:
            print(f"🚨 [CyberTwin] Confirmed {attack_type} on {topic}. Executing Response...")
            # تنفيذ إجراء الحظر والاستجابة الفعلية
            enforcer.auto_respond(attack_type, source_ip)
            record_forensic_attack(
                attack_classification_raw=str(attack_type),
                mqtt_topic=topic,
                payload_dict=payload_dict,
                detection_source="ai_detection",
                enforcer=enforcer,
                ai_layer_detail={
                    "layer1_anomaly": True,
                    "layer2_label": str(attack_type),
                },
            )
            _maybe_publish_simulator_control_off(client, topic)
        else:
            print(f"✅ [CyberTwin] BENIGN traffic detected on {topic} from {source_ip} — No action taken.")
    else:
        # لا يوجد شذوذ من الأساس
        pass


# --- 4. تشغيل المحرك ---
def _connect_with_retry(client: mqtt.Client, attempts: int = 30, delay_sec: float = 2.0) -> None:
    last: Exception | None = None
    for i in range(1, attempts + 1):
        try:
            client.connect(MQTT_BROKER, MQTT_PORT, keepalive=60)
            print(f"✅ MQTT connected to {MQTT_BROKER}:{MQTT_PORT} (attempt {i}/{attempts})")
            return
        except Exception as e:
            last = e
            print(f"⚠️ MQTT connect failed ({MQTT_BROKER}:{MQTT_PORT}) attempt {i}/{attempts}: {e}")
            time.sleep(delay_sec)
    raise SystemExit(f"Could not connect to MQTT at {MQTT_BROKER}:{MQTT_PORT}: {last}")


client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
client.on_message = on_message
_connect_with_retry(client)
client.subscribe(MQTT_TOPIC_FILTER)
print(
    f"🚀 CyberTwin C2 Engine is Active (Real Response Mode) — subscribe: {MQTT_TOPIC_FILTER!r} ..."
)
client.loop_forever()
