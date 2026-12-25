import paho.mqtt.client as mqtt
import json
import time
import random
import argparse
import sys
import os
import threading
import ssl
import hashlib

# إعداد المعاملات

parser = argparse.ArgumentParser()
parser.add_argument("--topic", default=os.getenv('TOPIC'), help="MQTT Topic")
parser.add_argument("--kind", default=os.getenv('KIND'), help="Device kind")
parser.add_argument("--ip", default=os.getenv('IP'), help="Device IP")
parser.add_argument("--mode", default=os.getenv('MODE', 'normal'), 
                    choices=['normal', 'unauthorized', 'spoofing', 'dos', 'eavesdropping', 'firmware', 'random'],
                    help="Simulation mode")
parser.add_argument("--intensity", default=os.getenv('INTENSITY', 'medium'),
                    choices=['low', 'medium', 'high'],
                    help="Attack intensity")
parser.add_argument("--eavesdrop-profile", default=os.getenv('EAVESDROP_PROFILE', 'simulated'),
                    choices=['simulated', 'passive', 'hybrid'],
                    help="Eavesdropping behavior profile")
args = parser.parse_args()

if not args.topic or not args.kind or not args.ip:
    print("❌ Error: Missing configuration! Set TOPIC, KIND, and IP")
    sys.exit(1)


BROKER = os.getenv('MQTT_BROKER', 'mqtt')

UNTRUSTED_DEVICES = {
    "iot_lock",
    "iot_lock_garage",
    "iot_cam_in",
    "iot_therm1",
    "iot_motion",
}

# هذه المواضيع = عقد الديمو "غير موثوقة" في compose حتى لو اختلف HOSTNAME عن iot_motion / iot_lock…
# (وإلا المحاكي قد يفترض IS_TRUSTED ويستخدم natural path مع ~30% motion ON وتفشل تجربة "secure".)
LAB_UNTRUSTED_TOPICS = frozenset(
    {
        "cybertwin/sensor/motion/state",
        "cybertwin/lock/main/state",
        "cybertwin/lock/garage/state",
        "cybertwin/camera/indoor/state",
        "cybertwin/thermostat1/state",
    }
)

# Docker يضع HOSTNAME على معرّف الحاوية وليس اسم الجهاز؛ hostname في compose أو DEVICE_CERT_NAME يطابق أسماء الشهادات (iot_panel.crt).
_CERT_ID_RAW = (
    os.getenv("DEVICE_CERT_NAME", "").strip()
    or os.getenv("COMPOSE_SERVICE_NAME", "").strip()
    or os.getenv("HOSTNAME", "")
)
DEVICE_NAME = _CERT_ID_RAW.replace("-", "_")
_TOPIC_RAW = (args.topic or "").strip()
IS_TRUSTED = (DEVICE_NAME not in UNTRUSTED_DEVICES) and (_TOPIC_RAW not in LAB_UNTRUSTED_TOPICS)

MQTT_PORT = 8883 if IS_TRUSTED else 1883

DEVICE_ID = args.topic.replace('/', '_')
CONTROL_TOPIC = f"{args.topic}/control"
_DEVICE_ENABLED = True
_DEVICE_ENABLED_LOCK = threading.Lock()


def _publishing_enabled() -> bool:
    with _DEVICE_ENABLED_LOCK:
        return _DEVICE_ENABLED


def _set_publishing_enabled(enabled: bool) -> None:
    global _DEVICE_ENABLED
    with _DEVICE_ENABLED_LOCK:
        _DEVICE_ENABLED = bool(enabled)

# وزن الهجمات في MODE=random (لاختيار أكثر واقعية)
RANDOM_MODE_WEIGHTS = {
    "normal": 0.50,
    "unauthorized": 0.12,
    "spoofing": 0.12,
    "dos": 0.16,
    "eavesdropping": 0.06,
    "firmware": 0.04,
}


def _intensity_multiplier() -> float:
    return {
        "low": 0.7,
        "medium": 1.0,
        "high": 1.35,
    }.get(args.intensity, 1.0)


def _safe_scale(value: float, min_value: float, max_value: float) -> float:
    scaled = value * _intensity_multiplier()
    return max(min_value, min(max_value, scaled))


def generate_natural_state_only(kind: str) -> str | float:
    """Same distributions as the legacy Node 'natural only' simulator (no attack fields)."""
    k = (kind or "binary").strip().lower()
    if k == "lock":
        return "UNLOCKED" if random.random() > 0.5 else "LOCKED"
    if k == "motion":
        return "ON" if random.random() > 0.7 else "OFF"
    if k == "temperature":
        return round(20.0 + random.random() * 10.0, 1)  # 20.0–30.0 like JS toFixed(1)
    return "ON" if random.random() > 0.5 else "OFF"


def generate_normal_traffic():
    """حركة مرور عادية لوضع MODE=normal على العقد غير الموثوقة.

    افتراضيًا الوضع **هادئ** للّاب التنفيذي: الأقفال LOCKED والحركة OFF حتى لا تُخطَأ بتنبيهات
    «وهمية» عندما لا يكون docker-compose.attacks.yml شغّال. للعشوائية القديمة (50/50 قفل، ~30٪ motion ON)
    ضبط البيئة: CYBERTWIN_NOISY_NORMAL=1
    """
    k = (args.kind or "binary").strip().lower()
    noisy = os.getenv("CYBERTWIN_NOISY_NORMAL", "").strip().lower() in ("1", "true", "yes")
    if noisy:
        state = generate_natural_state_only(k)
    elif k == "lock":
        state = "LOCKED"
    elif k == "motion":
        state = "OFF"
    else:
        state = generate_natural_state_only(k)

    return {
        "Source IP": args.ip,
        "Destination Port": 8883,
        "Flow Duration": random.randint(100, 5000),
        "Total Length of Fwd Packets": random.uniform(50, 1500),
        "Init_Win_bytes_forward": random.randint(200, 65535),
        "Bwd Packet Length Std": random.uniform(0, 50),
        "Fwd Packets/s": random.uniform(0.5, 20),
        "Bwd Packets/s": random.uniform(0.5, 20),
        "Total Fwd Packets": random.randint(1, 10),
        "Fwd IAT Total": random.randint(100, 2000),
        "ACK Flag Count": random.randint(0, 1),
        # mqtt_bridge reads state before status; without this, "Normal" becomes telemetry value 0.
        "state": state,
        "status": "Normal",
        "attack_type": "none",
    }

def generate_unauthorized_access():
    """هجوم الوصول غير المصرح به - تخمين كلمات المرور"""
    fwd_rate = _safe_scale(random.uniform(45, 160), 20, 260)
    bwd_rate = _safe_scale(random.uniform(35, 130), 15, 220)
    return {
        "Source IP": f"192.168.1.{random.randint(100, 200)}",
        "Destination Port": random.choice([21, 22, 80, 443, 1883]),
        "Flow Duration": random.randint(10, 120),
        "Total Length of Fwd Packets": random.uniform(100, 500),
        "Init_Win_bytes_forward": random.randint(100, 500),
        "Bwd Packet Length Std": random.uniform(50, 150),
        "Fwd Packets/s": fwd_rate,          # معدل مرتفع
        "Bwd Packets/s": bwd_rate,
        "Total Fwd Packets": int(_safe_scale(random.randint(20, 90), 10, 180)),      # محاولات كثيرة
        "Fwd IAT Total": random.randint(10, 50),           # فترات قصيرة
        "ACK Flag Count": random.randint(0, 1),
        "status": "Attack",
        "attack_type": "unauthorized_access",
        "attempted_credentials": f"{random.choice(['admin', 'root', 'user'])}:{random.choice(['123456', 'admin', 'password'])}"
    }

def generate_spoofing():
    """هجوم انتحال الهوية"""
    spoofed_devices = [
        "192.168.1.10",  # thermostat
        "192.168.1.20",  # lock
        "192.168.1.30",  # camera
    ]
    return {
        "Source IP": random.choice(spoofed_devices),       # انتحال IP موثوق
        "Destination Port": 1883,
        "Flow Duration": random.randint(50, 200),
        "Total Length of Fwd Packets": random.uniform(200, 800),
        "Init_Win_bytes_forward": random.randint(1000, 5000),
        "Bwd Packet Length Std": random.uniform(100, 300),
        "Fwd Packets/s": random.uniform(10, 50),
        "Bwd Packets/s": random.uniform(5, 30),
        "Total Fwd Packets": random.randint(5, 20),
        "Fwd IAT Total": random.randint(50, 200),
        "ACK Flag Count": 1,
        "status": "Attack",
        "attack_type": "spoofing",
        "malicious_command": random.choice(["unlock_door", "disable_alarm", "open_garage"])
    }

def generate_dos():
    """هجوم تعطيل الخدمة"""
    fwd_rate = _safe_scale(random.uniform(450, 4500), 180, 8000)
    bwd_rate = _safe_scale(random.uniform(80, 350), 20, 600)
    return {
        "Source IP": f"10.0.0.{random.randint(1, 254)}",   # IPs متعددة
        "Destination Port": 1883,
        "Flow Duration": random.randint(1, 10),            # مدة قصيرة جداً
        "Total Length of Fwd Packets": random.uniform(1000, 5000),  # حجم كبير
        "Init_Win_bytes_forward": random.randint(50000, 65535),
        "Bwd Packet Length Std": random.uniform(200, 500),
        "Fwd Packets/s": fwd_rate,        # معدل عالي جداً
        "Bwd Packets/s": bwd_rate,
        "Total Fwd Packets": int(_safe_scale(random.randint(100, 450), 80, 700)),     # عدد ضخم
        "Fwd IAT Total": random.randint(1, 5),             # فترات قصيرة جداً
        "ACK Flag Count": 0,
        "status": "Attack",
        "attack_type": "dos",
        "flood_intensity": args.intensity
    }

def generate_eavesdropping():
    """هجوم اعتراض البيانات - التجسس"""
    return {
        "Source IP": "192.168.1.99",                       # IP المتجسس ثابت
        "Destination Port": random.choice([1883, 8883, 554, 80, 443]),
        "Flow Duration": int(_safe_scale(random.randint(10000, 45000), 8000, 90000)),     # جلسة طويلة جداً
        "Total Length of Fwd Packets": random.uniform(20, 100),  # حركة قليلة
        "Init_Win_bytes_forward": random.randint(200, 1000),
        "Bwd Packet Length Std": random.uniform(0, 10),
        "Fwd Packets/s": _safe_scale(random.uniform(0.01, 0.5), 0.005, 0.8),        # معدل منخفض جداً
        "Bwd Packets/s": random.uniform(0.01, 0.3),
        "Total Fwd Packets": random.randint(1, 3),         # حزم قليلة
        "Fwd IAT Total": int(_safe_scale(random.randint(10000, 30000), 5000, 50000)),     # فترات طويلة جداً
        "ACK Flag Count": 1,
        "status": "Attack",
        "attack_type": "eavesdropping",
        "listening_mode": "passive",
        "eavesdrop_profile": args.eavesdrop_profile
    }


def _should_publish_payload(payload: dict) -> bool:
    """تحكم في النشر لدعم passive sniffing بشكل أقرب للواقع."""
    if payload.get("attack_type") != "eavesdropping":
        return True

    if args.eavesdrop_profile == "simulated":
        return True

    if args.eavesdrop_profile == "passive":
        return False

    # hybrid: معظم الوقت صامت، مع probing متقطع.
    return random.random() < 0.3

def generate_firmware_exploit():
    """هجوم استغلال الثغرات وحقن البرامج الضارة"""
    return {
        "Source IP": f"203.0.113.{random.randint(1, 254)}", # IP خارجي مشبوه
        "Destination Port": random.choice([23, 80, 443, 8080]),  # منافذ مشبوهة
        "Flow Duration": random.randint(500, 2000),
        "Total Length of Fwd Packets": random.uniform(2000, 10000),  # حمولة كبيرة
        "Init_Win_bytes_forward": random.randint(10000, 30000),
        "Bwd Packet Length Std": random.uniform(300, 800),
        "Fwd Packets/s": random.uniform(20, 100),
        "Bwd Packets/s": random.uniform(10, 50),
        "Total Fwd Packets": random.randint(50, 200),
        "Fwd IAT Total": random.randint(100, 500),
        "ACK Flag Count": 1,
        "status": "Attack",
        "attack_type": "firmware_exploit",
        "vulnerability": random.choice(["CVE-2023-1234", "CVE-2024-5678", "buffer_overflow"]),
        "malware_type": random.choice(["botnet", "cryptominer", "backdoor"])
    }

# مولد الحركة حسب النمط

GENERATORS = {
    'normal': generate_normal_traffic,
    'unauthorized': generate_unauthorized_access,
    'spoofing': generate_spoofing,
    'dos': generate_dos,
    'eavesdropping': generate_eavesdropping,
    'firmware': generate_firmware_exploit
}

def get_payload(mode):
    """الحصول على الحمولة حسب النمط"""
    if mode == 'random':
        weighted_modes = list(RANDOM_MODE_WEIGHTS.keys())
        weighted_values = list(RANDOM_MODE_WEIGHTS.values())
        selected_mode = random.choices(weighted_modes, weights=weighted_values, k=1)[0]
        return GENERATORS[selected_mode]()
    else:
        return GENERATORS[mode]()


def _firmware_version_natural(topic: str) -> str:
    """ semver-ish defaults aligned with infra/bridge.js defaultFirmwareVersion """
    t = topic.lower()
    if "camera" in t:
        return "v3.1.2"
    if "lock" in t:
        return "v1.0.5"
    if "thermostat" in t or "aqara" in t:
        return "v2.0.8"
    if "motion" in t or "glass" in t:
        return "v2.3.1"
    return "v2.5.0"


def _mac_natural() -> str:
    h = hashlib.sha256(f"{DEVICE_ID}:{args.ip}".encode()).digest()
    b = list(h[:6])
    b[0] = (b[0] | 0x02) & 0xFE
    return ":".join(f"{x:02X}" for x in b)


def generate_natural_device_reading() -> dict:
    """Trusted nodes: JSON for mqtt_bridge (state + mac/fw) — ML attack rows stay on UNTRUSTED only."""
    kind = (args.kind or "binary").strip().lower()
    topic_l = (args.topic or "").lower()
    noisy_natural = os.getenv("CYBERTWIN_NOISY_NORMAL", "").strip().lower() in ("1", "true", "yes")
    # Glass shares KIND=motion wiring; random ON every ~few seconds looked like recurring "attacks" during normal lab runs.
    # Default: hold glass CLEAR. Set CYBERTWIN_GLASS_RANDOM=1 for legacy noisy simulation (motion-like probabilities).
    if "glass" in topic_l:
        glass_random = os.getenv("CYBERTWIN_GLASS_RANDOM", "").strip().lower() in ("1", "true", "yes")
        state = generate_natural_state_only(kind) if glass_random else "OFF"
    # Smoke binary toggles created spurious "Smoke alert" cards during the 5-device attack lab demo.
    # Default: hold CLEAR. Set CYBERTWIN_SMOKE_RANDOM=1 for legacy noisy simulation.
    elif "smoke" in topic_l:
        smoke_random = os.getenv("CYBERTWIN_SMOKE_RANDOM", "").strip().lower() in ("1", "true", "yes")
        state = generate_natural_state_only(kind) if smoke_random else "OFF"
    # Belt-and-suspenders: misclassified HOSTNAME must not revive random motion ON when topic is hub motion.
    elif "/sensor/motion/" in topic_l and not noisy_natural:
        state = "OFF"
    # Random UNLOCKED/LOCKED flips fought dashboard toggle-lock; default deadbolts stay LOCKED.
    elif "lock" in topic_l and not noisy_natural:
        state = "LOCKED"
    else:
        state = generate_natural_state_only(kind)
    return {
        "state": state,
        "mac_address": _mac_natural(),
        "firmware_version": _firmware_version_natural(args.topic),
        "status": "Normal",
        "attack_type": "none",
    }


def natural_publish_plain_enabled() -> bool:
    """If true, trusted nodes publish only the state string/number (legacy JS simulator shape)."""
    return os.getenv("CYBERTWIN_NATURAL_PLAIN", "").strip().lower() in ("1", "true", "yes")


def get_delay_trusted() -> float:
    """Home-like cadence; set CYBERTWIN_NATURAL_INTERVAL_SEC=5 to mimic a fixed 5s JS setInterval."""
    raw = os.getenv("CYBERTWIN_NATURAL_INTERVAL_SEC", "").strip()
    if raw:
        try:
            return max(0.5, float(raw))
        except ValueError:
            pass
    return random.uniform(4.0, 14.0)


# إعداد MQTT Discovery

def send_discovery(client):
    raw_name = args.topic.split('/')[1:-1]
    device_type = " ".join(raw_name).title()
    display_name = f"{device_type} ({args.ip})"
    
    component = "binary_sensor" if args.kind in ['binary', 'motion'] else "sensor"
    discovery_topic = f"homeassistant/{component}/{DEVICE_ID}/config"
    
    payload = {
        "name": f"{device_type} Status",
        "state_topic": args.topic,
        "value_template": "{{ value_json.status }}",
        "unique_id": DEVICE_ID,
        "device": {
            "identifiers": [DEVICE_ID],
            "name": display_name,
            "model": "CyberTwin Virtual Node",
            "sw_version": "2.0",
            "configuration_url": f"[{args.ip}](http://{args.ip})"
        }
    }
    client.publish(discovery_topic, json.dumps(payload), retain=True)

# الاتصال والتشغيل

def on_connect(client, userdata, flags, rc):
    if rc == 0:
        mode_emoji = {
            'normal': '✅',
            'unauthorized': '🔓',
            'spoofing': '🎭',
            'dos': '💥',
            'eavesdropping': '🕵️',
            'firmware': '💉',
            'random': '🎲'
        }
        if IS_TRUSTED:
            plain = natural_publish_plain_enabled()
            print(
                f"🏠 NATURAL device telemetry | IP: {args.ip} | topic: {args.topic} | "
                f"kind: {args.kind.upper()} | plain_mqtt={'on' if plain else 'json'}"
            )
        else:
            print(
                f"{mode_emoji.get(args.mode, '📡')} Started | IP: {args.ip} | "
                f"Mode: {args.mode.upper()} | Intensity: {args.intensity.upper()} | "
                f"EavesdropProfile: {args.eavesdrop_profile.upper()}"
            )
        send_discovery(client)
        client.subscribe(CONTROL_TOPIC, qos=1)
    else:
        print(f"❌ Connection failed: {rc}")


def on_control_message(client, userdata, message):
    topic = (message.topic or "").strip()
    expected = CONTROL_TOPIC.strip()
    if topic != expected:
        return
    command = message.payload.decode("utf-8", errors="replace").strip().upper()
    if command == "OFF":
        _set_publishing_enabled(False)
        print(f"⛔ Control command received on {expected}: OFF (publishing paused)")
    elif command == "ON":
        _set_publishing_enabled(True)
        print(f"✅ Control command received on {expected}: ON (publishing resumed)")

client = mqtt.Client(client_id=DEVICE_NAME)
client.on_connect = on_connect
client.on_message = on_control_message

if IS_TRUSTED:
    cert_dir = "/app/certs"
    ca_file = f"{cert_dir}/ca.crt"
    cert_base = f"{cert_dir}/{DEVICE_NAME}"
    cert_file = f"{cert_base}.crt"
    key_file = f"{cert_base}.key"
    for path in (ca_file, cert_file, key_file):
        if not os.path.isfile(path):
            print(
                f"❌ Missing TLS material: {path}\n"
                f"   DEVICE_NAME={DEVICE_NAME!r} (set hostname in compose or DEVICE_CERT_NAME to match cert basename)."
            )
            sys.exit(1)

    client.tls_set(
        ca_certs=ca_file,
        certfile=cert_file,
        keyfile=key_file,
        tls_version=ssl.PROTOCOL_TLS_CLIENT,
    )

try:
    client.connect(BROKER, MQTT_PORT, 60)
except Exception as e:
    print(f"❌ Could not connect: {e}")
    sys.exit(1)

client.loop_start()

# حلقة الإرسال الرئيسية

def get_delay(mode):
    """تحديد التأخير حسب نوع الهجوم.

    CYBERTWIN_SIM_ATTACK_INTERVAL_SEC — ثابت بالثواني لكل أوضاع الهجوم (يفيد الديمو بدل فجوات طويلة خاصة eavesdropping).
    """
    raw_fix = os.getenv('CYBERTWIN_SIM_ATTACK_INTERVAL_SEC', '').strip()
    if raw_fix and mode != 'normal':
        try:
            return max(0.2, float(raw_fix))
        except ValueError:
            pass
    delays = {
        'normal': (5, 15),
        'unauthorized': (0.5, 2),      # سريع - تخمين
        'spoofing': (3, 10),
        'dos': (0.02, 0.08),           # سريع جداً - إغراق (مقيد لاستقرار البيئة)
        'eavesdropping': (5, 12),      # كان 12–40 يسبب «صمت» طويل على الداشبورد
        'firmware': (5, 20),
        'random': (2, 10)
    }
    min_d, max_d = delays.get(mode, (5, 15))
    if args.intensity == "high":
        min_d *= 0.75
        max_d *= 0.75
    elif args.intensity == "low":
        min_d *= 1.25
        max_d *= 1.25
    return random.uniform(min_d, max_d)

try:
    while True:
        if not _publishing_enabled():
            time.sleep(0.25)
            continue
        if IS_TRUSTED:
            payload = generate_natural_device_reading()
            payload["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")
            should_publish = True
            delay = get_delay_trusted()
        else:
            payload = get_payload(args.mode)
            payload["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")
            should_publish = _should_publish_payload(payload)
            delay = get_delay(args.mode)

        if should_publish:
            if IS_TRUSTED and natural_publish_plain_enabled():
                st = payload.get("state")
                body = f"{float(st):.1f}" if isinstance(st, (int, float)) else str(st)
                client.publish(args.topic, body)
            else:
                client.publish(args.topic, json.dumps(payload))

        if IS_TRUSTED:
            if should_publish:
                st = payload.get("state")
                if natural_publish_plain_enabled():
                    print(f"🏠 {args.ip} → {args.topic} plain={st!r}")
                else:
                    print(f"🏠 {args.ip} → {args.topic} state={st}")
        else:
            status_icon = "🔴" if payload.get("status") == "Attack" else "🟢"
            attack_info = (
                f" [{payload.get('attack_type', 'none')}]" if payload.get("attack_type") != "none" else ""
            )
            if should_publish:
                print(f"{status_icon} {args.ip} → {args.topic}{attack_info}")
            else:
                print(f"👂 {args.ip} passive sniffing active (no publish injected)")

        time.sleep(delay)

except KeyboardInterrupt:
    print("\n⏹️ Stopping simulator...")
    client.loop_stop()
    client.disconnect()
