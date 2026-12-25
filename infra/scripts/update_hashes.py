import hashlib
import json
from pathlib import Path

FILES_TO_PROTECT = [
    "docker-compose.yml",
    "mqtt/mosquitto.conf",
    "securityUtils.js",
    "bridge.js",
    "whitelisted-device-ids.json",

    "../ai_models/layer1_anomaly_model.joblib",
    "../ai_models/layer2_attack_classifier.joblib",
    "../ai_models/response_system.py",
    "../ai_models/c2_server.py",
    "../ai_models/preprocess.py",
    "../ai_models/layer1_metadata.json"
]

OUTPUT_FILE = "integrity/trusted_hashes.json"


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


hashes = {}

for file in FILES_TO_PROTECT:
    path = Path(file)

    if path.exists():
        hashes[file] = calculate_hash(file)
        print(f"✅ Protected: {file}")
    else:
        print(f"⚠ File not found: {file}")

with open(OUTPUT_FILE, "w") as f:
    json.dump(hashes, f, indent=4)

print("\n✅ Trusted hashes updated successfully")