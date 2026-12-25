import hashlib
import json
from pathlib import Path

HASH_FILE = "integrity/trusted_hashes.json"


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


with open(HASH_FILE, "r") as f:
    trusted_hashes = json.load(f)


print("\n🔍 Starting Integrity Verification...\n")

tampered = False

for file, trusted_hash in trusted_hashes.items():

    path = Path(file)

    if not path.exists():
        print(f"⚠ Missing File: {file}")
        tampered = True
        continue

    current_hash = calculate_hash(file)

    if current_hash == trusted_hash:
        print(f"✅ VERIFIED: {file}")

    else:
        print(f"🚨 TAMPERING DETECTED: {file}")
        tampered = True


if tampered:
    print("\n⚠ Integrity violations detected")

else:
    print("\n✅ All protected files are trusted")