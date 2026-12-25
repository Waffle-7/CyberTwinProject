"""Canonical latest firmware per device `type` (matches simulator `parsed.category`)."""

from __future__ import annotations

import re
from typing import Optional

# Versions must be semver-like for comparison (optional leading "v").
# Latest values are strictly above typical simulator defaults so `is_outdated` is observable.
LATEST_FIRMWARE_BY_DEVICE_TYPE: dict[str, str] = {
    "camera": "v3.2.0",
    "lock": "v1.2.0",
    "sensor": "v2.4.0",
    "doorbell": "v2.6.0",
    "panel": "v2.6.0",
    "thermostat1": "v2.1.0",
    "thermostat2": "v2.1.0",
    "vacuum": "v2.6.0",
    "irrigation": "v2.6.0",
    "humidifier": "v2.6.0",
    "tv": "v2.6.0",
    "speaker": "v2.6.0",
    "clock": "v2.6.0",
    "speaker_air": "v2.6.0",
}

DEFAULT_LATEST_FIRMWARE = "v2.6.0"


def normalize_device_type(raw: str | None) -> str:
    return (raw or "").strip().lower()


def latest_firmware_for_type(device_type: str | None) -> Optional[str]:
    key = normalize_device_type(device_type)
    if not key:
        return None
    return LATEST_FIRMWARE_BY_DEVICE_TYPE.get(key, DEFAULT_LATEST_FIRMWARE)


def _numeric_parts(version: str) -> tuple[int, ...]:
    s = (version or "").strip().lstrip("vV")
    if not s:
        return (0,)
    nums: list[int] = []
    for part in re.split(r"[.\s\-_]+", s):
        m = re.match(r"^(\d+)", part)
        nums.append(int(m.group(1)) if m else 0)
    return tuple(nums) if nums else (0,)


def compare_versions(a: str | None, b: str | None) -> int:
    """Return -1 if a < b, 0 if equal, 1 if a > b (semver-ish)."""
    ta = _numeric_parts(a or "")
    tb = _numeric_parts(b or "")
    n = max(len(ta), len(tb))
    ta = ta + (0,) * (n - len(ta))
    tb = tb + (0,) * (n - len(tb))
    if ta < tb:
        return -1
    if ta > tb:
        return 1
    return 0


def is_version_outdated(current: str | None, latest: str | None) -> bool:
    if latest is None or str(latest).strip() == "":
        return False
    # Treat missing current as strictly behind any published latest.
    if current is None or str(current).strip() == "":
        return True
    return compare_versions(current, latest) < 0
