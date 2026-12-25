"""
Forensic evidence persistence for CyberTwin (cybertwin_forensics.forensic_events).

Hash chain (tamper-evident append-only semantics):
  - prev_hash: payload_hash of the chronologically previous row (NULL for genesis).
  - payload_hash: SHA-256 hex digest over UTF-8( canonical_json(payload) || prev_hash_segment )
    where prev_hash_segment is the previous row's payload_hash hex string, or "" if genesis.

Recomputing payload_hash from stored payload_json + prev_hash detects edits to any prior field,
because each seal binds the next entry to the prior seal (blockchain-style chaining).

Parallel MQTT inserts can share the same ts; UUID tie-break is not insertion order. Each payload_json
therefore includes "_forensic_chain_index" (monotonic int) so the verified chain order matches append order.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

logger = logging.getLogger(__name__)

try:
    import psycopg2
except ImportError:  # pragma: no cover - optional until Dockerfile installs driver
    psycopg2 = None  # type: ignore[misc, assignment]

# Global chain writer lock: one in-flight INSERT at a time (prevents same prev_hash for parallel events).
# Transaction-scoped: released on COMMIT/ROLLBACK. FOR UPDATE on the chain tail row adds row-level safety.
_FORENSICS_CHAIN_LOCK_KEY = 0x43543246  # "CT2F"

# Stored inside payload_json only (no DDL). Defines linear chain order when timestamps collide.
FORENSIC_CHAIN_INDEX_KEY = "_forensic_chain_index"

_CANONICAL_ATTACK_TYPES = {
    "dos": "DoS",
    "ddos": "DoS",
    "unauthorized_access": "Unauthorized Access",
    "spoofing": "Spoofing",
    "firmware_exploit": "Firmware Exploit",
    "firmware": "Firmware Exploit",
    "eavesdropping": "Eavesdropping",
}


def forensic_db_url() -> Optional[str]:
    explicit = os.environ.get("FORENSICS_DATABASE_URL", "").strip()
    if explicit:
        return explicit
    if os.environ.get("FORENSIC_PERSISTENCE_DISABLED", "").strip() in ("1", "true", "yes"):
        return None
    host = os.environ.get("POSTGRES_HOST", "postgres").strip()
    user = os.environ.get("POSTGRES_USER", "cybertwin").strip()
    password = os.environ.get("POSTGRES_PASSWORD", "cybertwin_pw").strip()
    db = os.environ.get("POSTGRES_FORENSICS_DB", "cybertwin_forensics").strip()
    port = os.environ.get("POSTGRES_PORT", "5432").strip()
    if not all((host, user, db)):
        return None
    return f"postgresql://{user}:{password}@{host}:{port}/{db}"


def sanitize_for_json(obj: Any) -> Any:
    """
    PostgreSQL jsonb rejects NaN/Infinity and non-standard JSON tokens.
    Telemetry may contain numpy scalars or edge floats from ML paths.
    """
    if obj is None or isinstance(obj, (str, bool)):
        return obj
    if isinstance(obj, int) and not isinstance(obj, bool):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return None
        return obj
    if isinstance(obj, dict):
        return {str(k): sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [sanitize_for_json(v) for v in obj]
    if hasattr(obj, "item"):
        try:
            return sanitize_for_json(obj.item())
        except Exception:
            pass
    try:
        return sanitize_for_json(float(obj))
    except (TypeError, ValueError):
        return str(obj)


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Stable UTF-8 bytes for hashing (sorted keys, compact separators)."""
    safe = sanitize_for_json(dict(payload))
    return json.dumps(safe, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def compute_payload_hash(canonical_json_str: str, prev_payload_hash: Optional[str]) -> str:
    """
    payload_hash = SHA256( canonical_json_string || prev_hash_hex_or_empty )
    """
    prev_segment = (prev_payload_hash or "").strip()
    material = canonical_json_str.encode("utf-8") + prev_segment.encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def canonical_forensic_event_type(raw: Optional[str]) -> str:
    """Map simulator labels, AI labels, and variants onto lab taxonomy where possible."""
    if raw is None:
        return "unknown"
    s = str(raw).strip()
    if not s:
        return "unknown"
    key = s.lower().replace(" ", "_").replace("-", "_")

    if key in _CANONICAL_ATTACK_TYPES:
        return _CANONICAL_ATTACK_TYPES[key]

    kl = key.lower()
    if "dos" in kl or "ddos" in kl or "goldeneye" in kl or "slowloris" in kl or "hulk" in kl:
        return "DoS"
    if "patator" in kl or "brute" in kl or "infiltration" in kl:
        return "Unauthorized Access"
    if "spoof" in kl or "mitm" in kl:
        return "Spoofing"
    if "firmware" in kl or "heartbleed" in kl or "cve" in kl:
        return "Firmware Exploit"
    if "eavesdrop" in kl or "sniff" in kl:
        return "Eavesdropping"

    return s


_TS_PATTERN_SPACE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")


def parse_event_timestamp(payload_dict: Mapping[str, Any]) -> datetime:
    """Prefer simulator/client timestamps; otherwise use UTC now."""
    raw = payload_dict.get("timestamp")
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        try:
            if _TS_PATTERN_SPACE.match(text):
                dt = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                return dt
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


class ForensicEvidenceStore:
    """Minimal append-only writer for forensic_events (no schema migrations)."""

    def __init__(self, dsn: Optional[str] = None):
        self._dsn = dsn if dsn is not None else forensic_db_url()
        self._enabled = bool(self._dsn) and psycopg2 is not None
        if not self._enabled:
            if psycopg2 is None:
                logger.warning("forensic_persistence: psycopg2 not installed; skipping DB inserts")
            elif not self._dsn:
                logger.info("forensic_persistence: no DSN configured; skipping DB inserts")

    def record_attack_event(
        self,
        *,
        attack_classification_raw: str,
        mqtt_topic: str,
        payload_dict: Mapping[str, Any],
        detection_source: str,
        extra_context: Optional[Mapping[str, Any]] = None,
        response_snapshot: Optional[Mapping[str, Any]] = None,
        ai_layer_detail: Optional[Mapping[str, Any]] = None,
    ) -> Optional[str]:
        """
        Insert one forensic_events row. Returns forensic_id (UUID str) or None on skip/failure.
        Never raises — MQTT / detection path must stay alive if Postgres is down.
        """
        if not self._enabled or not self._dsn:
            return None

        event_type = canonical_forensic_event_type(attack_classification_raw)
        ts = parse_event_timestamp(payload_dict)

        body: dict[str, Any] = {
            "attack_classification_raw": attack_classification_raw,
            "event_type_canonical": event_type,
            "detection_source": detection_source,
            "mqtt_topic": mqtt_topic,
            "telemetry_snapshot": dict(payload_dict),
        }
        if extra_context:
            body["context"] = dict(extra_context)
        if ai_layer_detail:
            body["ai_detection"] = dict(ai_layer_detail)
        if response_snapshot:
            body["response_snapshot"] = dict(response_snapshot)

        try:
            conn = psycopg2.connect(self._dsn)
        except Exception as e:
            logger.error("forensic_persistence: connect failed: %s", e)
            return None

        fid: Optional[str] = None
        try:
            # Lock + assign monotonic _forensic_chain_index + canonical/hash inside one xact (see module docstring).
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT pg_advisory_xact_lock(%s::bigint)",
                        (_FORENSICS_CHAIN_LOCK_KEY,),
                    )
                    cur.execute(
                        """
                        SELECT COALESCE(MAX((payload_json->>%s)::bigint), -1)
                        FROM forensic_events
                        WHERE payload_json ? %s
                        """,
                        (FORENSIC_CHAIN_INDEX_KEY, FORENSIC_CHAIN_INDEX_KEY),
                    )
                    max_idx_row = cur.fetchone()
                    max_idx: int = int(max_idx_row[0]) if max_idx_row and max_idx_row[0] is not None else -1

                    prev_hash_val: Optional[str]
                    next_idx: int
                    if max_idx >= 0:
                        cur.execute(
                            """
                            SELECT payload_hash
                            FROM forensic_events
                            WHERE (payload_json->>%s)::bigint = %s
                            FOR UPDATE
                            """,
                            (FORENSIC_CHAIN_INDEX_KEY, max_idx),
                        )
                        tip = cur.fetchone()
                        prev_hash_val = tip[0] if tip and tip[0] else None
                        next_idx = max_idx + 1
                    else:
                        cur.execute(
                            """
                            SELECT payload_hash
                            FROM forensic_events
                            ORDER BY ts DESC, forensic_id DESC
                            LIMIT 1
                            FOR UPDATE
                            """
                        )
                        leg = cur.fetchone()
                        prev_hash_val = leg[0] if leg and leg[0] else None
                        next_idx = 0

                    body[FORENSIC_CHAIN_INDEX_KEY] = next_idx

                    canonical_str = canonical_json_bytes(body).decode("utf-8")
                    payload_hash = compute_payload_hash(canonical_str, prev_hash_val)

                    actor_type = (
                        "simulator_declared"
                        if detection_source == "simulator_declared"
                        else "ai_detector"
                    )

                    print("FORENSIC INSERT TRIGGERED")

                    cur.execute(
                        """
                        INSERT INTO forensic_events (
                            ts,
                            event_type,
                            payload_hash,
                            prev_hash,
                            signature,
                            actor_type,
                            actor_user_id_ref,
                            device_id_ref,
                            alert_id_ref,
                            verified_event_id_ref,
                            action_id_ref,
                            payload_json
                        )
                        VALUES (
                            %s,
                            %s,
                            %s,
                            %s,
                            NULL,
                            %s,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            NULL,
                            %s::jsonb
                        )
                        RETURNING forensic_id::text
                        """,
                        (
                            ts,
                            event_type,
                            payload_hash,
                            prev_hash_val,
                            actor_type,
                            canonical_str,
                        ),
                    )
                    inserted = cur.fetchone()
                    fid = inserted[0] if inserted else None
            print("FORENSIC EVENT INSERTED")
            logger.info(
                "forensic_persistence: inserted forensic_id=%s event_type=%s source=%s",
                fid,
                event_type,
                detection_source,
            )
            return fid
        except Exception as e:
            logger.error("forensic_persistence: insert failed: %s", e)
            try:
                conn.rollback()
            except Exception:
                pass
            return None
        finally:
            conn.close()


# Process-wide singleton (c2_server single process)
_store_singleton: Optional[ForensicEvidenceStore] = None


def get_forensic_store() -> ForensicEvidenceStore:
    global _store_singleton
    if _store_singleton is None:
        _store_singleton = ForensicEvidenceStore()
    return _store_singleton


def record_forensic_attack(
    *,
    attack_classification_raw: str,
    mqtt_topic: str,
    payload_dict: Mapping[str, Any],
    detection_source: str,
    enforcer: Optional[Any] = None,
    extra_context: Optional[Mapping[str, Any]] = None,
    ai_layer_detail: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    """After-response snapshot of enforcer state when available."""
    response_snapshot = None
    if enforcer is not None:
        try:
            blocked_ports = getattr(enforcer, "blocked_ports", None)
            ports_serializable: Optional[list[list[Any]]] = None
            if blocked_ports is not None:
                ports_serializable = [list(x) for x in blocked_ports]
            response_snapshot = {
                "blocked_ips": list(getattr(enforcer, "blocked_ips", []) or []),
                "blocked_ports": ports_serializable or [],
            }
        except Exception:
            response_snapshot = None

    return get_forensic_store().record_attack_event(
        attack_classification_raw=attack_classification_raw,
        mqtt_topic=mqtt_topic,
        payload_dict=payload_dict,
        detection_source=detection_source,
        extra_context=extra_context,
        response_snapshot=response_snapshot,
        ai_layer_detail=ai_layer_detail,
    )
