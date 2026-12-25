#!/usr/bin/env python3
"""
CyberTwin — standalone AI / detection accuracy analyzer (read-only).

Computes TP, FP, FN, TN and Accuracy, Precision, Recall, F1, FPR from observational data.

Definitions (as requested for thesis validation):
  TP — attack executed (simulator ground truth) AND system detection recorded
  FN — attack executed but no matching detection within correlation window
  FP — security alert during secure/normal window without matching attack ground truth
  TN — normal telemetry (simulator benign publish) during secure window with no alert

Ground truth (attacks / normal) — merged incident view:
  - Docker simulator logs (attack publishes, emoji-optional)
  - PostgreSQL forensic_events: telemetry_snapshot.timestamp (attack execution time)
  - C2 docker logs: simulator attack-publish lines when present (not Declared/Confirmed)
  - Deduped to one incident per (topic, attack_type) per burst window

Detections (positive):
  - cybertwin-c2: Declared / Confirmed lines
  - PostgreSQL: mqtt_bridge attack alerts + forensic_events (canonical types)

Does NOT modify AI, Docker, simulators, or forensic chain.

Usage:
  cd infra/scripts
  $env:POSTGRES_HOST = "localhost"

  # After attack lab (~2 min) + optional secure lab baseline
  python analyze_detection_accuracy.py --attack-since 30m --secure-since 30m

  python analyze_detection_accuracy.py --attack-since 1h --export-json accuracy.json

  # Attack lab only (TN/FP need --secure-since or reported as N/A)
  python analyze_detection_accuracy.py --attack-since 30m
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None  # type: ignore[misc, assignment]

ATTACK_TYPES = (
    "DoS",
    "Unauthorized Access",
    "Spoofing",
    "Firmware Exploit",
    "Eavesdropping",
)

_RAW_TO_CANONICAL = {
    "dos": "DoS",
    "ddos": "DoS",
    "unauthorized": "Unauthorized Access",
    "unauthorized_access": "Unauthorized Access",
    "spoofing": "Spoofing",
    "firmware": "Firmware Exploit",
    "firmware_exploit": "Firmware Exploit",
    "eavesdropping": "Eavesdropping",
}

# Attack lab topic -> expected attack type (docker-compose.attacks.yml)
TOPIC_TO_ATTACK: dict[str, str] = {
    "cybertwin/lock/main/state": "DoS",
    "cybertwin/lock/garage/state": "Unauthorized Access",
    "cybertwin/camera/indoor/state": "Spoofing",
    "cybertwin/thermostat1/state": "Firmware Exploit",
    "cybertwin/sensor/motion/state": "Eavesdropping",
}

DEVICE_NAME_TO_ATTACK: dict[str, str] = {
    "lock.main": "DoS",
    "lock.garage": "Unauthorized Access",
    "camera.indoor": "Spoofing",
    "thermostat1": "Firmware Exploit",
    "sensor.motion": "Eavesdropping",
}

# Bridge attack alert message hints
_ALERT_ATTACK_HINTS: list[tuple[str, str]] = [
    ("sim_lock_dos", "DoS"),
    ("unauthorized access", "Unauthorized Access"),
    ("sim_cam_spoof", "Spoofing"),
    ("firmware", "Firmware Exploit"),
    ("eavesdropping", "Eavesdropping"),
]

_DOCKER_TS = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(?:\w+\s+\w+\s+)?(.*)$"
)
_PLAIN_TS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$")
# Attack publish: optional emoji + topic + [attack_type] (aligned with analyze_performance_metrics.py)
_RE_SIM_ATTACK = re.compile(
    r"[\U0001f534\U0001f7e2]?\s*.*?[→\-\>]\s*(cybertwin/[^\s]+)\s*\[([\w_]+)\]",
)
# Legacy: red circle required
_RE_ATTACK_PUB = re.compile(
    r"[\U0001f534].*?[→\-\>]\s*(cybertwin/[^\s]+)(?:\s*\[([\w_]+)\])?",
)
# Normal: green circle + topic (secure / benign publishes)
_RE_NORMAL_PUB = re.compile(
    r"[\U0001f7e2].*?[→\-\>]\s*(cybertwin/[^\s]+)",
)
# Fallback without emoji (encoding-safe log copies)
_RE_ATTACK_PLAIN = re.compile(
    r"(?:status|Mode).*Attack|Mode:\s*(dos|unauthorized|spoofing|firmware|eavesdropping)",
    re.I,
)
_RE_LINE_TOPIC = re.compile(r"(cybertwin/[a-z0-9_/]+)", re.I)
_RE_DECLARED = re.compile(r"Declared\s+(\S+)\s+on\s+(cybertwin/[^\s\.]+)", re.I)
_RE_CONFIRMED = re.compile(r"Confirmed\s+(\S+)\s+on\s+(cybertwin/[^\s\.]+)", re.I)


def canonical_attack_type(raw: Optional[str]) -> str:
    if not raw:
        return "Unknown"
    key = str(raw).strip().lower().replace(" ", "_").replace("-", "_")
    if key in _RAW_TO_CANONICAL:
        return _RAW_TO_CANONICAL[key]
    for label in ATTACK_TYPES:
        if label.lower().replace(" ", "_") in key or key in label.lower():
            return label
    return str(raw).strip()


def parse_simulator_timestamp(raw: Any) -> Optional[datetime]:
    """Parse telemetry_snapshot.timestamp from forensic payloads or sim logs."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", text):
            return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def parse_ts(prefix: str) -> Optional[datetime]:
    text = prefix.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    elif "+" not in text and "T" in text:
        text = text + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        try:
            dt = datetime.strptime(prefix.strip(), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            return None


def _since_disabled(since: str) -> bool:
    """Treat 0 / off / none / skip / empty as 'do not use this window'."""
    return since.strip().lower() in ("", "0", "off", "none", "skip", "false", "no")


def parse_since(since: str) -> datetime:
    since = since.strip().lower()
    now = datetime.now(timezone.utc)
    m = re.match(r"^(\d+)(m|h|d)$", since)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
        return now - delta
    dt = parse_ts(since)
    if dt:
        return dt
    raise ValueError(f"Cannot parse --since value: {since!r}")


def parse_since_optional(since: str) -> Optional[datetime]:
    if _since_disabled(since):
        return None
    return parse_since(since)


@dataclass
class GroundTruthAttack:
    at: datetime
    topic: str
    attack_type: str
    source: str = "simulator"


@dataclass
class GroundTruthNormal:
    at: datetime
    topic: str
    source: str = "simulator"


@dataclass
class Detection:
    at: datetime
    topic: str
    attack_type: str
    channel: str  # c2_declared, c2_confirmed, alert, forensic
    ai_path: bool = False


@dataclass
class ConfusionCounts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    matched_pairs: list[str] = field(default_factory=list)
    fn_details: list[str] = field(default_factory=list)
    fp_details: list[str] = field(default_factory=list)

    def add(self, other: "ConfusionCounts") -> None:
        self.tp += other.tp
        self.fp += other.fp
        self.fn += other.fn
        self.tn += other.tn
        self.matched_pairs.extend(other.matched_pairs)
        self.fn_details.extend(other.fn_details)
        self.fp_details.extend(other.fp_details)


def registry_dsn() -> Optional[str]:
    explicit = os.environ.get("DATABASE_URL", "").strip()
    if explicit:
        return explicit
    host = os.environ.get("POSTGRES_HOST", "localhost").strip()
    user = os.environ.get("POSTGRES_USER", "cybertwin").strip()
    password = os.environ.get("POSTGRES_PASSWORD", "cybertwin_pw").strip()
    db = os.environ.get("POSTGRES_DB", "cybertwin_registry").strip()
    port = os.environ.get("POSTGRES_PORT", "5432").strip()
    if not all((host, user, db)):
        return None
    return f"postgresql://{user}:{password}@{host}:{port}/{db}"


def forensics_dsn() -> Optional[str]:
    explicit = os.environ.get("FORENSICS_DATABASE_URL", "").strip()
    if explicit:
        return explicit
    host = os.environ.get("POSTGRES_HOST", "localhost").strip()
    user = os.environ.get("POSTGRES_USER", "cybertwin").strip()
    password = os.environ.get("POSTGRES_PASSWORD", "cybertwin_pw").strip()
    db = os.environ.get("POSTGRES_FORENSICS_DB", "cybertwin_forensics").strip()
    port = os.environ.get("POSTGRES_PORT", "5432").strip()
    if not all((host, user, db)):
        return None
    return f"postgresql://{user}:{password}@{host}:{port}/{db}"


def fetch_docker_logs(container: str, since: Optional[str]) -> list[str]:
    cmd = ["docker", "logs", "-t", container]
    if since:
        cmd.extend(["--since", since])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        print(f"WARNING: docker logs {container}: {e}", file=sys.stderr)
        return []
    return ((proc.stdout or "") + (proc.stderr or "")).splitlines()


def _ground_truth_from_attack_line(
    at: datetime, topic: str, raw_type: str, source: str
) -> Optional[GroundTruthAttack]:
    atype = canonical_attack_type(raw_type) if raw_type else TOPIC_TO_ATTACK.get(topic, "Unknown")
    if atype not in ATTACK_TYPES:
        atype = TOPIC_TO_ATTACK.get(topic, atype)
    if atype in ATTACK_TYPES:
        return GroundTruthAttack(at, topic, atype, source)
    return None


def parse_simulator_logs(lines: list[str], label: str) -> tuple[list[GroundTruthAttack], list[GroundTruthNormal]]:
    attacks: list[GroundTruthAttack] = []
    normals: list[GroundTruthNormal] = []
    for line in lines:
        m = _DOCKER_TS.match(line) or _PLAIN_TS.match(line)
        if not m:
            continue
        at = parse_ts(m.group(1))
        if not at:
            continue
        msg = m.group(2)
        sm = _RE_SIM_ATTACK.search(msg)
        if sm:
            gt = _ground_truth_from_attack_line(
                at, sm.group(1), sm.group(2), "simulator_log"
            )
            if gt:
                attacks.append(gt)
            continue
        am = _RE_ATTACK_PUB.search(msg)
        if am:
            gt = _ground_truth_from_attack_line(
                at, am.group(1), am.group(2) or "", "simulator_log"
            )
            if gt:
                attacks.append(gt)
            continue
        if _RE_ATTACK_PLAIN.search(msg):
            tm = _RE_LINE_TOPIC.search(msg)
            if tm:
                topic = tm.group(1)
                atype = TOPIC_TO_ATTACK.get(topic, "Unknown")
                if atype in ATTACK_TYPES:
                    attacks.append(GroundTruthAttack(at, topic, atype, "simulator_log"))
            continue
        nm = _RE_NORMAL_PUB.search(msg)
        if nm:
            topic = nm.group(1)
            if topic in TOPIC_TO_ATTACK:
                normals.append(GroundTruthNormal(at, topic, label))
    return attacks, normals


def parse_c2_ground_truth(lines: list[str]) -> list[GroundTruthAttack]:
    """Attack execution lines in C2 container logs (sim publish echo), not Declared/Confirmed."""
    out: list[GroundTruthAttack] = []
    for line in lines:
        m = _DOCKER_TS.match(line) or _PLAIN_TS.match(line)
        if not m:
            continue
        at = parse_ts(m.group(1))
        if not at:
            continue
        msg = m.group(2)
        sm = _RE_SIM_ATTACK.search(msg)
        if sm:
            gt = _ground_truth_from_attack_line(
                at, sm.group(1), sm.group(2), "c2_log_publish"
            )
            if gt:
                out.append(gt)
    return out


def load_forensic_ground_truth(since_dt: datetime) -> list[GroundTruthAttack]:
    """Attack execution time from forensic telemetry_snapshot (not forensic insert ts)."""
    if psycopg2 is None:
        return []
    dsn = forensics_dsn()
    if not dsn:
        return []
    out: list[GroundTruthAttack] = []
    try:
        conn = psycopg2.connect(dsn)
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """
                    SELECT event_type, ts, payload_json
                    FROM forensic_events
                    WHERE ts >= %s
                      AND event_type = ANY(%s)
                      AND payload_json ? '_forensic_chain_index'
                    ORDER BY ts ASC
                    """,
                    (since_dt, list(ATTACK_TYPES)),
                )
                for row in cur.fetchall():
                    payload = row["payload_json"] or {}
                    if isinstance(payload, str):
                        payload = json.loads(payload)
                    topic = str(payload.get("mqtt_topic") or "").strip()
                    snap = payload.get("telemetry_snapshot") or {}
                    if isinstance(snap, str):
                        try:
                            snap = json.loads(snap)
                        except json.JSONDecodeError:
                            snap = {}
                    raw_attack = (
                        snap.get("attack_type")
                        or payload.get("attack_classification_raw")
                        or row["event_type"]
                    )
                    at = parse_simulator_timestamp(snap.get("timestamp"))
                    if at is None:
                        continue
                    gt = _ground_truth_from_attack_line(
                        at, topic, str(raw_attack), "forensic_snapshot"
                    )
                    if gt:
                        out.append(gt)
        conn.close()
    except Exception as e:
        print(f"WARNING: forensic ground-truth query failed: {e}", file=sys.stderr)
    return out


_GT_SOURCE_PRIORITY = {
    "simulator_log": 0,
    "forensic_snapshot": 1,
    "c2_log_publish": 2,
}


def dedupe_ground_truth(
    attacks: list[GroundTruthAttack], gap_sec: float
) -> list[GroundTruthAttack]:
    """One incident per (topic, attack_type) per burst; prefer simulator > forensic > c2 log."""
    if not attacks:
        return []
    attacks = sorted(attacks, key=lambda a: a.at)
    clusters: list[list[GroundTruthAttack]] = []
    for a in attacks:
        key = (a.topic, a.attack_type)
        placed = False
        for cl in clusters:
            rep = cl[0]
            if (rep.topic, rep.attack_type) != key:
                continue
            if (a.at - cl[-1].at).total_seconds() < gap_sec:
                cl.append(a)
                placed = True
                break
        if not placed:
            clusters.append([a])
    out: list[GroundTruthAttack] = []
    for cl in clusters:
        best = min(
            cl,
            key=lambda x: (_GT_SOURCE_PRIORITY.get(x.source, 99), x.at),
        )
        out.append(best)
    return sorted(out, key=lambda a: a.at)


def build_merged_ground_truth(
    sim_attacks: list[GroundTruthAttack],
    forensic_attacks: list[GroundTruthAttack],
    c2_attacks: list[GroundTruthAttack],
    gap_sec: float,
) -> tuple[list[GroundTruthAttack], dict[str, int]]:
    """Merge GT sources; return deduped list and raw counts per source."""
    counts = {
        "simulator_log_raw": len(sim_attacks),
        "forensic_snapshot_raw": len(forensic_attacks),
        "c2_log_publish_raw": len(c2_attacks),
    }
    merged = dedupe_ground_truth(
        sim_attacks + forensic_attacks + c2_attacks, gap_sec
    )
    counts["merged_incidents"] = len(merged)
    return merged, counts


def parse_c2_logs(lines: list[str]) -> list[Detection]:
    out: list[Detection] = []
    for line in lines:
        m = _DOCKER_TS.match(line) or _PLAIN_TS.match(line)
        if not m:
            continue
        at = parse_ts(m.group(1))
        if not at:
            continue
        msg = m.group(2)
        dm = _RE_DECLARED.search(msg)
        if dm:
            topic = dm.group(2)
            atype = canonical_attack_type(dm.group(1))
            if atype not in ATTACK_TYPES:
                atype = TOPIC_TO_ATTACK.get(topic, atype)
            out.append(Detection(at, topic, atype, "c2_declared", ai_path=False))
            continue
        cm = _RE_CONFIRMED.search(msg)
        if cm:
            topic = cm.group(2)
            atype = canonical_attack_type(cm.group(1))
            if atype not in ATTACK_TYPES:
                atype = TOPIC_TO_ATTACK.get(topic, atype)
            out.append(Detection(at, topic, atype, "c2_confirmed", ai_path=True))
    return out


def attack_type_from_alert_message(message: str, device_name: str) -> str:
    low = (message or "").lower()
    for hint, atype in _ALERT_ATTACK_HINTS:
        if hint in low:
            return atype
    return DEVICE_NAME_TO_ATTACK.get(device_name, "Unknown")


def load_postgres_detections(since_dt: datetime) -> list[Detection]:
    if psycopg2 is None:
        return []
    detections: list[Detection] = []
    reg = registry_dsn()
    if reg:
        try:
            conn = psycopg2.connect(reg)
            with conn:
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                    cur.execute(
                        """
                        SELECT a.id, a.created_at, a.message, a.type, a.source, d.name AS device_name
                        FROM alerts a
                        JOIN devices d ON d.id = a.device_id
                        WHERE a.created_at >= %s
                          AND a.source = 'mqtt_bridge'
                          AND a.type = 'security'
                        ORDER BY a.created_at ASC
                        """,
                        (since_dt,),
                    )
                    for row in cur.fetchall():
                        msg = str(row.get("message") or "")
                        if not any(h in msg.lower() for h, _ in _ALERT_ATTACK_HINTS):
                            continue
                        at = row["created_at"]
                        if isinstance(at, datetime):
                            if at.tzinfo is None:
                                at = at.replace(tzinfo=timezone.utc)
                            at = at.astimezone(timezone.utc)
                        else:
                            continue
                        dname = str(row.get("device_name") or "")
                        atype = attack_type_from_alert_message(msg, dname)
                        topic = next(
                            (t for t, a in TOPIC_TO_ATTACK.items() if DEVICE_NAME_TO_ATTACK.get(dname) == a),
                            "",
                        )
                        detections.append(
                            Detection(at, topic, atype, "alert", ai_path=False)
                        )
            conn.close()
        except Exception as e:
            print(f"WARNING: registry alerts query failed: {e}", file=sys.stderr)

    forensics = forensics_dsn()
    if forensics:
        try:
            conn = psycopg2.connect(forensics)
            with conn:
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                    cur.execute(
                        """
                        SELECT ts, event_type, payload_json
                        FROM forensic_events
                        WHERE ts >= %s AND event_type = ANY(%s)
                        ORDER BY ts ASC
                        """,
                        (since_dt, list(ATTACK_TYPES)),
                    )
                    for row in cur.fetchall():
                        payload = row["payload_json"] or {}
                        if isinstance(payload, str):
                            payload = json.loads(payload)
                        topic = str(payload.get("mqtt_topic") or "")
                        src = str(payload.get("detection_source") or "")
                        at = row["ts"]
                        if isinstance(at, datetime):
                            if at.tzinfo is None:
                                at = at.replace(tzinfo=timezone.utc)
                            at = at.astimezone(timezone.utc)
                        else:
                            continue
                        atype = canonical_attack_type(row["event_type"])
                        detections.append(
                            Detection(
                                at,
                                topic,
                                atype,
                                "forensic",
                                ai_path=(src == "ai_detection"),
                            )
                        )
            conn.close()
        except Exception as e:
            print(f"WARNING: forensics query failed: {e}", file=sys.stderr)
    return detections


def dedupe_detections(detections: list[Detection], gap_sec: float = 10.0) -> list[Detection]:
    """Keep earliest detection per topic+type within gap (multiple channels = one positive)."""
    detections = sorted(detections, key=lambda d: d.at)
    kept: list[Detection] = []
    last_key: dict[tuple[str, str], datetime] = {}
    for d in detections:
        key = (d.topic or d.attack_type, d.attack_type)
        prev = last_key.get(key)
        if prev and (d.at - prev).total_seconds() < gap_sec:
            continue
        kept.append(d)
        last_key[key] = d.at
    return kept


def match_attacks(
    ground_truth: list[GroundTruthAttack],
    detections: list[Detection],
    window_sec: float,
) -> ConfusionCounts:
    counts = ConfusionCounts()
    used_det: set[int] = set()

    for i, gt in enumerate(ground_truth):
        best_j: Optional[int] = None
        best_delta = window_sec + 1.0
        for j, det in enumerate(detections):
            if j in used_det:
                continue
            if det.attack_type != gt.attack_type:
                continue
            if gt.topic and det.topic and gt.topic != det.topic:
                continue
            delta = abs((det.at - gt.at).total_seconds())
            if delta <= window_sec and delta < best_delta:
                best_delta = delta
                best_j = j
        if best_j is not None:
            counts.tp += 1
            used_det.add(best_j)
            det = detections[best_j]
            counts.matched_pairs.append(
                f"TP {gt.attack_type} @ {gt.topic} | GT {gt.at.isoformat()} -> {det.channel} {det.at.isoformat()}"
            )
        else:
            counts.fn += 1
            counts.fn_details.append(
                f"FN {gt.attack_type} @ {gt.topic} | GT {gt.at.isoformat()} (no detection within {window_sec}s)"
            )

    return counts


def score_secure_normals(
    normals: list[GroundTruthNormal],
    detections: list[Detection],
    alert_window_sec: float,
) -> ConfusionCounts:
    counts = ConfusionCounts()
    for norm in normals:
        fired = False
        for det in detections:
            if norm.topic and det.topic and norm.topic != det.topic:
                continue
            if abs((det.at - norm.at).total_seconds()) <= alert_window_sec:
                fired = True
                break
        if fired:
            counts.fp += 1
            counts.fp_details.append(
                f"FP @ {norm.topic} | normal {norm.at.isoformat()} (attack alert nearby)"
            )
        else:
            counts.tn += 1
    return counts


def pct(num: float) -> str:
    return f"{num * 100:.2f}%"


def safe_div(num: float, den: float) -> float:
    return num / den if den > 0 else 0.0


def metrics_from_counts(c: ConfusionCounts) -> dict[str, float]:
    total = c.tp + c.fp + c.fn + c.tn
    acc = safe_div(c.tp + c.tn, total)
    prec = safe_div(c.tp, c.tp + c.fp)
    rec = safe_div(c.tp, c.tp + c.fn)
    f1 = safe_div(2 * prec * rec, prec + rec)
    fpr = safe_div(c.fp, c.fp + c.tn)
    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "total": float(total),
    }


def print_academic_report(
    overall: ConfusionCounts,
    by_type: dict[str, ConfusionCounts],
    ai_counts: ConfusionCounts,
    args: argparse.Namespace,
    gt_attack_n: int,
    gt_normal_n: int,
    det_n: int,
    gt_source_counts: Optional[dict[str, int]] = None,
) -> dict[str, Any]:
    attack_den = overall.tp + overall.fn
    secure_den = overall.tn + overall.fp
    has_attack_phase = attack_den > 0
    has_secure_phase = secure_den > 0
    m = metrics_from_counts(overall) if (has_attack_phase and has_secure_phase) else metrics_from_counts(
        ConfusionCounts(tp=overall.tp, fp=overall.fp, fn=overall.fn, tn=overall.tn)
    )

    print("")
    print("=" * 64)
    print("CyberTwin — AI Detection Accuracy Validation (observational)")
    print("=" * 64)
    print(f"Attack window (--attack-since): {args.attack_since or 'disabled'}")
    print(f"Secure window (--secure-since):  {args.secure_since or 'disabled'}")
    print(f"Correlation window:            {args.match_window_sec}s")
    print(f"Ground-truth attack incidents: {gt_attack_n}")
    if gt_source_counts:
        print(
            f"  simulator log lines (raw):   {gt_source_counts.get('simulator_log_raw', 0)}"
        )
        print(
            f"  forensic snapshots (raw):    {gt_source_counts.get('forensic_snapshot_raw', 0)}"
        )
        print(
            f"  C2 log attack publishes(raw):{gt_source_counts.get('c2_log_publish_raw', 0)}"
        )
        print(
            f"  merged after dedupe:         {gt_source_counts.get('merged_incidents', gt_attack_n)}"
        )
    print(f"Ground-truth normal (sim):     {gt_normal_n}")
    print(f"Unique detections (deduped):   {det_n}")
    print("")
    print("Confusion matrix (lab definitions)")
    print("-" * 64)
    print(f"  TP (True Positives)   = {overall.tp}")
    print(f"  FP (False Positives)  = {overall.fp}")
    print(f"  FN (False Negatives)  = {overall.fn}")
    print(f"  TN (True Negatives)   = {overall.tn}")
    print("")
    print("Aggregate metrics")
    print("-" * 64)
    if has_attack_phase and has_secure_phase:
        print(f"  Accuracy            = {pct(m['accuracy'])}")
    elif has_secure_phase and not has_attack_phase:
        print(f"  Accuracy            = n/a (secure-only window; no attack ground truth)")
        print(f"  Secure TN rate      = {pct(safe_div(overall.tn, secure_den))} ({overall.tn}/{secure_den} normal samples without alert)")
    elif has_attack_phase:
        m_attack = metrics_from_counts(ConfusionCounts(tp=overall.tp, fp=overall.fp, fn=overall.fn, tn=0))
        print(f"  Accuracy            = n/a (attack-only window)")
        print(f"  Precision           = {pct(m_attack['precision'])}")
        print(f"  Recall              = {pct(m_attack['recall'])}")
        print(f"  F1-Score            = {pct(m_attack['f1_score'])}")
    else:
        print("  No samples in window — see warnings above.")
    if has_attack_phase:
        m_atk = metrics_from_counts(ConfusionCounts(tp=overall.tp, fp=overall.fp, fn=overall.fn, tn=0))
        print(f"  Precision (attacks)   = {pct(m_atk['precision'])}")
        print(f"  Recall (attacks)      = {pct(m_atk['recall'])}")
        print(f"  F1-Score (attacks)    = {pct(m_atk['f1_score'])}")
    if has_secure_phase:
        print(f"  False Positive Rate = {pct(safe_div(overall.fp, secure_den))}")
    print("")

    if any(by_type[t].tp + by_type[t].fn > 0 for t in ATTACK_TYPES):
        print("Per attack type (Attack Lab)")
        print("-" * 64)
        for atype in ATTACK_TYPES:
            c = by_type[atype]
            if c.tp + c.fn == 0 and c.fp == 0 and c.tn == 0:
                continue
            mm = metrics_from_counts(c)
            print(f"  {atype}:")
            print(f"    TP={c.tp} FP={c.fp} FN={c.fn} TN={c.tn} | Recall={pct(mm['recall'])} Precision={pct(mm['precision'])}")
        print("")

    ai_m = metrics_from_counts(ai_counts)
    print("AI path subset (C2 Confirmed + forensic detection_source=ai_detection)")
    print("-" * 64)
    print(f"  TP={ai_counts.tp} FN={ai_counts.fn} (secure TN/FP not split for AI-only)")
    print(f"  Recall={pct(ai_m['recall'])}  Precision={pct(ai_m['precision'])}  F1={pct(ai_m['f1_score'])}")
    print("")
    print("Thesis notes:")
    print("  - GT merges simulator logs + forensic telemetry_snapshot.time + C2 publish echoes.")
    print("  - Declared/Confirmed are detections only, not ground truth.")
    print("  - Recall is per merged incident (topic+type); run start_attack_lab.ps1 before analysis.")
    print("  - TN/FP require secure baseline (start_secure_lab.ps1) with --secure-since.")
    print("=" * 64)
    print("")

    if args.verbose and overall.fn_details:
        print("Sample FN (first 10):")
        for line in overall.fn_details[:10]:
            print(f"  {line}")
        print("")
    if args.verbose and overall.fp_details:
        print("Sample FP (first 10):")
        for line in overall.fp_details[:10]:
            print(f"  {line}")
        print("")

    return {
        "confusion": {"tp": overall.tp, "fp": overall.fp, "fn": overall.fn, "tn": overall.tn},
        "metrics": {k: round(v, 6) for k, v in m.items()},
        "per_attack_type": {
            t: {
                "tp": by_type[t].tp,
                "fp": by_type[t].fp,
                "fn": by_type[t].fn,
                "tn": by_type[t].tn,
                "metrics": {k: round(v, 6) for k, v in metrics_from_counts(by_type[t]).items()},
            }
            for t in ATTACK_TYPES
        },
        "ai_subset": {
            "tp": ai_counts.tp,
            "fn": ai_counts.fn,
            "metrics": {k: round(v, 6) for k, v in ai_m.items()},
        },
        "ground_truth_sources": gt_source_counts or {},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberTwin detection accuracy (read-only).")
    parser.add_argument(
        "--attack-since",
        default="30m",
        help="Attack lab window (30m, 2h). Use 0/off/none to skip attack phase.",
    )
    parser.add_argument(
        "--secure-since",
        default="",
        help="Secure/normal window for TN & FP (e.g. 30m). Empty or 0 = skip secure scoring.",
    )
    parser.add_argument("--match-window-sec", type=float, default=120.0, help="GT/detection match window")
    parser.add_argument(
        "--gt-dedupe-sec",
        type=float,
        default=120.0,
        help="Merge GT lines into one incident per topic+type within this gap",
    )
    parser.add_argument("--secure-alert-window-sec", type=float, default=60.0, help="Normal+alert FP window")
    parser.add_argument("--c2-container", default="cybertwin-c2")
    parser.add_argument(
        "--simulator-containers",
        default="iot-lock,iot-lock-garage,iot-cam-in,iot-therm1,iot-motion",
    )
    parser.add_argument("--source", choices=("both", "docker", "postgres"), default="both")
    parser.add_argument("--export-json", default="")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    attack_since_dt = parse_since_optional(args.attack_since)
    secure_since_dt = parse_since_optional(args.secure_since)

    sim_names = [s.strip() for s in args.simulator_containers.split(",") if s.strip()]

    sim_gt_raw: list[GroundTruthAttack] = []
    forensic_gt_raw: list[GroundTruthAttack] = []
    c2_gt_raw: list[GroundTruthAttack] = []
    gt_attacks: list[GroundTruthAttack] = []
    gt_normals: list[GroundTruthNormal] = []
    detections: list[Detection] = []
    gt_source_counts: dict[str, int] = {}

    attack_since_str = args.attack_since if attack_since_dt else None
    secure_since_str = args.secure_since if secure_since_dt else None

    if args.source in ("both", "docker"):
        for name in sim_names:
            if attack_since_str:
                lines = fetch_docker_logs(name, attack_since_str)
                a, _ = parse_simulator_logs(lines, name)
                sim_gt_raw.extend(a)
            if secure_since_str:
                lines = fetch_docker_logs(name, secure_since_str)
                _, n = parse_simulator_logs(lines, name)
                gt_normals.extend(n)

        if attack_since_str:
            c2_lines = fetch_docker_logs(args.c2_container, attack_since_str)
            detections.extend(parse_c2_logs(c2_lines))
            c2_gt_raw.extend(parse_c2_ground_truth(c2_lines))

    if args.source in ("both", "postgres") and attack_since_dt:
        forensic_gt_raw.extend(load_forensic_ground_truth(attack_since_dt))
        detections.extend(load_postgres_detections(attack_since_dt))

    if attack_since_dt:
        gt_attacks, gt_source_counts = build_merged_ground_truth(
            sim_gt_raw, forensic_gt_raw, c2_gt_raw, args.gt_dedupe_sec
        )

    if secure_since_dt and args.source in ("both", "postgres"):
        detections_secure = load_postgres_detections(secure_since_dt)
        # secure-phase detections used only for FP check (merged later for secure scoring)
    else:
        detections_secure = []

    detections = dedupe_detections(detections)
    detections_secure_deduped = dedupe_detections(detections_secure) if secure_since_dt else []

    overall = ConfusionCounts()
    by_type = {t: ConfusionCounts() for t in ATTACK_TYPES}

    if detections and not gt_attacks:
        print(
            f"NOTE: {len(detections)} detection(s) but 0 merged attack incidents in GT "
            "(attack lab stopped, simulators paused OFF, or empty --attack-since window).",
            file=sys.stderr,
        )

    if gt_attacks:
        attack_counts = match_attacks(gt_attacks, detections, args.match_window_sec)
        overall.add(attack_counts)
        for atype in ATTACK_TYPES:
            sub_gt = [g for g in gt_attacks if g.attack_type == atype]
            if sub_gt:
                by_type[atype] = match_attacks(sub_gt, detections, args.match_window_sec)
    elif attack_since_dt:
        print(
            "WARNING: No attack ground-truth after merging sim + forensic + C2 publish logs.\n"
            "         Run: cd infra && .\\start_attack_lab.ps1 — wait 60-90s — re-run this script.",
            file=sys.stderr,
        )

    if gt_normals and secure_since_dt:
        secure_counts = score_secure_normals(
            gt_normals, detections_secure_deduped or detections, args.secure_alert_window_sec
        )
        overall.add(secure_counts)
        for atype in ATTACK_TYPES:
            by_type[atype].tn += 0  # normals are not per attack type in taxonomy
    elif args.secure_since.strip():
        print(
            "WARNING: No normal ground-truth (no green-circle benign lines).\n"
            "         Run: cd infra && .\\start_secure_lab.ps1 — wait 60s — re-run with --secure-since 15m",
            file=sys.stderr,
        )
    else:
        print(
            "NOTE: TN/FP skipped — pass --secure-since after running start_secure_lab.ps1.",
            file=sys.stderr,
        )

    ai_detections = [d for d in detections if d.ai_path]
    ai_counts = match_attacks(gt_attacks, ai_detections, args.match_window_sec) if gt_attacks else ConfusionCounts()

    report = print_academic_report(
        overall,
        by_type,
        ai_counts,
        args,
        len(gt_attacks),
        len(gt_normals),
        len(detections),
        gt_source_counts,
    )

    if args.export_json:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "parameters": vars(args),
            "report": report,
        }
        with open(args.export_json, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        print(f"Exported: {args.export_json}")

    return 0 if (overall.tp + overall.tn) > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
