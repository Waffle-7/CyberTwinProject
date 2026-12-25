#!/usr/bin/env python3
"""
CyberTwin — standalone Performance Metrics analyzer (read-only).

Measures detection and mitigation latency from:
  - Docker logs: cybertwin-c2 (and optionally IoT simulators for attack start / OFF)
  - PostgreSQL: cybertwin_forensics.forensic_events

Does NOT modify AI, Docker, detection, or forensic chain behavior.

Usage (from repo root or infra/scripts):
  python analyze_performance_metrics.py
  python analyze_performance_metrics.py --since 30m
  python analyze_performance_metrics.py --source postgres --since 2h
  python analyze_performance_metrics.py --source docker --c2-container cybertwin-c2
  python analyze_performance_metrics.py --export-json results.json

Environment (Postgres, same as other infra scripts):
  POSTGRES_HOST, POSTGRES_PORT, POSTGRES_USER, POSTGRES_PASSWORD,
  POSTGRES_FORENSICS_DB (default: cybertwin_forensics)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None  # type: ignore[misc, assignment]

# Canonical lab taxonomy (aligned with forensic_persistence.py)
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


# --- Docker log line parsing (docker logs -t) ---------------------------------

# 2026-05-20T20:36:47.123456789Z message  OR  2026-05-20T20:36:47.123456789Z stdout F message
_DOCKER_TS = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(?:\w+\s+\w+\s+)?(.*)$"
)
# Fallback: no docker -t prefix
_PLAIN_TS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$")

_RE_DECLARED = re.compile(
    r"Declared\s+(\S+)\s+on\s+(cybertwin/[^\s\.]+)",
    re.I,
)
_RE_CONFIRMED = re.compile(
    r"Confirmed\s+(\S+)\s+on\s+(cybertwin/[^\s\.]+)",
    re.I,
)
_RE_BLOCKED = re.compile(r"BLOCKED:\s*([\d.]+)", re.I)
_RE_RATE = re.compile(r"RATE\s+LIMITED:\s*([\d.]+)", re.I)
_RE_FORENSIC_TRIG = re.compile(r"FORENSIC\s+INSERT\s+TRIGGERED", re.I)
_RE_FORENSIC_DONE = re.compile(r"FORENSIC\s+EVENT\s+INSERTED", re.I)
_RE_SIM_ATTACK = re.compile(
    r"[\U0001f534\U0001f7e2]?\s*.*?[→\-\>]\s*(cybertwin/[^\s]+)\s*\[(\w+)\]",
)
_RE_OFF = re.compile(
    r"Control\s+command\s+received\s+on\s+(cybertwin/[^\s]+/control):\s*OFF",
    re.I,
)


def parse_log_timestamp(prefix: str) -> Optional[datetime]:
    text = prefix.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    elif "+" not in text and text.count("-") >= 2:
        text = text + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def parse_simulator_timestamp(raw: Any) -> Optional[datetime]:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", text):
            dt = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            return dt
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


@dataclass
class TimelineEvent:
    kind: str  # attack_publish, declared, confirmed, blocked, rate_limited, forensic_trigger, forensic_inserted, off
    at: datetime
    topic: str = ""
    attack_raw: str = ""
    detail: str = ""


@dataclass
class AttackIncident:
    attack_type: str
    topic: str
    attack_start: Optional[datetime] = None
    detected_at: Optional[datetime] = None
    first_mitigation_at: Optional[datetime] = None
    off_at: Optional[datetime] = None
    mitigation_actions: list[str] = field(default_factory=list)
    source: str = "merged"
    forensic_id: Optional[str] = None

    @property
    def detection_time_sec(self) -> Optional[float]:
        if self.attack_start and self.detected_at:
            return max(0.0, (self.detected_at - self.attack_start).total_seconds())
        return None

    @property
    def response_time_sec(self) -> Optional[float]:
        if self.detected_at and self.first_mitigation_at:
            return max(0.0, (self.first_mitigation_at - self.detected_at).total_seconds())
        return None


def parse_docker_log_lines(lines: list[str], source_label: str) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    for line in lines:
        line = line.rstrip("\n\r")
        if not line.strip():
            continue
        m = _DOCKER_TS.match(line) or _PLAIN_TS.match(line)
        if not m:
            continue
        at = parse_log_timestamp(m.group(1))
        if at is None:
            continue
        msg = m.group(2)

        dm = _RE_DECLARED.search(msg)
        if dm:
            events.append(
                TimelineEvent("declared", at, dm.group(2), dm.group(1), source_label)
            )
            continue
        cm = _RE_CONFIRMED.search(msg)
        if cm:
            events.append(
                TimelineEvent("confirmed", at, cm.group(2), cm.group(1), source_label)
            )
            continue
        if _RE_BLOCKED.search(msg):
            events.append(TimelineEvent("blocked", at, detail=source_label))
            continue
        if _RE_RATE.search(msg):
            events.append(TimelineEvent("rate_limited", at, detail=source_label))
            continue
        if _RE_FORENSIC_TRIG.search(msg):
            events.append(TimelineEvent("forensic_trigger", at, detail=source_label))
            continue
        if _RE_FORENSIC_DONE.search(msg):
            events.append(TimelineEvent("forensic_inserted", at, detail=source_label))
            continue
        sm = _RE_SIM_ATTACK.search(msg)
        if sm:
            events.append(
                TimelineEvent(
                    "attack_publish",
                    at,
                    sm.group(1),
                    sm.group(2),
                    source_label,
                )
            )
            continue
        om = _RE_OFF.search(msg)
        if om:
            base = om.group(1).replace("/control", "")
            events.append(TimelineEvent("off", at, base, detail=source_label))
    return events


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
    except FileNotFoundError:
        print("ERROR: docker CLI not found.", file=sys.stderr)
        return []
    except subprocess.TimeoutExpired:
        print("ERROR: docker logs timed out.", file=sys.stderr)
        return []
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        print(f"WARNING: docker logs {container} failed: {err}", file=sys.stderr)
    # docker logs mixes stderr (simulators) and stdout (c2); combine
    out = (proc.stdout or "") + (proc.stderr or "")
    return out.splitlines()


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


def parse_since_arg(since: str) -> datetime:
    """Parse --since values like 30m, 2h, 1d or ISO date."""
    since = since.strip().lower()
    now = datetime.now(timezone.utc)
    m = re.match(r"^(\d+)(m|h|d)$", since)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
        return now - delta
    dt = parse_log_timestamp(since) or parse_simulator_timestamp(since)
    if dt:
        return dt
    raise ValueError(f"Cannot parse --since: {since!r}")


def load_forensic_incidents(since_dt: Optional[datetime]) -> list[AttackIncident]:
    if psycopg2 is None:
        print("WARNING: psycopg2 not installed; skipping PostgreSQL.", file=sys.stderr)
        return []
    dsn = forensics_dsn()
    if not dsn:
        print("WARNING: Postgres DSN not configured.", file=sys.stderr)
        return []

    clauses = [
        "event_type = ANY(%s)",
        "payload_json ? '_forensic_chain_index'",
    ]
    params: list[Any] = [list(ATTACK_TYPES)]
    if since_dt:
        clauses.append("ts >= %s")
        params.append(since_dt)

    sql = f"""
        SELECT forensic_id::text, event_type, ts, payload_json
        FROM forensic_events
        WHERE {' AND '.join(clauses)}
        ORDER BY ts ASC
    """
    incidents: list[AttackIncident] = []
    try:
        conn = psycopg2.connect(dsn)
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
    except Exception as e:
        print(f"WARNING: PostgreSQL query failed: {e}", file=sys.stderr)
        return []

    for row in rows:
        payload = row["payload_json"] or {}
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                payload = {}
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
        atype = canonical_attack_type(str(raw_attack))
        if atype not in ATTACK_TYPES:
            atype = canonical_attack_type(str(row["event_type"]))

        ts_row = row["ts"]
        if isinstance(ts_row, datetime):
            if ts_row.tzinfo is None:
                ts_row = ts_row.replace(tzinfo=timezone.utc)
            detected = ts_row.astimezone(timezone.utc)
        else:
            detected = None

        start = parse_simulator_timestamp(snap.get("timestamp"))

        incidents.append(
            AttackIncident(
                attack_type=atype,
                topic=topic,
                attack_start=start,
                detected_at=detected,
                first_mitigation_at=detected,  # forensic row written after auto_respond
                source="postgres",
                forensic_id=row["forensic_id"],
            )
        )
    return incidents


def correlate_c2_timeline(c2_events: list[TimelineEvent]) -> list[AttackIncident]:
    """Build incidents from C2 log timeline (declared/confirmed + mitigations)."""
    incidents: list[AttackIncident] = []
    detections = [e for e in c2_events if e.kind in ("declared", "confirmed")]
    mitigations = [e for e in c2_events if e.kind in ("blocked", "rate_limited")]
    attack_pubs = [e for e in c2_events if e.kind == "attack_publish"]
    off_events = [e for e in c2_events if e.kind == "off"]

    for det in detections:
        atype = canonical_attack_type(det.attack_raw)
        topic = det.topic

        start: Optional[datetime] = None
        # Nearest prior simulator publish on same topic (within 120s)
        for pub in reversed(attack_pubs):
            if pub.topic == topic and pub.at <= det.at:
                if (det.at - pub.at).total_seconds() <= 120:
                    start = pub.at
                    break
                if start is None:
                    start = pub.at

        mit_times: list[datetime] = []
        actions: list[str] = []
        window_end = det.at + timedelta(seconds=5)
        for mit in mitigations:
            if det.at <= mit.at <= window_end:
                mit_times.append(mit.at)
                actions.append(mit.kind)

        first_mit = min(mit_times) if mit_times else det.at

        off_at: Optional[datetime] = None
        for off in off_events:
            if off.topic == topic and off.at >= det.at:
                off_at = off.at
                break

        incidents.append(
            AttackIncident(
                attack_type=atype,
                topic=topic,
                attack_start=start,
                detected_at=det.at,
                first_mitigation_at=first_mit,
                off_at=off_at,
                mitigation_actions=actions,
                source="docker_c2",
            )
        )
    return incidents


def merge_incidents(
    pg: list[AttackIncident], c2: list[AttackIncident], window_sec: float = 8.0
) -> list[AttackIncident]:
    """Prefer C2 fine-grained times; enrich with Postgres attack_start from telemetry."""
    if not pg and not c2:
        return []
    if not c2:
        return pg
    if not pg:
        return c2

    merged: list[AttackIncident] = []
    used_pg: set[int] = set()

    for ci in c2:
        best_i: Optional[int] = None
        best_gap = window_sec + 1
        for i, pi in enumerate(pg):
            if i in used_pg:
                continue
            if pi.attack_type != ci.attack_type:
                continue
            if pi.topic and ci.topic and pi.topic != ci.topic:
                continue
            if pi.detected_at and ci.detected_at:
                gap = abs((pi.detected_at - ci.detected_at).total_seconds())
                if gap < best_gap:
                    best_gap = gap
                    best_i = i
        if best_i is not None:
            pi = pg[best_i]
            used_pg.add(best_i)
            if pi.attack_start and (ci.attack_start is None or pi.attack_start < ci.detected_at):
                ci.attack_start = pi.attack_start
            ci.forensic_id = pi.forensic_id
            ci.source = "merged"
        merged.append(ci)

    for i, pi in enumerate(pg):
        if i not in used_pg:
            merged.append(pi)
    merged.sort(key=lambda x: x.detected_at or datetime.min.replace(tzinfo=timezone.utc))
    return merged


def format_sec(value: Optional[float]) -> str:
    if value is None:
        return "n/a"
    return f"{value:.2f} sec"


def print_report(incidents: list[AttackIncident], args: argparse.Namespace) -> dict[str, Any]:
    # Filter to known attack types for academic summary
    lab = [i for i in incidents if i.attack_type in ATTACK_TYPES]
    if args.attack_type:
        want = canonical_attack_type(args.attack_type)
        lab = [i for i in lab if i.attack_type == want]

    print("")
    print("=" * 60)
    print("CyberTwin Performance Metrics (observational)")
    print("=" * 60)
    print(f"Source mode: {args.source}")
    print(f"Incidents analyzed: {len(lab)}")
    print("")

    det_times: list[float] = []
    resp_times: list[float] = []
    total_mitigations = 0

    by_type: dict[str, list[AttackIncident]] = {t: [] for t in ATTACK_TYPES}
    for inc in lab:
        by_type.setdefault(inc.attack_type, []).append(inc)

    for atype in ATTACK_TYPES:
        group = by_type.get(atype) or []
        if not group:
            continue
        print("-" * 60)
        print(f"Attack Type: {atype}  ({len(group)} incident(s))")
        print("-" * 60)
        for idx, inc in enumerate(group, 1):
            dt = inc.detection_time_sec
            rt = inc.response_time_sec
            if dt is not None:
                det_times.append(dt)
            if rt is not None:
                resp_times.append(rt)
            total_mitigations += len(inc.mitigation_actions) or (
                1 if inc.first_mitigation_at else 0
            )

            print(f"  [{idx}] Topic: {inc.topic or 'n/a'}")
            if inc.forensic_id:
                print(f"      Forensic ID: {inc.forensic_id}")
            if inc.attack_start:
                print(f"      Attack start (telemetry/sim): {inc.attack_start.isoformat()}")
            if inc.detected_at:
                print(f"      Detection (Declared/DB):      {inc.detected_at.isoformat()}")
            if inc.first_mitigation_at:
                print(f"      Mitigation (BLOCK/RATE/DB):   {inc.first_mitigation_at.isoformat()}")
            if inc.off_at:
                print(f"      OFF command (simulator):      {inc.off_at.isoformat()}")
            print(f"      Detection Time: {format_sec(dt)}")
            print(f"      Response Time:  {format_sec(rt)}")
            if inc.mitigation_actions:
                print(f"      Mitigations:    {', '.join(inc.mitigation_actions)}")
            print(f"      Data source:    {inc.source}")
            print("")

    avg_det = sum(det_times) / len(det_times) if det_times else None
    avg_resp = sum(resp_times) / len(resp_times) if resp_times else None

    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Total Attacks Detected:     {len(lab)}")
    print(f"Total Mitigation Actions:   {total_mitigations}")
    print(f"Average Detection Time:     {format_sec(avg_det)}")
    print(f"Average Response Time:      {format_sec(avg_resp)}")
    print("")
    print("Notes for thesis (Performance and Stability Validation):")
    print("  - Detection Time = Declared/forensic timestamp minus attack_start")
    print("    (attack_start from telemetry_snapshot or simulator publish log).")
    print("  - Response Time = first BLOCKED/RATE LIMITED after detection,")
    print("    or forensic insert time when C2 logs lack separate mitigation lines.")
    print("  - Measurements are observational; run attack lab before analysis.")
    print("=" * 60)
    print("")

    def _incident_dict(inc: AttackIncident) -> dict[str, Any]:
        d = asdict(inc)
        for key in ("attack_start", "detected_at", "first_mitigation_at", "off_at"):
            if d.get(key) is not None:
                d[key] = d[key].isoformat()
        d["detection_time_sec"] = inc.detection_time_sec
        d["response_time_sec"] = inc.response_time_sec
        return d

    return {
        "incidents": [_incident_dict(i) for i in lab],
        "summary": {
            "total_attacks_detected": len(lab),
            "total_mitigation_actions": total_mitigations,
            "average_detection_time_sec": avg_det,
            "average_response_time_sec": avg_resp,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze CyberTwin detection/mitigation performance (read-only)."
    )
    parser.add_argument(
        "--source",
        choices=("both", "docker", "postgres"),
        default="both",
        help="Data source: C2 docker logs, forensic_events, or both (default)",
    )
    parser.add_argument(
        "--since",
        default="2h",
        help="Time window: 30m, 2h, 1d, or ISO timestamp (default: 2h)",
    )
    parser.add_argument(
        "--c2-container",
        default="cybertwin-c2",
        help="Docker container name for C2 logs",
    )
    parser.add_argument(
        "--simulator-containers",
        default="",
        help="Comma-separated simulator containers for attack_start/OFF logs (optional)",
    )
    parser.add_argument(
        "--attack-type",
        default="",
        help="Filter one attack type (e.g. dos, spoofing)",
    )
    parser.add_argument(
        "--export-json",
        default="",
        help="Write results JSON to this path",
    )
    args = parser.parse_args()

    try:
        since_dt = parse_since_arg(args.since)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    pg_incidents: list[AttackIncident] = []
    c2_incidents: list[AttackIncident] = []

    if args.source in ("both", "postgres"):
        pg_incidents = load_forensic_incidents(since_dt)

    if args.source in ("both", "docker"):
        all_events: list[TimelineEvent] = []
        c2_lines = fetch_docker_logs(args.c2_container, args.since)
        all_events.extend(parse_docker_log_lines(c2_lines, "c2"))

        sim_names = [s.strip() for s in args.simulator_containers.split(",") if s.strip()]
        if not sim_names:
            sim_names = [
                "iot-lock",
                "iot-lock-garage",
                "iot-cam-in",
                "iot-therm1",
                "iot-motion",
            ]
        for name in sim_names:
            sim_lines = fetch_docker_logs(name, args.since)
            all_events.extend(parse_docker_log_lines(sim_lines, name))

        all_events.sort(key=lambda e: e.at)
        c2_incidents = correlate_c2_timeline(all_events)

    if args.source == "both":
        incidents = merge_incidents(pg_incidents, c2_incidents)
    elif args.source == "postgres":
        incidents = pg_incidents
    else:
        incidents = c2_incidents

    # JSON-serializable datetimes in export
    report = print_report(incidents, args)

    if args.export_json:
        with open(args.export_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"Exported: {args.export_json}")

    return 0 if incidents else 1


if __name__ == "__main__":
    sys.exit(main())
