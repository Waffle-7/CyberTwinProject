"""
Verify forensic_events hash chain against ai_models.forensic_persistence logic.

Run from the repo host (Windows) — requires psycopg2-binary and Postgres reachable on localhost:5432.

  pip install psycopg2-binary
  cd infra/scripts
  python verify_forensic_chain.py

Or without installing Python deps on the host:

  docker exec cybertwin-c2 python /path/in/container/...
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_AI_MODELS = _REPO_ROOT / "ai_models"
if _AI_MODELS.is_dir():
    sys.path.insert(0, str(_AI_MODELS))

try:
    import psycopg2
except ImportError:
    print(
        "Missing psycopg2. From the repo root run:\n"
        "  pip install psycopg2-binary\n"
        "Or run Postgres verification only inside Docker where the driver exists.",
        file=sys.stderr,
    )
    sys.exit(1)

import json

from forensic_persistence import canonical_json_bytes, compute_payload_hash


def _db_config():
    # Host machine: use localhost (Docker publishes port 5432). Inside compose network: use postgres.
    return {
        "host": os.environ.get("POSTGRES_HOST", "localhost"),
        "database": os.environ.get("POSTGRES_FORENSICS_DB", "cybertwin_forensics"),
        "user": os.environ.get("POSTGRES_USER", "cybertwin"),
        "password": os.environ.get("POSTGRES_PASSWORD", "cybertwin_pw"),
        "port": int(os.environ.get("POSTGRES_PORT", "5432")),
    }


def _canonical_string(payload_json) -> str:
    """Rebuild the same canonical UTF-8 JSON string used at INSERT time."""
    if isinstance(payload_json, str):
        payload_json = __import__("json").loads(payload_json)
    return canonical_json_bytes(payload_json).decode("utf-8")


def verify_chain():
    conn = psycopg2.connect(**_db_config())
    cur = conn.cursor()

    cur.execute(
        """
        SELECT COUNT(*) FROM forensic_events
        WHERE NOT (payload_json ? '_forensic_chain_index')
        """
    )
    legacy_n = cur.fetchone()[0]
    if legacy_n:
        print(
            f"\nNote: {legacy_n} row(s) without _forensic_chain_index (written before chain-index fix) "
            "— omitted from verification. TRUNCATE forensic_events or delete them for a clean chain.\n"
        )

    cur.execute(
        """
        SELECT forensic_id, event_type, payload_json, prev_hash, payload_hash
        FROM forensic_events
        WHERE payload_json ? '_forensic_chain_index'
        ORDER BY (payload_json->>'_forensic_chain_index')::bigint ASC
        """
    )

    rows = cur.fetchall()

    print("\n🔎 Verifying Forensic Hash Chain (ordered by _forensic_chain_index)...\n")

    previous_payload_hash: str | None = None
    if legacy_n > 0 and rows:
        cur.execute(
            """
            SELECT payload_hash FROM forensic_events
            WHERE NOT (payload_json ? '_forensic_chain_index')
            ORDER BY ts DESC, forensic_id DESC
            LIMIT 1
            """
        )
        legacy_tip = cur.fetchone()
        fp = rows[0][2]
        if isinstance(fp, str):
            fp = json.loads(fp)
        first_ci = fp.get("_forensic_chain_index") if isinstance(fp, dict) else None
        if legacy_tip and legacy_tip[0] and first_ci == 0:
            previous_payload_hash = legacy_tip[0]

    tampered = False

    for row in rows:
        forensic_id, event_type, payload_json, prev_hash, payload_hash = row

        canonical_str = _canonical_string(payload_json)
        recalculated_hash = compute_payload_hash(canonical_str, prev_hash)

        chain_ok = (prev_hash == previous_payload_hash) or (
            previous_payload_hash is None and (prev_hash is None or prev_hash == "")
        )

        hash_ok = recalculated_hash == payload_hash

        if chain_ok and hash_ok:
            print(f"✅ VERIFIED: {event_type} | {forensic_id}")
        else:
            print(f"❌ TAMPERED: {event_type} | {forensic_id}")
            if not chain_ok:
                print(f"   chain: prev_hash in DB={prev_hash!r} expected previous payload_hash={previous_payload_hash!r}")
            if not hash_ok:
                print(f"   hash: stored={payload_hash} recalc={recalculated_hash}")
            tampered = True

        previous_payload_hash = payload_hash

    if not rows:
        if legacy_n:
            print("(no rows with _forensic_chain_index — only legacy data; clear table or wait for new inserts)")
        else:
            print("(no rows in forensic_events)")
    elif not tampered:
        print("\n🛡️ All forensic records are valid.")
    else:
        print("\n⚠️ Tampering or mismatch detected in forensic chain.")

    cur.close()
    conn.close()


if __name__ == "__main__":
    verify_chain()
