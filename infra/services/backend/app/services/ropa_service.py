"""Record of Processing Activities (ROPA) generator — PDPL accountability artifact.

Reads the privacy ontology (`schemas/privacy_ontology.json`) and joins it with
live D4 stats (consent counts, access counts) to produce one ROPA row per
processing purpose. This is the artifact the data controller hands to a
regulator on request — it must always be in sync with what the system actually
does, which is why it's generated rather than authored.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.privacy import ConsentRecord, DataAccessLog


def _ontology_path() -> Path:
    """Resolve privacy_ontology.json for monorepo checkout and Docker /app layout."""
    env = os.getenv("CYBERTWIN_PRIVACY_ONTOLOGY_PATH", "").strip()
    if env:
        p = Path(env).expanduser().resolve()
        if p.is_file():
            return p
    start = Path(__file__).resolve()
    for d in [start, *start.parents]:
        candidate = d / "schemas" / "privacy_ontology.json"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "privacy_ontology.json not found. Set CYBERTWIN_PRIVACY_ONTOLOGY_PATH "
        "or mount repo `schemas/` (e.g. ../schemas at /app/schemas in Docker)."
    )


@lru_cache(maxsize=1)
def _load_ontology() -> dict[str, Any]:
    with _ontology_path().open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _resolve_retention_days(
    purpose: dict, retention_defaults: dict[str, int]
) -> int | None:
    """Per-purpose override wins; otherwise take the max retention across the
    purpose's data categories (most-conservative wins for ROPA disclosure)."""
    if "retention_override_days" in purpose:
        return purpose["retention_override_days"]
    days = [
        retention_defaults[cat]
        for cat in purpose.get("data_categories", [])
        if cat in retention_defaults
    ]
    return max(days) if days else None


def generate_ropa(db: Session) -> dict[str, Any]:
    """Build the full ROPA document with live D4 stats joined in."""
    onto = _load_ontology()
    purposes = onto["purposes"]
    legal_bases = onto["legal_bases"]
    datastores = onto["datastores"]
    data_categories = onto["data_categories"]
    retention_defaults = onto["retention_defaults"]

    # One aggregate query per stat — cheaper than per-purpose round-trips.
    active_counts = dict(
        db.query(ConsentRecord.purpose, func.count(ConsentRecord.id))
        .filter(ConsentRecord.revoked_at.is_(None), ConsentRecord.granted == 1)
        .group_by(ConsentRecord.purpose)
        .all()
    )
    total_counts = dict(
        db.query(ConsentRecord.purpose, func.count(ConsentRecord.id))
        .group_by(ConsentRecord.purpose)
        .all()
    )
    access_counts = dict(
        db.query(DataAccessLog.purpose, func.count(DataAccessLog.id))
        .group_by(DataAccessLog.purpose)
        .all()
    )

    activities = []
    for pid, p in purposes.items():
        basis_id = p["default_legal_basis"]
        ds_id = p["datastore"]
        activities.append(
            {
                "purpose_id": pid,
                "purpose_label": p["label"],
                "description": p["description"],
                "data_subjects": ["home_owner", "resident", "visitor"],
                "data_categories": [
                    {
                        "id": cid,
                        "label": data_categories.get(cid, {}).get("label", cid),
                    }
                    for cid in p.get("data_categories", [])
                ],
                "legal_basis": {
                    "id": basis_id,
                    "label": legal_bases.get(basis_id, {}).get("label", basis_id),
                    "pdpl_article": legal_bases.get(basis_id, {}).get(
                        "pdpl_article", ""
                    ),
                },
                "datastore": {
                    "id": ds_id,
                    "label": datastores.get(ds_id, {}).get("label", ds_id),
                    "encryption": datastores.get(ds_id, {}).get("encryption", ""),
                },
                "default_tier": p["default_tier"],
                "default_state": p["default_state"],
                "retention_days": _resolve_retention_days(p, retention_defaults),
                "ui_visible": p.get("ui_visible", True),
                "live_stats": {
                    "active_consents": int(active_counts.get(pid, 0)),
                    "total_consents": int(total_counts.get(pid, 0)),
                    "data_accesses_logged": int(access_counts.get(pid, 0)),
                },
            }
        )

    return {
        "controller": "CyberTwin (UQU Senior Project)",
        "ontology_version": onto.get("version", "unknown"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pdpl_articles_covered": [
            "Art. 5 (legal bases)",
            "Art. 12 (disclosure)",
            "Art. 16 (forensics carve-out)",
        ],
        "activities": activities,
    }
