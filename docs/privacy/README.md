# CyberTwin — Privacy Module

Privacy documentation is centralized in this directory, covering API endpoints and PDPL compliance.

## Files

| Path | What |
|---|---|
| [`ontology.md`](ontology.md) | Full privacy ontology — data subjects, categories, purposes, legal bases, consent tiers, retention, datastore mapping, PDPL alignment. Read this first. |
| [`../../schemas/privacy_ontology.json`](../../schemas/privacy_ontology.json) | Machine-readable form of the ontology, consumed by frontend/backend and the ROPA generator. |

## Code

| Path | What |
|---|---|
| `infra/db/init/20-d4-privacy.sql` | Postgres init for the standalone `cybertwin_privacy` database (multi-DB path). |
| `infra/services/backend/app/models/privacy.py` | SQLAlchemy ORM models used by FastAPI. |
| `infra/services/backend/app/schemas/privacy.py` | Pydantic request/response schemas. |
| `infra/services/backend/app/services/privacy_service.py` | CRUD, audit helpers, password verification, `has_active_consent()`. |
| `infra/services/backend/app/routes/privacy.py` | All `/privacy/*` HTTP endpoints. |
| `infra/services/backend/app/utils/privacy.py` | Cross-cutting `require_consent("...")` dependency and `audit_access(...)` helper. |
| `frontend/src/services/privacyService.ts` | Typed Axios client. |
| `frontend/src/components/UserProfilePage.tsx` | Consent management UI, wired to the backend. |

## API surface

```
GET    /privacy/consents                  # caller's consents
POST   /privacy/consents                  # grant/upsert (password required)
PATCH  /privacy/consents/{consent_id}     # update (password required)
DELETE /privacy/consents/{consent_id}     # revoke (password required)

GET    /privacy/preferences               # caller's preferences
PUT    /privacy/preferences               # upsert preference for a consent

POST   /privacy/data-access               # log a personal-data access
GET    /privacy/data-access?mine=true     # caller's access trail; admins/analysts can drop `mine` for the global view

GET    /privacy/audit                     # admin/analyst-only
```

## How other modules consume privacy

```python
# Block a route until the user has granted a purpose
from app.utils.privacy import require_consent

@router.get("/cameras/{cam_id}/stream")
def stream(cam_id: int, user=Depends(require_consent("camera_monitoring"))):
    ...

# Record an access for any personal-data read/export
from app.utils.privacy import audit_access

audit_access(
    db,
    user_id=user.id,
    resource=f"telemetry:device:{device_id}",
    purpose="device_telemetry",
    action="telemetry.read",
    target_type="device",
    target_id=str(device_id),
    metadata={"row_count": len(rows)},
)
```

Already wired:

- `GET /devices`, `GET /devices/{id}`, `POST /devices` → `essential_services` purpose
- `GET /devices/{id}/telemetry` → `device_telemetry` purpose
- `GET /alerts` → `security_notifications` purpose
- All `/privacy/consents` writes → audit log

## PDPL alignment

| Article | Where in CyberTwin |
|---|---|
| Art. 12 (Privacy policy disclosure) | `CONSENT_CATALOG` in `UserProfilePage.tsx` exposes title, description, tier per purpose; ontology backs the disclosure. |
| Art. 16 (Security & forensics exemption) | `incident_export` purpose uses `legal_obligation` basis; consent gate bypassed but every export still produces audit + data-access entries. |
| Right to Withdraw | `DELETE /privacy/consents/{id}` — downstream processing immediately stops via `require_consent()`. |
| Right to Access | `GET /privacy/data-access?mine=true`. |
| Accountability | Every consent change, every personal-data read, and every privileged action lands in `audit_log` (D4). |

## Owner

Razan Faris Almalki — privacy module + ontology lead on the CyberTwin team.
