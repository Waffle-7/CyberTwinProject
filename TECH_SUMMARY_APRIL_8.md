# CyberTwin — Technical Summary (April 8 reference)

This document records the integration work on the **FastAPI backend** (`infra/services/backend`), the **React + Vite frontend** (`frontend`), supporting **environment files**, and how that work relates to the separate **MQTT Bridge / Simulator** under `infra/`. Use it as a handoff for the next session.

---

## 1. Quick start — exact commands

### Frontend (Vite dev server, port 3000)

```powershell
cd C:\Projects\CyberTwin\frontend
npm install
npm run dev
```

Optional: point the UI at a non-default API URL:

```powershell
$env:VITE_API_BASE_URL="http://127.0.0.1:8000"; npm run dev
```

### Backend API (FastAPI + Uvicorn, port 8000)

**Important:** Run from the **backend package directory** (where the `app` Python package lives). The ASGI target is **`app.main:app`**, not `main:app`.

```powershell
cd C:\Projects\CyberTwin\infra\services\backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Equivalent:

```powershell
cd C:\Projects\CyberTwin\infra\services\backend
python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

- **OpenAPI / Swagger UI:** `http://127.0.0.1:8000/docs`
- **Root health JSON:** `http://127.0.0.1:8000/`

### Backend via Docker Compose (same backend folder)

```powershell
cd C:\Projects\CyberTwin\infra\services\backend
docker compose up -d
```

Compose overrides **`DATABASE_URL`** for the `backend` service to use the **`postgres`** hostname inside the Docker network (see `docker-compose.yml` `environment`).

### Optional — MQTT Simulator + Bridge (separate data path)

These live under **`infra/`** and talk to **MQTT (`localhost:1883`)** and **Postgres (multi-DB init under `infra/db/init`)**. They do **not** automatically populate the FastAPI **`/telemetry`** tables the dashboard uses unless you add integration.

```powershell
cd C:\Projects\CyberTwin\infra
docker compose up -d mqtt postgres
npm install
```

Terminal A:

```powershell
cd C:\Projects\CyberTwin\infra
node simulator.js
```

Terminal B:

```powershell
cd C:\Projects\CyberTwin\infra
node bridge.js
```

**Port conflict note:** `infra/docker-compose.yml` and `infra/services/backend/docker-compose.yml` both expose **Postgres on host `5432`**. Only run one Postgres on that port, or remap one service.

---

## 2. Files modified or added (complete inventory)

### 2.1 Frontend — `frontend/`

| Path | Action | Purpose |
|------|--------|---------|
| `frontend/src/services/apiClient.ts` | **Added** | Shared Axios instance: `baseURL` from `VITE_API_BASE_URL` or `http://localhost:8000`; JSON headers; request interceptor sets `Authorization: Bearer <access_token>` from `localStorage`. |
| `frontend/src/services/authService.ts` | **Added** | Typed wrappers: `POST /auth/register`, `POST /auth/login` (matches backend `app/routes/auth.py`). |
| `frontend/src/services/deviceService.ts` | **Added** | `POST/GET /devices`, `GET /devices/{id}`; per-request `Authorization` when `localStorage.access_token` exists (in addition to interceptor). |
| `frontend/src/services/alertService.ts` | **Added** | `POST/GET /alerts` with same optional explicit Bearer header pattern. |
| `frontend/src/services/telemetryService.ts` | **Added** | `POST /telemetry`, `GET /devices/{deviceId}/telemetry` (matches `app/routes/telemetry.py`). Relies on global interceptor for auth. |
| `frontend/src/services/index.ts` | **Added** | Barrel exports for services + `apiClient`. |
| `frontend/src/components/Dashboard.tsx` | **Modified** | Replaced static demo lists for API-driven state: loads devices + alerts in parallel; **polls every 10 seconds** (`setInterval` 10000 ms); maps API devices into camera / door / sensor sections; derives “recent events” from alerts; fetches telemetry for the first device to drive temperature when a metric type contains `"temp"`; computes a simple security score from online ratio and critical-style alerts. |
| `frontend/index.html` | **Modified** | Added `<link rel="icon" type="image/svg+xml" href="/favicon.svg" />` (line 7) to stop the browser requesting a missing `/favicon.ico`. |
| `frontend/public/favicon.svg` | **Added** | Small SVG favicon asset served at `/favicon.svg`. |
| `frontend/package.json` | **Modified** | Added **`axios`** dependency (and lockfile updated via `npm install`). |

### 2.2 Backend — `infra/services/backend/`

| Path | Action | Purpose |
|------|--------|---------|
| `app/core/config.py` | **Modified** | New settings: `APP_ENV`, `CORS_ORIGINS` (comma-separated), `DEV_AUTH_BYPASS` (boolean from env string); keeps JWT and `DATABASE_URL` defaults. |
| `app/main.py` | **Modified** | Import `CORSMiddleware`; build `allowed_origins` from `settings.CORS_ORIGINS`; register `CORSMiddleware` with `allow_credentials=True`, `allow_methods=["*"]`, `allow_headers=["*"]`. **Optional (session):** `POST /dev/seed-demo` when `APP_ENV != "production"` — see Appendix A if this route is missing in your tree. |
| `app/utils/dependencies.py` | **Modified** | `HTTPBearer(auto_error=False)`; if **no** Bearer token: when `APP_ENV != "production"` **and** `DEV_AUTH_BYPASS` is true, return a **synthetic dev user** (`role="admin"`) so local dashboard calls avoid `401`; otherwise `401 Not authenticated`. JWT path unchanged for real tokens. |
| `docker-compose.yml` | **Modified** | Postgres **healthcheck**; backend **`depends_on: postgres: condition: service_healthy`**; backend **`environment.DATABASE_URL`** set to `postgresql://cybertwin:cybertwin_pw@postgres:5432/cybertwin` so the container uses Postgres while host `.env` can keep SQLite for local uvicorn. |
| `app/seed_demo.py` | **Added (session)** | `run_demo_seed(db)` — inserts **3 devices** + **5 alerts** for dashboard demos. **Verify this file exists** in your clone; if not, copy from Appendix A. |
| `scripts/seed_demo_data.py` | **Added (session)** | CLI: run from backend folder to execute seed. **Verify** under `infra/services/backend/scripts/`. |

### 2.3 Environment (local, not committed)

| Path | Action | Purpose |
|------|--------|---------|
| `infra/services/backend/.env` | **Created** | Local secrets and flags (see §3). **Gitignored** via root `.gitignore` (`/.env` pattern). Each developer maintains their own copy. |

### 2.4 Related repo files (reference only — not edited in this workstream)

| Path | Role |
|------|------|
| `infra/bridge.js` | MQTT → Postgres **registry/baselines** databases. |
| `infra/simulator.js` | Publishes fake MQTT telemetry every 5s. |
| `infra/docker-compose.yml` | Mosquitto + HA + Postgres + Redis for the wider infra stack. |
| `infra/package.json` | Node deps `mqtt`, `pg` for bridge/simulator. |

---

## 3. Environment file — location and variables

**Path:** `infra/services/backend/.env`

Typical contents (align with your machine):

| Variable | Role |
|----------|------|
| `APP_ENV` | `development` vs `production`. Dev auth bypass only applies when **not** `production`. |
| `CORS_ORIGINS` | Comma-separated origins **without spaces**, e.g. `http://localhost:3000,http://127.0.0.1:3000`. Drives `CORSMiddleware` in `app/main.py`. |
| `DEV_AUTH_BYPASS` | `true` / `false`. When `true` and `APP_ENV` is not production, unauthenticated requests can use the dev admin stub in `dependencies.py`. **Turn off for real security testing.** |
| `DATABASE_URL` | Default for **host-run** uvicorn: e.g. `sqlite:///./cybertwin.db` so `postgres` hostname issues do not break local `/docs`. **Docker Compose** for the backend service overrides this with inline `environment.DATABASE_URL` for Postgres. |
| `SECRET_KEY`, `ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT issuance for `/auth/login`. |

---

## 4. Line-level highlights (what to look for in code)

### 4.1 `frontend/src/services/apiClient.ts`

- **Lines 3–8:** `axios.create` with `baseURL` and JSON content type.
- **Lines 10–16:** Interceptor reads `localStorage.getItem("access_token")` and sets `Authorization: Bearer …`.

### 4.2 `frontend/src/services/deviceService.ts` / `alertService.ts`

- **Lines 18–21 / 22–25:** `withAuthHeader()` returns `{ headers: { Authorization: … } }` when a token exists, passed as the **third argument** to `get`/`post` (redundant with interceptor but explicit for those calls).

### 4.3 `frontend/src/components/Dashboard.tsx`

- **Line 32:** Imports `alertService`, `deviceService`, `telemetryService` from `@/services`.
- **Lines 57–59:** React state for API-backed devices, alerts, temperature.
- **Lines 68–114:** `useEffect`: `refreshDashboardData` → `Promise.all` devices + alerts; telemetry for `firstDevice`; `setInterval(..., 10000)`; cleanup clears interval.
- **Lines 116–118:** `cameras` memo filters API devices by name/location heuristics.
- **Later in file:** Quick Stats use live counts; temperature shows `latestTemperature` or `N/A`.

### 4.4 `infra/services/backend/app/main.py`

- **Lines 17–25:** CORS: `allowed_origins` split from `settings.CORS_ORIGINS`; `app.add_middleware(CORSMiddleware, ...)`.

### 4.5 `infra/services/backend/app/utils/dependencies.py`

- **Line 11:** `HTTPBearer(auto_error=False)`.
- **Lines 18–25:** Missing credentials → dev bypass branch vs `401`.
- **Lines 27–48:** JWT decode and DB user lookup (real auth path).

### 4.6 `infra/services/backend/app/core/config.py`

- **Lines 10, 15–16:** `APP_ENV`, `CORS_ORIGINS`, `DEV_AUTH_BYPASS` with defaults suitable for local Vite + FastAPI.

---

## 5. Backend routes the frontend expects

| Method | Path | Used by |
|--------|------|---------|
| `GET` | `/devices` | Dashboard (`deviceService.getAll`) |
| `GET` | `/alerts` | Dashboard (`alertService.getAll`) |
| `GET` | `/devices/{id}/telemetry` | Dashboard temperature probe (`telemetryService.getByDevice`) |
| `POST` | `/auth/login`, `/auth/register` | `authService` (login UI still mock unless wired) |
| `POST` | `/dev/seed-demo` | **Optional** dev-only seed (Appendix A) |

---

## 6. Data flow — dashboard vs MQTT bridge

- **Dashboard** ← HTTP → **FastAPI** → **SQLAlchemy models** on the DB configured by **`DATABASE_URL`** / Compose override (devices, alerts, telemetry tables in the **CyberTwin API** schema).
- **Simulator** → **MQTT** → **Bridge** → **`cybertwin_baselines.telemetry_records`** (+ **`cybertwin_registry`** for device lookup). This is a **separate** pipeline unless you add a worker or API that reads/writes both sides.

For **visible dashboard updates** without MQTT integration, use:

- `POST /dev/seed-demo` (if enabled), or  
- `python scripts/seed_demo_data.py` from the backend folder (Appendix A), or  
- direct API calls from Swagger.

---

## 7. Troubleshooting (short)

| Symptom | Likely cause |
|---------|----------------|
| `Could not import module "main"` | Wrong module path or cwd. Use **`app.main:app`** from **`infra\services\backend`**. |
| CORS errors in browser | Add your exact Vite origin to `CORS_ORIGINS` in `.env`; restart backend. |
| `401` on `/devices` or `/alerts` | No token and bypass off, or invalid token. For local dev: `DEV_AUTH_BYPASS=true`, `APP_ENV=development`, restart API. |
| `/docs` unreachable + Postgres URL with host `postgres` on host OS | Use SQLite or `localhost` Postgres in `.env` for **host** uvicorn; reserve `@postgres` for **Docker** only. |
| Bridge logs `Unregistered Device` | No matching `ha_entity_id` in **`cybertwin_registry.device`** for the MQTT topic pattern the bridge builds. |

---

## Appendix A — Dev seed (restore if missing)

If `POST /dev/seed-demo` is not registered, add the following to **`app/main.py`** after the root route (and add imports: `Depends`, `Session`, `get_db` from `app.core.database`):

```python
from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session
from app.core.database import get_db

# ... existing app setup ...

if settings.APP_ENV != "production":
    @app.post("/dev/seed-demo")
    def dev_seed_demo(db: Session = Depends(get_db)):
        from app.seed_demo import run_demo_seed
        return run_demo_seed(db)
```

Create **`app/seed_demo.py`**:

```python
"""Demo seed data for local testing (SQLite or any DB)."""

from __future__ import annotations

import random
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.device import Device


def run_demo_seed(db: Session) -> dict:
    """Insert 3 devices and 5 alerts. Each call adds new rows."""
    devices_spec = [
        {"name": "Front Yard Camera", "type": "camera", "location": "Entrance", "status": "online"},
        {"name": "Living Room Motion Sensor", "type": "motion_sensor", "location": "Living Room", "status": "online"},
        {"name": "Front Door Lock", "type": "smart_lock", "location": "Main Entrance", "status": "online"},
    ]
    devices: list[Device] = []
    for spec in devices_spec:
        d = Device(**spec)
        db.add(d)
        devices.append(d)
    db.flush()
    device_ids = [d.id for d in devices]
    severities = ["low", "medium", "high", "critical"]
    alert_types = ["motion", "tamper", "connectivity", "system", "firmware"]
    messages = [
        "Unexpected motion near entrance",
        "Lock tamper sensor triggered",
        "Camera stream interrupted briefly",
        "Hub reported diagnostic ping",
        "Firmware update available for device",
    ]
    random.shuffle(messages)
    alerts: list[Alert] = []
    for i in range(5):
        a = Alert(
            device_id=random.choice([None, *device_ids]),
            type=random.choice(alert_types),
            severity=random.choice(severities),
            message=f"{messages[i]} (seed #{random.randint(1000, 9999)})",
            status="open",
            source="seed_demo",
        )
        db.add(a)
        alerts.append(a)
    db.commit()
    for d in devices:
        db.refresh(d)
    for a in alerts:
        db.refresh(a)
    return {
        "ok": True,
        "created": {"devices": len(devices), "alerts": len(alerts)},
        "device_ids": device_ids,
        "alert_ids": [a.id for a in alerts],
    }
```

Create **`scripts/seed_demo_data.py`**:

```python
"""
Insert demo devices and alerts into the configured database (e.g. cybertwin.db).

Usage (from the backend folder):
    python scripts/seed_demo_data.py
"""

import sys
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.core.database import SessionLocal
from app.seed_demo import run_demo_seed


def main() -> None:
    db = SessionLocal()
    try:
        result = run_demo_seed(db)
        print(result)
    finally:
        db.close()


if __name__ == "__main__":
    main()
```

CLI:

```powershell
cd C:\Projects\CyberTwin\infra\services\backend
python scripts/seed_demo_data.py
```

---

## Appendix B — One paragraph for teammates

We added an Axios service layer and wired the **Dashboard** to the **FastAPI** API with **10s polling**, enabled **CORS** for the Vite dev origin, and added a **development auth bypass** so the UI can call protected routes without wiring login first. Local **`.env`** defaults to **SQLite** for host-run Uvicorn; **Docker Compose** injects **Postgres** for the containerized backend. Optional **MQTT Simulator + Bridge** under `infra/` feed a **different** Postgres schema and do not automatically appear in the dashboard unless we add integration. Start the UI with **`npm run dev`** in `frontend`, the API with **`uvicorn app.main:app`** from **`infra\services\backend`**.

---

*End of TECH_SUMMARY_APRIL_8.md*
