from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func

from app.core.config import settings
from app.core.database import Base, engine, ensure_devices_columns, ensure_users_columns, SessionLocal

from app.models import device, telemetry, alert, user, privacy
from app.routes.devices import router as devices_router
from app.routes.telemetry import router as telemetry_router
from app.routes.alerts import router as alerts_router
from app.routes.auth import router as auth_router
from app.routes.privacy import router as privacy_router
from app.routes.admin import router as admin_router
from app.routes.mfa import router as mfa_router
from app.routes.demo import router as demo_router

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION
)

allowed_origins = [origin.strip() for origin in settings.CORS_ORIGINS.split(",") if origin.strip()]

_dev = settings.APP_ENV.strip().lower() == "development"
# Browser reports "network error" when CORS blocks the response; allow any localhost-style
# dev UI (3000 vite, 8080 docker nginx, [::1], machine hostname on LAN, etc.).
_cors_kw: dict = {
    "allow_methods": ["*"],
    "allow_headers": ["*"],
    "allow_credentials": True,
}
if _dev:
    _cors_kw["allow_origin_regex"] = r"https?://.*"
else:
    _cors_kw["allow_origins"] = allowed_origins

app.add_middleware(CORSMiddleware, **_cors_kw)


@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)
    ensure_devices_columns(engine)
    ensure_users_columns(engine)
    from app.bootstrap_catalog import ensure_whitelist_catalog_devices
    from app.bootstrap import ensure_dev_login

    ensure_whitelist_catalog_devices()
    ensure_dev_login()


app.include_router(auth_router)
app.include_router(devices_router)
app.include_router(telemetry_router)
app.include_router(alerts_router)
app.include_router(privacy_router)
app.include_router(admin_router)
app.include_router(mfa_router)
app.include_router(demo_router)


@app.get("/")
def root():
    out: dict = {"message": "CyberTwin backend is running"}
    if not _dev:
        return out
    db = SessionLocal()
    try:
        n_alerts = db.query(func.count(alert.Alert.id)).scalar() or 0
        n_telemetry = db.query(func.count(telemetry.Telemetry.id)).scalar() or 0
        n_devices = db.query(func.count(device.Device.id)).scalar() or 0
    finally:
        db.close()
    out["dev_mqtt_pipeline_counts"] = {
        "alerts": int(n_alerts),
        "telemetry_rows": int(n_telemetry),
        "devices": int(n_devices),
    }
    out["dashboard_visibility_tip"] = (
        "MQTT pipeline data appears when this API and mqtt_bridge share the same PostgreSQL "
        "database (cybertwin_registry). If counts stay 0, ensure compose `backend` and "
        "`mqtt_bridge` are up and DATABASE_URL points at the same cluster."
    )
    return out