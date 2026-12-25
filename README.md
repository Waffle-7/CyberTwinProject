# CyberTwin: A Security-Centric Digital Twin for Smart Homes

**CyberTwin** is a security-focused Digital Twin platform for smart-home IoT environments. It combines real-time 3D visualization, MQTT-based telemetry ingestion, two-layer machine learning anomaly detection, tamper-evident SHA-256 hash-chained forensic logging, and Saudi PDPL consent controls.

> **Publication:** Accepted for oral presentation at **CCTS 2026** and publication in Springer's *Proceedings in Technology Transfer* book series.

---

## Key Features

- **3D Interactive Smart Home Twin:** Real-time visualization of IoT devices and states using Three.js and React Three Fiber.
- **Attack & Secure Mode Simulation:** Supports simulated IoT traffic and attack scenarios (DoS, spoofing, and random anomalies).
- **Two-Layer ML Anomaly Detection:** Combines **Isolation Forest** and **Random Forest** (trained with SMOTE oversampling for rare attack classes).
- **Tamper-Evident Forensic Logging:** SHA-256 hash-chained event logs for integrity verification.
- **Privacy & Compliance:** Built-in consent controls aligned with the **Saudi PDPL**.
- **Full Containerized Stack:** One-command deployment with Docker Compose (MQTT broker, backend, ingestion bridge, database, C2/ML engine, and Home Assistant).

---

## Tech Stack

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Axios, Three.js, React Three Fiber, Drei
- **Backend & API:** Python 3.12, FastAPI, Uvicorn, Pydantic, SQLAlchemy
- **Data & Messaging:** PostgreSQL 16, SQLite (bridge volume), Redis, Eclipse Mosquitto (MQTT), Node.js ingestion bridge
- **ML & Security:** Scikit-learn (Isolation Forest & Random Forest), SMOTE, SHA-256 hash chaining
- **Infrastructure:** Docker, Docker Compose, Home Assistant

---

## Repository Structure

```text
├── frontend/     # React + Vite 3D dashboard
├── infra/        # Docker Compose, MQTT broker, Home Assistant, FastAPI backend, Node.js bridge & IoT simulators
├── ai_models/    # C2 / ML anomaly detection engine
├── schemas/      # Event and log schemas
└── docs/         # Architecture notes and documentation
```

---

## Quick Start (Docker — Recommended)

Using **Docker** ensures the same Python (**3.12**) environment, database volume, MQTT broker, and ingestion bridge. Avoid Python 3.13+ for local `uvicorn` due to `passlib` / `bcrypt` compatibility.

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine + Compose v2).
2. Run the stack from `infra/`:

   **Light stack (dashboard development — no IoT publishers):**
   ```bash
   cd infra
   docker compose up -d --build
   ```

   **With IoT simulators (normal device traffic):**
   ```bash
   cd infra
   docker compose --profile simulators up -d --build
   ```

   **With IoT simulators + attack modes (DoS / spoofing / random):**
   ```bash
   cd infra
   docker compose -f docker-compose.yml -f docker-compose.attacks.yml --profile simulators up -d --build
   ```

3. **Backend API:** `http://127.0.0.1:8000`
   - Default dev credentials (when `APP_ENV=development`): `admin@local.dev` / `admin123` (configured in `infra/services/backend/app/bootstrap.py`; override with `BOOTSTRAP_ADMIN_*` as needed).
4. **Frontend (Vite dev server proxying `/api` → backend):**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```

> **Note:** Do not run host `uvicorn` against a different `cybertwin.db` than the Docker volume if you expect MQTT simulators and the bridge data to appear in the dashboard.

### Optional: Running Backend on Host

Use **Python 3.12** (see `.python-version`), create a virtual environment, install `infra/services/backend/requirements.txt`, and run from `infra/services/backend` with `DATABASE_URL` pointing to the shared DB.

---

## Team

Graduation Project — Department of Cybersecurity, College of Computing, **Umm Al-Qura University (2025–2026)**

- **Wafa Al-Awadhi** (`@Waffle-7`)
- **Razan** (`@Razanfaris90`)
- **Elaf** (`@Elaf7532`)
- **Fatimah**
