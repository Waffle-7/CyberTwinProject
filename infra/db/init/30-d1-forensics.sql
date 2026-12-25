/* \c cybertwin_forensics;

 CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Core forensic events (append-only)
CREATE TABLE IF NOT EXISTS forensic_events (
  event_id BIGSERIAL PRIMARY KEY,
  event_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  event_type TEXT NOT NULL,
  severity TEXT,
  device_id TEXT,
  event_data JSONB NOT NULL,

  -- integrity fields
  prev_hash TEXT,
  curr_hash TEXT NOT NULL,
  signature TEXT,
  signer_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_forensic_time ON forensic_events(event_time);
CREATE INDEX IF NOT EXISTS idx_forensic_type ON forensic_events(event_type);

-- Evidence snapshots (references to files)
CREATE TABLE IF NOT EXISTS evidence_items (
  evidence_id BIGSERIAL PRIMARY KEY,
  event_id BIGINT REFERENCES forensic_events(event_id) ON DELETE CASCADE,
  evidence_type TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  storage_ref TEXT NOT NULL, -- path or MinIO key later
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);*/
\c cybertwin_forensics;

CREATE TABLE IF NOT EXISTS forensic_events (
  forensic_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), 
  ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  event_type TEXT NOT NULL,
    payload_hash TEXT NOT NULL, 
  prev_hash TEXT,
  signature TEXT,
    actor_type TEXT, 
  actor_user_id_ref UUID,
  device_id_ref UUID,
  alert_id_ref UUID,
  verified_event_id_ref UUID,
  action_id_ref UUID,
  payload_json JSONB NOT NULL 
);
