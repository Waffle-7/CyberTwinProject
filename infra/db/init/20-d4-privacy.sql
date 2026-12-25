\c cybertwin_privacy;

-- D4 Privacy & Audit datastore
-- Tables are declared in dependency order so a clean init succeeds:
--   consent_record  -> referenced by privacy_preference
--   privacy_preference, data_access_log, audit_log

-- Consent records (PDPL-style: explicit, scoped, revocable)
CREATE TABLE IF NOT EXISTS consent_record (
    consent_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    purpose TEXT NOT NULL,
    legal_basis TEXT NOT NULL DEFAULT 'consent',
    tier TEXT NOT NULL DEFAULT 'tier1',
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    scope_json JSONB
);

-- Privacy preferences per user (free-form JSON keyed off a consent record)
CREATE TABLE IF NOT EXISTS privacy_preference (
    pref_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    consent_id UUID NOT NULL REFERENCES consent_record(consent_id) ON DELETE CASCADE,
    preference_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Every read/export of personal data must produce a row here.
-- `forensic_hold=true` rows survive subject erasure (PDPL Article 16).
CREATE TABLE IF NOT EXISTS data_access_log (
    access_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resource TEXT NOT NULL,
    purpose TEXT NOT NULL,
    outcome TEXT,
    metadata_json JSONB,
    forensic_hold BOOLEAN NOT NULL DEFAULT FALSE
);

-- Generic audit trail for privileged actions (consent change, policy edit, export, etc.).
-- `forensic_hold=true` rows survive subject erasure (PDPL Article 16).
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    metadata_json JSONB,
    forensic_hold BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_consent_user ON consent_record(user_id);
CREATE INDEX IF NOT EXISTS idx_consent_purpose ON consent_record(purpose);
CREATE INDEX IF NOT EXISTS idx_pref_consent ON privacy_preference(consent_id);
CREATE INDEX IF NOT EXISTS idx_access_user ON data_access_log(user_id);
CREATE INDEX IF NOT EXISTS idx_access_ts ON data_access_log(ts);
CREATE INDEX IF NOT EXISTS idx_access_hold ON data_access_log(forensic_hold);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_hold ON audit_log(forensic_hold);
