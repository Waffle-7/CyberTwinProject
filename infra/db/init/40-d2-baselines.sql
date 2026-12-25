\c cybertwin_baselines;

/*-- Telemetry history (training + baseline)
CREATE TABLE IF NOT EXISTS telemetry_history (
  id BIGSERIAL PRIMARY KEY,
  device_id TEXT NOT NULL,
  metric TEXT NOT NULL,
  value DOUBLE PRECISION NOT NULL,
  ts TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry_history(ts);
CREATE INDEX IF NOT EXISTS idx_telemetry_device ON telemetry_history(device_id);

-- Baseline model versions
CREATE TABLE IF NOT EXISTS baseline_models (
  model_id SERIAL PRIMARY KEY,
  model_name TEXT NOT NULL,
  version INT NOT NULL DEFAULT 1,
  model_type TEXT NOT NULL,          -- e.g., statistical, ml
  model_blob_ref TEXT,               -- file path / artifact ref
  trained_from TIMESTAMPTZ,
  trained_to TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (model_name, version)
);


CREATE INDEX IF NOT EXISTS idx_telemetry_metric ON telemetry_history(metric);
-- الجديد
*/

CREATE TABLE IF NOT EXISTS telemetry_records (
telemetry_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), 
   device_id UUID NOT NULL,            
    metric_name TEXT NOT NULL,        
    metric_value DOUBLE PRECISION NOT NULL,
    source TEXT NOT NULL,
    unit TEXT,                         
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS baseline_profiles (
  baseline_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL, 
  profile_name TEXT,
  parameters_json JSONB, 
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS model_versions (
    model_version_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), 
    baseline_id UUID NOT NULL REFERENCES baseline_profiles(baseline_id),
    algorithm TEXT NOT NULL,      
    version_tag TEXT NOT NULL,    
    trained_at TIMESTAMPTZ DEFAULT NOW(), 
    training_meta_json JSONB       
    );

CREATE TABLE IF NOT EXISTS detection_results (
    detection_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    model_version_id UUID NOT NULL REFERENCES model_versions(model_version_id),
    device_id UUID NOT NULL, 
    anomaly_score DOUBLE PRECISION NOT NULL,
    explanation_metadata JSONB, 
    timestamp_window_start TIMESTAMPTZ,
    timestamp_window_end TIMESTAMPTZ,   
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), 
    severity TEXT NOT NULL,                               
    status TEXT NOT NULL DEFAULT 'OPEN',                 
    summary TEXT,                                        
    raised_at TIMESTAMPTZ DEFAULT NOW(),                 
    device_id_ref UUID NOT NULL,                         
    detection_id_ref UUID                                
);
CREATE TABLE IF NOT EXISTS verified_events (
    verified_event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id UUID NOT NULL REFERENCES alerts(alert_id), 
    verdict TEXT NOT NULL, 
    evidence_summary TEXT, 
    verified_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS response_actions (
    action_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    verified_event_id UUID NOT NULL REFERENCES verified_events(verified_event_id),
    policy_rule_id UUID, 
    action_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING', 
requested_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS execution_trace (
    trace_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), 
    action_id UUID NOT NULL REFERENCES response_actions(action_id), 
    step TEXT NOT NULL,      
    result TEXT NOT NULL,   
    details_json JSONB,        
    ts TIMESTAMPTZ DEFAULT NOW()  
);