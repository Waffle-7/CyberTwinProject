\c cybertwin_registry; 

CREATE TABLE IF NOT EXISTS policy (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_name TEXT NOT NULL,
    status TEXT DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS policy_rule (
    policy_rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id UUID NOT NULL REFERENCES policy(policy_id) ON DELETE CASCADE,
    rule_name TEXT NOT NULL,
    condition_json JSONB NOT NULL,
    priority TEXT,
    enabled BOOLEAN DEFAULT TRUE
);
CREATE TABLE IF NOT EXISTS policy_change_log (
    change_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),           --
    user_id UUID NOT NULL,                                          --
    policy_id UUID NOT NULL REFERENCES policy(policy_id),           --
    ts TIMESTAMPTZ DEFAULT NOW(),                                   --
    change_summary TEXT,                                            --
    diff_json JSONB                                                 --
);
CREATE TABLE IF NOT EXISTS "user" (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT UNIQUE NOT NULL,
    display_name TEXT, -- string
    auth_method TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS role (
    role_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role_name TEXT UNIQUE NOT NULL, 
    description TEXT 
);

CREATE TABLE IF NOT EXISTS permission (
    permission_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    perm_code TEXT UNIQUE NOT NULL,
        description TEXT 

);

CREATE TABLE IF NOT EXISTS user_role (
    user_id UUID NOT NULL REFERENCES "user"(user_id) ON DELETE CASCADE, -- uuid FK
    role_id UUID NOT NULL REFERENCES role(role_id) ON DELETE CASCADE,  -- uuid FK
    assigned_at TIMESTAMPTZ DEFAULT NOW(),                             -- string (موجود في الرسم)
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS role_permission (
    role_id UUID NOT NULL REFERENCES role(role_id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permission(permission_id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS device (
    device_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), 
    device_name TEXT NOT NULL,                            
    device_type TEXT NOT NULL,                          
    room_ref TEXT,                                       
    status TEXT DEFAULT 'ACTIVE',                        
    registered_at TIMESTAMPTZ DEFAULT NOW(),              
    ha_entity_id TEXT                                     
);