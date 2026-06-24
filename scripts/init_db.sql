-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Trigger function to update the updated_at timestamp automatically
CREATE OR REPLACE FUNCTION update_modified_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Organizations (Multi-tenant spaces)
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL UNIQUE,
    billing_status VARCHAR(50) DEFAULT 'unpaid' NOT NULL,
    plan_tier VARCHAR(50) DEFAULT 'free' NOT NULL,
    stripe_customer_id VARCHAR(255),
    stripe_subscription_id VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_organizations_modtime ON organizations;
CREATE TRIGGER update_organizations_modtime
    BEFORE UPDATE ON organizations
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- Users
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) NOT NULL UNIQUE,
    username VARCHAR(100) UNIQUE,
    password_hash VARCHAR(255), -- Nullable for OAuth-only users
    phone_number VARCHAR(20), -- For SMS MFA OTP
    role VARCHAR(50) DEFAULT 'member' NOT NULL,
    name VARCHAR(255),
    avatar_url TEXT,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    is_email_verified BOOLEAN DEFAULT FALSE NOT NULL,
    failed_login_attempts INTEGER DEFAULT 0 NOT NULL,
    locked_until TIMESTAMP WITH TIME ZONE,
    last_login_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_users_modtime ON users;
CREATE TRIGGER update_users_modtime
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- Migration/alterations for existing users table if they are missing newer columns
ALTER TABLE users ADD COLUMN IF NOT EXISTS username VARCHAR(100) UNIQUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash VARCHAR(255);
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_number VARCHAR(20);
ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(50) DEFAULT 'member' NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS name VARCHAR(255);
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT TRUE NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_email_verified BOOLEAN DEFAULT FALSE NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP WITH TIME ZONE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;

-- Organization Members mapping table
CREATE TABLE IF NOT EXISTS organization_members (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(50) DEFAULT 'member' NOT NULL,
    joined_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    PRIMARY KEY (organization_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id);

-- API Keys (For developer pipeline integrations)
CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    key_hash VARCHAR(255) NOT NULL UNIQUE,
    prefix VARCHAR(16) NOT NULL,
    scopes VARCHAR(100)[] DEFAULT '{}'::VARCHAR[] NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE,
    last_used_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);

-- Targets (Scope items to scan)
CREATE TABLE IF NOT EXISTS targets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    hostname VARCHAR(255) NOT NULL,
    ip_address VARCHAR(45),
    status VARCHAR(50) DEFAULT 'active' NOT NULL,
    scan_frequency VARCHAR(50) DEFAULT 'on_demand' NOT NULL,
    last_scanned_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_targets_modtime ON targets;
CREATE TRIGGER update_targets_modtime
    BEFORE UPDATE ON targets
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

CREATE INDEX IF NOT EXISTS idx_targets_org ON targets(organization_id);
CREATE INDEX IF NOT EXISTS idx_targets_hostname ON targets(hostname);

-- Scans history tracking
CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    status VARCHAR(50) DEFAULT 'pending' NOT NULL,
    progress INTEGER DEFAULT 0 NOT NULL,
    scan_type VARCHAR(100) NOT NULL,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

-- Vulnerability findings index
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    severity VARCHAR(50) DEFAULT 'low' NOT NULL,
    description TEXT,
    cve_id VARCHAR(50),
    cvss_score NUMERIC(3, 1),
    cvss_vector VARCHAR(100),
    remediation_steps TEXT,
    false_positive BOOLEAN DEFAULT FALSE NOT NULL,
    payload JSONB, -- Flexible storage for tool-specific JSON logs
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vulns_scan ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_target ON vulnerabilities(target_id);
CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulns_payload ON vulnerabilities USING gin (payload);

-- Audit Logs (For compliance tracking e.g. SOC2)
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(255) NOT NULL,
    target_resource VARCHAR(255) NOT NULL,
    details JSONB,
    ip_address VARCHAR(45),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);

-- AI Agent Orchestration Sessions
CREATE TABLE IF NOT EXISTS ai_agent_sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    agent_type VARCHAR(100) NOT NULL,
    status VARCHAR(50) DEFAULT 'idle' NOT NULL,
    tokens_used INTEGER DEFAULT 0 NOT NULL,
    session_cost NUMERIC(10, 4) DEFAULT 0.0000 NOT NULL,
    logs TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_ai_sessions_modtime ON ai_agent_sessions;
CREATE TRIGGER update_ai_sessions_modtime
    BEFORE UPDATE ON ai_agent_sessions
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

CREATE INDEX IF NOT EXISTS idx_ai_sessions_org ON ai_agent_sessions(organization_id);
CREATE INDEX IF NOT EXISTS idx_ai_sessions_scan ON ai_agent_sessions(scan_id);

-- 1. User MFA Configurations
CREATE TABLE IF NOT EXISTS user_mfa (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa_type VARCHAR(50) DEFAULT 'totp' NOT NULL, -- 'totp', 'sms', 'email'
    secret_key BYTEA, -- Nullable (optional for SMS/Email, required for TOTP)
    backup_codes TEXT[] DEFAULT '{}'::TEXT[] NOT NULL,
    is_enabled BOOLEAN DEFAULT FALSE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (user_id, mfa_type)
);

DROP TRIGGER IF EXISTS update_user_mfa_modtime ON user_mfa;
CREATE TRIGGER update_user_mfa_modtime
    BEFORE UPDATE ON user_mfa
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- Migration/alterations for existing user_mfa table if it existed on the VPS
ALTER TABLE user_mfa ALTER COLUMN secret_key DROP NOT NULL;
ALTER TABLE user_mfa DROP CONSTRAINT IF EXISTS user_mfa_user_id_key;
ALTER TABLE user_mfa DROP CONSTRAINT IF EXISTS user_mfa_user_id_mfa_type_key;
ALTER TABLE user_mfa ADD CONSTRAINT user_mfa_user_id_mfa_type_key UNIQUE (user_id, mfa_type);

-- 2. User Sessions (SOC2 Compliance requirement)
CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash VARCHAR(255) NOT NULL UNIQUE,
    ip_address VARCHAR(45),
    user_agent TEXT,
    is_revoked BOOLEAN DEFAULT FALSE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_active_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_token ON user_sessions(session_token_hash);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);

-- 3. Password History (Prevention of password reuse)
CREATE TABLE IF NOT EXISTS password_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_password_history_user ON password_history(user_id);

-- 4. Organization Resource Quotas
CREATE TABLE IF NOT EXISTS organization_quotas (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    max_users INTEGER DEFAULT 10 NOT NULL,
    max_targets INTEGER DEFAULT 50 NOT NULL,
    max_monthly_scans INTEGER DEFAULT 100 NOT NULL,
    max_monthly_tokens INTEGER DEFAULT 5000000 NOT NULL, -- limit AI tokens
    current_monthly_scans INTEGER DEFAULT 0 NOT NULL,
    current_monthly_tokens INTEGER DEFAULT 0 NOT NULL,
    quota_reset_day INTEGER DEFAULT 1 NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_org_quotas_modtime ON organization_quotas;
CREATE TRIGGER update_org_quotas_modtime
    BEFORE UPDATE ON organization_quotas
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- 5. Scan Schedules
CREATE TABLE IF NOT EXISTS scan_schedules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target_id UUID REFERENCES targets(id) ON DELETE CASCADE,
    cron_expression VARCHAR(100) NOT NULL,
    timezone VARCHAR(50) DEFAULT 'UTC' NOT NULL,
    is_enabled BOOLEAN DEFAULT TRUE NOT NULL,
    next_run_at TIMESTAMP WITH TIME ZONE,
    last_run_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_scan_schedules_modtime ON scan_schedules;
CREATE TRIGGER update_scan_schedules_modtime
    BEFORE UPDATE ON scan_schedules
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

CREATE INDEX IF NOT EXISTS idx_scan_schedules_next_run ON scan_schedules(next_run_at) WHERE is_enabled = TRUE;

-- 6. Scope Exclusions (IP/Domain Blacklist)
CREATE TABLE IF NOT EXISTS scope_exclusions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    exclusion_pattern VARCHAR(255) NOT NULL, -- e.g., '192.168.1.0/24', 'internal.corp.com'
    exclusion_type VARCHAR(50) DEFAULT 'ip_range' NOT NULL, -- 'ip_range', 'hostname_pattern', 'subnet'
    reason TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exclusions_org ON scope_exclusions(organization_id);

-- 7. Vulnerability Remediation Workflows (SLAs)
CREATE TABLE IF NOT EXISTS vulnerability_remediations (
    vulnerability_id UUID PRIMARY KEY REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    status VARCHAR(50) DEFAULT 'open' NOT NULL, -- 'open', 'assigned', 'under_review', 'remediated', 'risk_accepted'
    assigned_to UUID REFERENCES users(id) ON DELETE SET NULL,
    due_at TIMESTAMP WITH TIME ZONE, -- SLA deadline based on severity
    resolved_at TIMESTAMP WITH TIME ZONE,
    risk_acceptance_reason TEXT,
    risk_acceptance_expires_at TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_vuln_remediations_modtime ON vulnerability_remediations;
CREATE TRIGGER update_vuln_remediations_modtime
    BEFORE UPDATE ON vulnerability_remediations
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- 8. Vulnerability Comments (Team Collaboration)
CREATE TABLE IF NOT EXISTS vulnerability_comments (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    comment TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vuln_comments_vuln ON vulnerability_comments(vulnerability_id);

-- 9. Compliance Standards Mapping
CREATE TABLE IF NOT EXISTS compliance_mappings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    framework VARCHAR(100) NOT NULL, -- e.g., 'SOC2', 'OWASP_2021', 'PCI_DSS_v4'
    control_id VARCHAR(50) NOT NULL, -- e.g., 'CC6.1', 'A01:2021-Broken Access Control', '6.2'
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_compliance_vuln ON compliance_mappings(vulnerability_id);
CREATE INDEX IF NOT EXISTS idx_compliance_framework ON compliance_mappings(framework, control_id);

-- 10. AI Agent Execution Step Log
CREATE TABLE IF NOT EXISTS ai_agent_steps (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
    step_number INTEGER NOT NULL,
    thought TEXT, -- LLM chain-of-thought step reasoning
    tool_name VARCHAR(100), -- Tool invoked, e.g. 'port_scanner'
    tool_input JSONB,
    tool_output TEXT,
    tokens_used INTEGER DEFAULT 0 NOT NULL,
    duration_ms INTEGER DEFAULT 0 NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_steps_session ON ai_agent_steps(session_id);

-- 11. Granular RBAC Permissions
CREATE TABLE IF NOT EXISTS permissions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) UNIQUE NOT NULL, -- e.g. 'scans:create', 'users:delete'
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE, -- NULL means global system role
    name VARCHAR(100) NOT NULL,
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (organization_id, name)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- 12. Enterprise Single Sign-On (SSO / SAML) Configurations
CREATE TABLE IF NOT EXISTS sso_configs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE UNIQUE,
    provider_type VARCHAR(50) NOT NULL, -- 'saml', 'oidc', 'google', 'okta'
    entry_point TEXT NOT NULL,
    issuer TEXT NOT NULL,
    cert_fingerprint TEXT,
    public_cert TEXT,
    client_secret_encrypted BYTEA,
    domain_restriction VARCHAR(255), -- only allow emails from '@corp.com'
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_sso_configs_modtime ON sso_configs;
CREATE TRIGGER update_sso_configs_modtime
    BEFORE UPDATE ON sso_configs
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- 13. Decentralized Scan Agent Registry (For multi-subnet scanning)
CREATE TABLE IF NOT EXISTS scan_agents (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE, -- NULL for shared global agents
    name VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    agent_version VARCHAR(50) NOT NULL,
    status VARCHAR(50) DEFAULT 'offline' NOT NULL, -- 'online', 'busy', 'offline'
    last_heartbeat_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_scan_agents_modtime ON scan_agents;
CREATE TRIGGER update_scan_agents_modtime
    BEFORE UPDATE ON scan_agents
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

CREATE INDEX IF NOT EXISTS idx_scan_agents_status ON scan_agents(status);

-- 14. Discovered Assets, Ports & Active Services Inventory
CREATE TABLE IF NOT EXISTS discovered_assets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    ip_address VARCHAR(45) NOT NULL,
    hostname VARCHAR(255),
    os_name VARCHAR(100),
    os_version VARCHAR(100),
    device_type VARCHAR(100) DEFAULT 'unknown',
    mac_address VARCHAR(17),
    is_managed BOOLEAN DEFAULT FALSE NOT NULL, -- True if linked to a target scope
    first_seen_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (organization_id, ip_address)
);

CREATE TABLE IF NOT EXISTS asset_ports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asset_id UUID NOT NULL REFERENCES discovered_assets(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    protocol VARCHAR(10) NOT NULL, -- 'tcp', 'udp'
    status VARCHAR(50) DEFAULT 'open' NOT NULL,
    service_name VARCHAR(100),
    service_version TEXT,
    banner_grab TEXT,
    last_detected_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (asset_id, port, protocol)
);

CREATE INDEX IF NOT EXISTS idx_ports_asset ON asset_ports(asset_id);

-- 15. Vulnerability Exceptions (Formal risk approvals)
CREATE TABLE IF NOT EXISTS vulnerability_exceptions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    vulnerability_title VARCHAR(255) NOT NULL, -- matches on finding title or CVE
    cve_id VARCHAR(50),
    reason TEXT NOT NULL, -- e.g. 'Compensating control in place'
    approved_by UUID REFERENCES users(id) ON DELETE SET NULL,
    expires_at TIMESTAMP WITH TIME ZONE,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_exceptions_modtime ON vulnerability_exceptions;
CREATE TRIGGER update_exceptions_modtime
    BEFORE UPDATE ON vulnerability_exceptions
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- 16. Local Threat Intelligence Feed Cache
CREATE TABLE IF NOT EXISTS threat_intel_cves (
    cve_id VARCHAR(50) PRIMARY KEY,
    description TEXT NOT NULL,
    cvss_score NUMERIC(3,1),
    cvss_vector VARCHAR(100),
    published_at TIMESTAMP WITH TIME ZONE,
    last_modified_at TIMESTAMP WITH TIME ZONE,
    remediation_guidance TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_intel_epss (
    cve_id VARCHAR(50) PRIMARY KEY REFERENCES threat_intel_cves(cve_id) ON DELETE CASCADE,
    epss_score NUMERIC(5,4) NOT NULL, -- probability of exploitability (0.0 to 1.0)
    epss_percentile NUMERIC(5,4) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE TABLE IF NOT EXISTS cisa_kev (
    cve_id VARCHAR(50) PRIMARY KEY REFERENCES threat_intel_cves(cve_id) ON DELETE CASCADE,
    vendor_project VARCHAR(255) NOT NULL,
    product VARCHAR(255) NOT NULL,
    vulnerability_name TEXT NOT NULL,
    action_required TEXT,
    due_date TIMESTAMP WITH TIME ZONE,
    added_at TIMESTAMP WITH TIME ZONE NOT NULL
);

-- 17. Prompt Template Management (Version control for AI agent behaviors)
CREATE TABLE IF NOT EXISTS ai_prompt_templates (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) NOT NULL,
    version INTEGER DEFAULT 1 NOT NULL,
    system_prompt TEXT NOT NULL,
    user_prompt_template TEXT NOT NULL,
    temperature NUMERIC(2,1) DEFAULT 0.0 NOT NULL,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (name, version)
);

-- 18. AI Human-in-the-Loop Authorization Gates
CREATE TABLE IF NOT EXISTS ai_hitl_queue (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
    requested_action VARCHAR(255) NOT NULL, -- e.g. 'exploit:metasploit:cve-2023-xxxx'
    context_data JSONB, -- stores target details and safety analysis
    status VARCHAR(50) DEFAULT 'pending' NOT NULL, -- 'pending', 'approved', 'rejected'
    reviewer_id UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewer_comments TEXT,
    decided_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hitl_queue_status ON ai_hitl_queue(status) WHERE status = 'pending';

-- 19. Metered Billing Events Log
CREATE TABLE IF NOT EXISTS metered_billing_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_type VARCHAR(100) NOT NULL, -- 'scan_host', 'ai_tokens', 'vector_queries'
    quantity INTEGER DEFAULT 1 NOT NULL,
    cost_usd NUMERIC(10, 6) DEFAULT 0.000000 NOT NULL,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_billing_events_org ON metered_billing_events(organization_id, created_at DESC);

-- 20. Reporting Schedules
CREATE TABLE IF NOT EXISTS report_schedules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    format VARCHAR(20) DEFAULT 'pdf' NOT NULL, -- 'pdf', 'json', 'csv'
    recipients TEXT[] DEFAULT '{}'::TEXT[] NOT NULL,
    cron_expression VARCHAR(100) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE TABLE IF NOT EXISTS report_exports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    schedule_id UUID REFERENCES report_schedules(id) ON DELETE SET NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    generated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

-- 21. AI Agents Registry
CREATE TABLE IF NOT EXISTS ai_agents (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) UNIQUE NOT NULL, -- e.g. 'recon_agent', 'exploit_agent', 'compliance_agent'
    display_name VARCHAR(100) NOT NULL,
    description TEXT,
    default_model VARCHAR(100) DEFAULT 'claude-3-5-sonnet' NOT NULL,
    provider VARCHAR(100) DEFAULT 'anthropic' NOT NULL, -- 'openai', 'anthropic', 'ollama'
    temperature NUMERIC(2,1) DEFAULT 0.2 NOT NULL,
    max_tokens INTEGER DEFAULT 4096 NOT NULL,
    config JSONB DEFAULT '{}'::JSONB NOT NULL,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_ai_agents_modtime ON ai_agents;
CREATE TRIGGER update_ai_agents_modtime
    BEFORE UPDATE ON ai_agents
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- 22. Alter Sessions to add hierarchy & agent linkages
ALTER TABLE ai_agent_sessions 
    ADD COLUMN IF NOT EXISTS parent_session_id UUID REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS agent_id UUID REFERENCES ai_agents(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_ai_sessions_parent ON ai_agent_sessions(parent_session_id);
CREATE INDEX IF NOT EXISTS idx_ai_sessions_agent ON ai_agent_sessions(agent_id);

-- 23. Agent-to-Agent Message Bus
CREATE TABLE IF NOT EXISTS ai_agent_messages (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
    sender_session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
    recipient_session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
    message_type VARCHAR(100) DEFAULT 'text' NOT NULL, -- 'text', 'tool_result', 'task_delegation', 'critical_alert'
    content TEXT NOT NULL,
    metadata JSONB DEFAULT '{}'::JSONB NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_messages_session ON ai_agent_messages(session_id);
CREATE INDEX IF NOT EXISTS idx_agent_messages_sender ON ai_agent_messages(sender_session_id);
CREATE INDEX IF NOT EXISTS idx_agent_messages_recipient ON ai_agent_messages(recipient_session_id);

-- 24. Authorized Tools Registry per Agent
CREATE TABLE IF NOT EXISTS ai_agent_tools (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    agent_id UUID NOT NULL REFERENCES ai_agents(id) ON DELETE CASCADE,
    tool_name VARCHAR(100) NOT NULL, -- e.g., 'nmap_scanner', 'exploit_sender'
    description TEXT,
    is_dangerous BOOLEAN DEFAULT FALSE NOT NULL, -- if true, requires HITL review
    parameters_schema JSONB, -- JSON Schema validating tool arguments
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (agent_id, tool_name)
);

CREATE INDEX IF NOT EXISTS idx_agent_tools_agent ON ai_agent_tools(agent_id);

-- 25. Target Subnet CIDR Ranges
CREATE TABLE IF NOT EXISTS target_subnets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    cidr_range VARCHAR(50) NOT NULL, -- e.g. '10.0.0.0/24'
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subnets_target ON target_subnets(target_id);

-- 26. Diagnostic Scan Logs (SOC2 debug audits)
CREATE TABLE IF NOT EXISTS scan_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    log_level VARCHAR(20) DEFAULT 'info' NOT NULL, -- 'debug', 'info', 'warn', 'error'
    component VARCHAR(100) NOT NULL, -- e.g. 'nmap_scanner', 'agent_orchestrator'
    message TEXT NOT NULL,
    stack_trace TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_logs_scan ON scan_logs(scan_id, log_level);

-- 27. Webhook Notification Integrations
CREATE TABLE IF NOT EXISTS webhook_configs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    secret_token VARCHAR(255) NOT NULL, -- signed payloads
    events VARCHAR(100)[] DEFAULT '{*}'::VARCHAR[] NOT NULL,
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

DROP TRIGGER IF EXISTS update_webhooks_modtime ON webhook_configs;
CREATE TRIGGER update_webhooks_modtime
    BEFORE UPDATE ON webhook_configs
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    webhook_id UUID NOT NULL REFERENCES webhook_configs(id) ON DELETE CASCADE,
    event_type VARCHAR(100) NOT NULL,
    payload JSONB NOT NULL,
    response_status INTEGER,
    response_body TEXT,
    duration_ms INTEGER,
    status VARCHAR(50) DEFAULT 'success' NOT NULL, -- 'success', 'failed'
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook ON webhook_deliveries(webhook_id);

-- 28. Vulnerability Reverification Tracker
CREATE TABLE IF NOT EXISTS vulnerability_verifications (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL, -- scan triggered for verification
    status VARCHAR(50) DEFAULT 'pending' NOT NULL, -- 'pending', 'passed', 'failed'
    verified_by UUID REFERENCES users(id) ON DELETE SET NULL, -- optional manual verifier
    verification_notes TEXT,
    verified_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_verifications_vuln ON vulnerability_verifications(vulnerability_id);

-- 29. AI Prompt Feedback Loop (RLHF / AI Training)
CREATE TABLE IF NOT EXISTS ai_agent_feedback (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id UUID NOT NULL REFERENCES ai_agent_sessions(id) ON DELETE CASCADE,
    step_id UUID REFERENCES ai_agent_steps(id) ON DELETE SET NULL,
    vulnerability_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    rating INTEGER CHECK (rating >= 1 AND rating <= 5) NOT NULL, -- 1 to 5 stars
    is_false_positive BOOLEAN DEFAULT FALSE NOT NULL,
    feedback_text TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_feedback_vuln ON ai_agent_feedback(vulnerability_id);

-- 30. SOC2 Data Retention Policies
CREATE TABLE IF NOT EXISTS data_retention_policies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    table_name VARCHAR(100) NOT NULL,
    retention_days INTEGER NOT NULL,
    action VARCHAR(50) DEFAULT 'delete' NOT NULL, -- 'delete', 'archive'
    is_enabled BOOLEAN DEFAULT TRUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (organization_id, table_name)
);

DROP TRIGGER IF EXISTS update_retention_modtime ON data_retention_policies;
CREATE TRIGGER update_retention_modtime
    BEFORE UPDATE ON data_retention_policies
    FOR EACH ROW
    EXECUTE FUNCTION update_modified_column();

-- 31. Vector Store Sync Logs (Postgres ➔ Qdrant Sync)
CREATE TABLE IF NOT EXISTS vector_sync_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    collection_name VARCHAR(100) NOT NULL, -- e.g. 'threat_knowledge', 'agent_memory'
    record_id UUID NOT NULL, -- ID of the synced relational row
    operation VARCHAR(50) NOT NULL, -- 'insert', 'update', 'delete'
    status VARCHAR(50) DEFAULT 'completed' NOT NULL, -- 'completed', 'failed'
    error_message TEXT,
    synced_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vector_sync_status ON vector_sync_logs(status) WHERE status = 'failed';

-- 32. Enable Cryptography extension
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 33. Enable Row Level Security (RLS) on Tenant-specific tables
ALTER TABLE targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE vulnerabilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_agent_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE scope_exclusions ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_quotas ENABLE ROW LEVEL SECURITY;

-- 34. Define Tenant Isolation Policies (Checking session context variable)
DROP POLICY IF EXISTS tenant_isolation_targets ON targets;
CREATE POLICY tenant_isolation_targets ON targets
    FOR ALL USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

DROP POLICY IF EXISTS tenant_isolation_scans ON scans;
CREATE POLICY tenant_isolation_scans ON scans
    FOR ALL USING (target_id IN (SELECT id FROM targets));

DROP POLICY IF EXISTS tenant_isolation_vulnerabilities ON vulnerabilities;
CREATE POLICY tenant_isolation_vulnerabilities ON vulnerabilities
    FOR ALL USING (target_id IN (SELECT id FROM targets));

DROP POLICY IF EXISTS tenant_isolation_ai_sessions ON ai_agent_sessions;
CREATE POLICY tenant_isolation_ai_sessions ON ai_agent_sessions
    FOR ALL USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

DROP POLICY IF EXISTS tenant_isolation_webhooks ON webhook_configs;
CREATE POLICY tenant_isolation_webhooks ON webhook_configs
    FOR ALL USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

DROP POLICY IF EXISTS tenant_isolation_exclusions ON scope_exclusions;
CREATE POLICY tenant_isolation_exclusions ON scope_exclusions
    FOR ALL USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

DROP POLICY IF EXISTS tenant_isolation_schedules ON scan_schedules;
CREATE POLICY tenant_isolation_schedules ON scan_schedules
    FOR ALL USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

DROP POLICY IF EXISTS tenant_isolation_quotas ON organization_quotas;
CREATE POLICY tenant_isolation_quotas ON organization_quotas
    FOR ALL USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

-- 35. IP Reputation Threat Intelligence Cache
CREATE TABLE IF NOT EXISTS threat_intel_ip_reputation (
    ip_address VARCHAR(45) PRIMARY KEY,
    category VARCHAR(100) NOT NULL, -- 'botnet', 'tor_exit', 'malware_host', 'vpn'
    confidence_score INTEGER CHECK (confidence_score >= 0 AND confidence_score <= 100) NOT NULL,
    source_feed VARCHAR(100) NOT NULL,
    first_seen_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ip_rep_lookup ON threat_intel_ip_reputation(ip_address);

-- 36. Qdrant Sync Pipeline Queue
CREATE TABLE IF NOT EXISTS vector_sync_queue (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    collection_name VARCHAR(100) NOT NULL,
    record_id UUID NOT NULL,
    operation VARCHAR(50) NOT NULL, -- 'insert', 'update', 'delete'
    attempts INTEGER DEFAULT 0 NOT NULL,
    status VARCHAR(50) DEFAULT 'pending' NOT NULL, -- 'pending', 'processing', 'completed', 'failed'
    last_error TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vector_sync_pending ON vector_sync_queue(status) WHERE status = 'pending';

-- 37. Materialized Dashboard Views (Pre-computed metrics)
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_organization_vulnerability_statistics AS
SELECT 
    t.organization_id,
    v.severity,
    COUNT(v.id) AS vulnerability_count,
    MAX(v.created_at) AS last_detected_at
FROM vulnerabilities v
JOIN targets t ON v.target_id = t.id
GROUP BY t.organization_id, v.severity;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_vuln_stats ON mv_organization_vulnerability_statistics(organization_id, severity);

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_remediation_sla_compliance AS
SELECT 
    t.organization_id,
    COUNT(vr.vulnerability_id) AS total_remediations,
    SUM(CASE WHEN vr.status = 'remediated' AND vr.resolved_at <= vr.due_at THEN 1 ELSE 0 END) AS in_sla_count,
    SUM(CASE WHEN vr.resolved_at > vr.due_at THEN 1 ELSE 0 END) AS out_of_sla_count,
    SUM(CASE WHEN vr.status = 'open' AND now() > vr.due_at THEN 1 ELSE 0 END) AS breached_count
FROM vulnerability_remediations vr
JOIN vulnerabilities v ON vr.vulnerability_id = v.id
JOIN targets t ON v.target_id = t.id
GROUP BY t.organization_id;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_sla_compliance ON mv_remediation_sla_compliance(organization_id);

-- 38. Database Trigger alert queueing
CREATE TABLE IF NOT EXISTS critical_alerts_dispatch_queue (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    alert_payload JSONB NOT NULL,
    status VARCHAR(50) DEFAULT 'pending' NOT NULL, -- 'pending', 'sent', 'failed'
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE OR REPLACE FUNCTION queue_critical_vulnerability_alert()
RETURNS TRIGGER AS $$
DECLARE
    org_id UUID;
BEGIN
    IF NEW.severity = 'critical' THEN
        -- Safely extract organization ID via target lookup
        SELECT organization_id INTO org_id FROM targets WHERE id = NEW.target_id;
        
        IF org_id IS NOT NULL THEN
            INSERT INTO critical_alerts_dispatch_queue (organization_id, vulnerability_id, alert_payload)
            VALUES (
                org_id, 
                NEW.id, 
                json_build_object(
                    'event', 'critical_vulnerability_detected',
                    'vulnerability_id', NEW.id,
                    'title', NEW.title,
                    'cve_id', NEW.cve_id,
                    'cvss_score', NEW.cvss_score,
                    'detected_at', NEW.created_at
                )::jsonb
            );
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS trigger_critical_vuln_alert ON vulnerabilities;
CREATE TRIGGER trigger_critical_vuln_alert
    AFTER INSERT ON vulnerabilities
    FOR EACH ROW
    EXECUTE FUNCTION queue_critical_vulnerability_alert();

-- 39. Cryptographic AES-256 Vault Helpers
CREATE OR REPLACE FUNCTION vault_encrypt(plaintext TEXT, key_phrase TEXT)
RETURNS BYTEA AS $$
BEGIN
    RETURN pgp_sym_encrypt(plaintext, key_phrase, 'compress-algo=1, cipher-algo=aes256');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION vault_decrypt(ciphertext BYTEA, key_phrase TEXT)
RETURNS TEXT AS $$
BEGIN
    RETURN pgp_sym_decrypt(ciphertext, key_phrase);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 40. OAuth Linked Accounts Mapping
CREATE TABLE IF NOT EXISTS user_oauth_accounts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(50) NOT NULL, -- 'google', 'microsoft', 'github', 'apple'
    provider_user_id VARCHAR(255) NOT NULL, -- ID returned by the provider
    email VARCHAR(255),
    avatar_url TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL,
    UNIQUE (provider, provider_user_id)
);

CREATE INDEX IF NOT EXISTS idx_oauth_user ON user_oauth_accounts(user_id);
ALTER TABLE user_oauth_accounts ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_oauth ON user_oauth_accounts;
CREATE POLICY tenant_isolation_oauth ON user_oauth_accounts
    FOR ALL USING (user_id = current_setting('app.current_user_id', true)::uuid); -- Restricted to current user context

-- 41. Verification Codes & OTP Cache
CREATE TABLE IF NOT EXISTS verification_codes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash VARCHAR(255) NOT NULL, -- Hashed OTP code/token
    purpose VARCHAR(100) NOT NULL, -- 'mfa_sms', 'mfa_email', 'email_verification', 'password_reset'
    is_used BOOLEAN DEFAULT FALSE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_verification_lookup ON verification_codes(user_id, purpose, is_used) WHERE is_used = FALSE;
ALTER TABLE verification_codes ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_verifications ON verification_codes;
CREATE POLICY tenant_isolation_verifications ON verification_codes
    FOR ALL USING (user_id = current_setting('app.current_user_id', true)::uuid);

-- 42. Enable Row-Level Security for User MFA, Session, and Password History tables
ALTER TABLE user_mfa ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_mfa ON user_mfa;
CREATE POLICY tenant_isolation_mfa ON user_mfa
    FOR ALL USING (user_id = current_setting('app.current_user_id', true)::uuid);

ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_sessions ON user_sessions;
CREATE POLICY tenant_isolation_sessions ON user_sessions
    FOR ALL USING (user_id = current_setting('app.current_user_id', true)::uuid);

ALTER TABLE password_history ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_password_history ON password_history;
CREATE POLICY tenant_isolation_password_history ON password_history
    FOR ALL USING (user_id = current_setting('app.current_user_id', true)::uuid);

-- 43. Authentication Database Functions (Secure registration, credential verification, and MFA/OTP verification)

-- Register a new user with email, username, password, and name
CREATE OR REPLACE FUNCTION register_user(
    p_email VARCHAR(255),
    p_username VARCHAR(100),
    p_password TEXT,
    p_name VARCHAR(255) DEFAULT NULL
)
RETURNS UUID AS $$
DECLARE
    v_user_id UUID;
    v_password_hash VARCHAR(255);
BEGIN
    -- Hash the password using blowfish (bcrypt) via pgcrypto
    v_password_hash := crypt(p_password, gen_salt('bf', 10));
    
    INSERT INTO users (email, username, password_hash, name, is_active)
    VALUES (LOWER(TRIM(p_email)), TRIM(p_username), v_password_hash, p_name, TRUE)
    RETURNING id INTO v_user_id;
    
    -- Write to audit logs
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (v_user_id, 'user.register', 'users', json_build_object('email', p_email, 'username', p_username)::jsonb);
    
    RETURN v_user_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Register/Link an OAuth user
CREATE OR REPLACE FUNCTION register_oauth_user(
    p_email VARCHAR(255),
    p_username VARCHAR(100),
    p_name VARCHAR(255),
    p_provider VARCHAR(50),
    p_provider_user_id VARCHAR(255),
    p_avatar_url TEXT DEFAULT NULL
)
RETURNS UUID AS $$
DECLARE
    v_user_id UUID;
BEGIN
    -- Check if user already exists by email
    SELECT id INTO v_user_id FROM users WHERE email = LOWER(TRIM(p_email));
    
    -- If user does not exist, create the user account
    IF v_user_id IS NULL THEN
        INSERT INTO users (email, username, name, avatar_url, is_active, is_email_verified)
        VALUES (LOWER(TRIM(p_email)), TRIM(p_username), p_name, p_avatar_url, TRUE, TRUE)
        RETURNING id INTO v_user_id;
        
        -- Log registration audit
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (v_user_id, 'user.register_oauth', 'users', json_build_object('email', p_email, 'provider', p_provider)::jsonb);
    ELSE
        -- Mark as verified since they linked via OAuth successfully
        UPDATE users SET is_email_verified = TRUE WHERE id = v_user_id;
    END IF;
    
    -- Link OAuth provider to user (ignore if link already exists)
    INSERT INTO user_oauth_accounts (user_id, provider, provider_user_id, email, avatar_url)
    VALUES (v_user_id, LOWER(p_provider), p_provider_user_id, LOWER(TRIM(p_email)), p_avatar_url)
    ON CONFLICT (provider, provider_user_id) DO UPDATE 
    SET email = EXCLUDED.email, avatar_url = EXCLUDED.avatar_url, updated_at = now();
    
    RETURN v_user_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Verify credentials with email or username, handles lockout logic
CREATE OR REPLACE FUNCTION authenticate_user_credentials(
    p_login_identifier VARCHAR(255),
    p_password TEXT
)
RETURNS TABLE (
    user_id UUID,
    email VARCHAR(255),
    username VARCHAR(100),
    name VARCHAR(255),
    role VARCHAR(50),
    is_mfa_enabled BOOLEAN,
    status VARCHAR(50), -- 'success', 'locked', 'invalid_credentials', 'inactive'
    locked_until_time TIMESTAMP WITH TIME ZONE
) AS $$
DECLARE
    v_user users%ROWTYPE;
    v_mfa_exists BOOLEAN;
    v_pw_matches BOOLEAN;
BEGIN
    -- Find user by email or username
    SELECT * INTO v_user FROM users 
    WHERE users.email = LOWER(TRIM(p_login_identifier)) OR users.username = TRIM(p_login_identifier);
    
    -- If user doesn't exist
    IF v_user.id IS NULL THEN
        RETURN QUERY SELECT NULL::UUID, NULL::VARCHAR, NULL::VARCHAR, NULL::VARCHAR, NULL::VARCHAR, FALSE, 'invalid_credentials'::VARCHAR, NULL::TIMESTAMP WITH TIME ZONE;
        RETURN;
    END IF;
    
    -- Check if account is locked
    IF v_user.locked_until IS NOT NULL AND v_user.locked_until > now() THEN
        -- Log failed attempt due to lockout
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (v_user.id, 'user.login_attempt_locked', 'users', json_build_object('login_identifier', p_login_identifier)::jsonb);
        
        RETURN QUERY SELECT v_user.id, v_user.email, v_user.username, v_user.name, v_user.role, FALSE, 'locked'::VARCHAR, v_user.locked_until;
        RETURN;
    END IF;
    
    -- Check if account is active
    IF NOT v_user.is_active THEN
        RETURN QUERY SELECT v_user.id, v_user.email, v_user.username, v_user.name, v_user.role, FALSE, 'inactive'::VARCHAR, NULL::TIMESTAMP WITH TIME ZONE;
        RETURN;
    END IF;
    
    -- Check if password hash is present (OAuth-only accounts might not have one)
    IF v_user.password_hash IS NULL THEN
        -- Increment failed attempts
        UPDATE users 
        SET failed_login_attempts = users.failed_login_attempts + 1,
            locked_until = CASE WHEN users.failed_login_attempts + 1 >= 5 THEN now() + INTERVAL '15 minutes' ELSE NULL END
        WHERE users.id = v_user.id;
        
        RETURN QUERY SELECT v_user.id, v_user.email, v_user.username, v_user.name, v_user.role, FALSE, 'invalid_credentials'::VARCHAR, 
                            CASE WHEN v_user.failed_login_attempts + 1 >= 5 THEN now() + INTERVAL '15 minutes' ELSE NULL END;
        RETURN;
    END IF;

    -- Verify password
    v_pw_matches := (v_user.password_hash = crypt(p_password, v_user.password_hash));
    
    IF v_pw_matches THEN
        -- Check if email is verified
        IF NOT v_user.is_email_verified THEN
            RETURN QUERY SELECT v_user.id, v_user.email, v_user.username, v_user.name, v_user.role, FALSE, 'email_unverified'::VARCHAR, NULL::TIMESTAMP WITH TIME ZONE;
            RETURN;
        END IF;

        -- Check if MFA is enabled for the user
        SELECT EXISTS (
            SELECT 1 FROM user_mfa WHERE user_mfa.user_id = v_user.id AND user_mfa.is_enabled = TRUE
        ) INTO v_mfa_exists;
        
        -- Reset failed attempts on success, update last login
        UPDATE users 
        SET failed_login_attempts = 0,
            locked_until = NULL,
            last_login_at = now()
        WHERE users.id = v_user.id;
        
        -- Log login success audit
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (v_user.id, 'user.login_success', 'users', json_build_object('mfa_required', v_mfa_exists)::jsonb);
        
        RETURN QUERY SELECT v_user.id, v_user.email, v_user.username, v_user.name, v_user.role, v_mfa_exists, 'success'::VARCHAR, NULL::TIMESTAMP WITH TIME ZONE;
    ELSE
        -- Password mismatch: increment failed attempts
        UPDATE users 
        SET failed_login_attempts = users.failed_login_attempts + 1,
            locked_until = CASE WHEN users.failed_login_attempts + 1 >= 5 THEN now() + INTERVAL '15 minutes' ELSE NULL END
        WHERE users.id = v_user.id;
        
        -- Log login failure audit
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (v_user.id, 'user.login_failed', 'users', json_build_object('reason', 'incorrect_password')::jsonb);
        
        RETURN QUERY SELECT v_user.id, v_user.email, v_user.username, v_user.name, v_user.role, FALSE, 'invalid_credentials'::VARCHAR, 
                            CASE WHEN v_user.failed_login_attempts + 1 >= 5 THEN now() + INTERVAL '15 minutes' ELSE NULL END;
    END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Generate and hash a verification code (numeric OTP) for SMS or Email MFA, or email verification
CREATE OR REPLACE FUNCTION create_verification_code(
    p_user_id UUID,
    p_purpose VARCHAR(100),
    p_expiry_minutes INTEGER DEFAULT 10
)
RETURNS VARCHAR(10) AS $$
DECLARE
    v_raw_code VARCHAR(10);
    v_code_hash VARCHAR(255);
BEGIN
    -- Generate a cryptographically random-looking 6-digit code
    v_raw_code := lpad(floor(random() * 900000 + 100000)::integer::text, 6, '0');
    
    -- Hash the code using SHA-256 for secure DB storage
    v_code_hash := encode(digest(v_raw_code, 'sha256'), 'hex');
    
    -- Mark previous active codes of this purpose for this user as used/invalidated
    UPDATE verification_codes 
    SET is_used = TRUE 
    WHERE user_id = p_user_id AND purpose = p_purpose AND is_used = FALSE;
    
    -- Insert new verification code
    INSERT INTO verification_codes (user_id, code_hash, purpose, expires_at)
    VALUES (p_user_id, v_code_hash, p_purpose, now() + (p_expiry_minutes || ' minutes')::INTERVAL);
    
    -- Write to audit logs
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (p_user_id, 'verification_code.created', 'verification_codes', json_build_object('purpose', p_purpose)::jsonb);
    
    RETURN v_raw_code;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Verify verification code (numeric OTP)
CREATE OR REPLACE FUNCTION verify_verification_code(
    p_user_id UUID,
    p_purpose VARCHAR(100),
    p_raw_code VARCHAR(10)
)
RETURNS BOOLEAN AS $$
DECLARE
    v_code_hash VARCHAR(255);
    v_valid BOOLEAN := FALSE;
    v_record_id UUID;
BEGIN
    -- Recreate the SHA-256 hash
    v_code_hash := encode(digest(p_raw_code, 'sha256'), 'hex');
    
    -- Search for a matching unused and unexpired code
    SELECT id INTO v_record_id 
    FROM verification_codes
    WHERE user_id = p_user_id 
      AND purpose = p_purpose 
      AND code_hash = v_code_hash 
      AND is_used = FALSE 
      AND expires_at > now()
    LIMIT 1;
    
    IF v_record_id IS NOT NULL THEN
        -- Mark as used
        UPDATE verification_codes 
        SET is_used = TRUE 
        WHERE id = v_record_id;
        
        v_valid := TRUE;
        
        -- Log success
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (p_user_id, 'verification_code.success', 'verification_codes', json_build_object('purpose', p_purpose)::jsonb);
    ELSE
        -- Log failure
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (p_user_id, 'verification_code.failure', 'verification_codes', json_build_object('purpose', p_purpose)::jsonb);
    END IF;
    
    RETURN v_valid;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Register/Enable TOTP or other MFA for a user
CREATE OR REPLACE FUNCTION register_user_mfa(
    p_user_id UUID,
    p_mfa_type VARCHAR(50),
    p_secret_key TEXT,
    p_backup_codes TEXT[],
    p_vault_key TEXT
)
RETURNS UUID AS $$
DECLARE
    v_mfa_id UUID;
    v_encrypted_secret BYTEA;
BEGIN
    -- Encrypt secret key using vault helper
    v_encrypted_secret := vault_encrypt(p_secret_key, p_vault_key);
    
    INSERT INTO user_mfa (user_id, mfa_type, secret_key, backup_codes, is_enabled)
    VALUES (p_user_id, p_mfa_type, v_encrypted_secret, p_backup_codes, TRUE)
    ON CONFLICT (user_id, mfa_type) DO UPDATE 
    SET secret_key = EXCLUDED.secret_key,
        backup_codes = EXCLUDED.backup_codes,
        is_enabled = TRUE,
        updated_at = now()
    RETURNING id INTO v_mfa_id;
    
    -- Write to audit logs
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (p_user_id, 'user.mfa_registered', 'user_mfa', json_build_object('mfa_type', p_mfa_type)::jsonb);
    
    RETURN v_mfa_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Get decrypted MFA secret for validation (restricted to app role / backend)
CREATE OR REPLACE FUNCTION get_user_mfa_secret(
    p_user_id UUID,
    p_mfa_type VARCHAR(50),
    p_vault_key TEXT
)
RETURNS TEXT AS $$
DECLARE
    v_encrypted_secret BYTEA;
BEGIN
    SELECT secret_key INTO v_encrypted_secret 
    FROM user_mfa 
    WHERE user_id = p_user_id AND mfa_type = p_mfa_type AND is_enabled = TRUE;
    
    IF v_encrypted_secret IS NULL THEN
        RETURN NULL;
    END IF;
    
    RETURN vault_decrypt(v_encrypted_secret, p_vault_key);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- 44. User Email History (To allow recovery/revert when an account gets hijacked and the email is changed)
CREATE TABLE IF NOT EXISTS user_email_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    old_email VARCHAR(255) NOT NULL,
    new_email VARCHAR(255) NOT NULL,
    revert_token_hash VARCHAR(255) NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_history_token ON user_email_history(revert_token_hash);
ALTER TABLE user_email_history ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_email_history ON user_email_history;
CREATE POLICY tenant_isolation_email_history ON user_email_history
    FOR ALL USING (user_id = current_setting('app.current_user_id', true)::uuid);

-- 45. Account Recovery Tokens (For password reset or MFA bypass tokens)
CREATE TABLE IF NOT EXISTS account_recovery_tokens (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(255) NOT NULL UNIQUE,
    token_type VARCHAR(50) NOT NULL, -- 'password_reset', 'mfa_bypass'
    is_used BOOLEAN DEFAULT FALSE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT timezone('utc'::text, now()) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_token_hash ON account_recovery_tokens(token_hash);
ALTER TABLE account_recovery_tokens ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_recovery_tokens ON account_recovery_tokens;
CREATE POLICY tenant_isolation_recovery_tokens ON account_recovery_tokens
    FOR ALL USING (user_id = current_setting('app.current_user_id', true)::uuid);

-- 46. Recovery & Soft Delete Functions

-- Consume a backup code for MFA bypass (one-time use)
CREATE OR REPLACE FUNCTION use_mfa_backup_code(
    p_user_id UUID,
    p_backup_code TEXT
)
RETURNS BOOLEAN AS $$
DECLARE
    v_mfa_id UUID;
    v_codes TEXT[];
    v_code_found BOOLEAN := FALSE;
    v_new_codes TEXT[] := '{}'::TEXT[];
    v_elem TEXT;
BEGIN
    -- Get TOTP MFA row for this user
    SELECT id, backup_codes INTO v_mfa_id, v_codes 
    FROM user_mfa 
    WHERE user_id = p_user_id AND mfa_type = 'totp' AND is_enabled = TRUE;
    
    IF v_mfa_id IS NULL THEN
        RETURN FALSE;
    END IF;
    
    -- Iterate and check if the code exists
    FOREACH v_elem IN ARRAY v_codes LOOP
        IF v_elem = p_backup_code THEN
            v_code_found := TRUE;
        ELSE
            v_new_codes := array_append(v_new_codes, v_elem);
        END IF;
    END LOOP;
    
    -- If found, update backup codes array to remove it
    IF v_code_found THEN
        UPDATE user_mfa 
        SET backup_codes = v_new_codes,
            updated_at = now()
        WHERE id = v_mfa_id;
        
        -- Write audit log
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (p_user_id, 'mfa.backup_code_used', 'user_mfa', '{}'::jsonb);
        
        RETURN TRUE;
    END IF;
    
    -- Write failed attempt to audit log
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (p_user_id, 'mfa.backup_code_failed', 'user_mfa', '{}'::jsonb);
    
    RETURN FALSE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Initiate email change (stores revert token for old email security recovery)
CREATE OR REPLACE FUNCTION initiate_email_change(
    p_user_id UUID,
    p_new_email VARCHAR(255),
    p_expiry_days INTEGER DEFAULT 7
)
RETURNS VARCHAR(64) AS $$
DECLARE
    v_old_email VARCHAR(255);
    v_raw_token VARCHAR(64);
    v_token_hash VARCHAR(255);
BEGIN
    -- Get current email
    SELECT email INTO v_old_email FROM users WHERE id = p_user_id;
    
    IF v_old_email IS NULL THEN
        RAISE EXCEPTION 'User not found';
    END IF;
    
    -- Generate cryptographically secure random token (64 hex characters)
    v_raw_token := encode(gen_random_bytes(32), 'hex');
    -- Hash the token using SHA-256 for secure database storage
    v_token_hash := encode(digest(v_raw_token, 'sha256'), 'hex');
    
    -- Record in history
    INSERT INTO user_email_history (user_id, old_email, new_email, revert_token_hash, expires_at)
    VALUES (p_user_id, v_old_email, LOWER(TRIM(p_new_email)), v_token_hash, now() + (p_expiry_days || ' days')::INTERVAL);
    
    -- Update user email to new email
    UPDATE users 
    SET email = LOWER(TRIM(p_new_email)),
        updated_at = now()
    WHERE id = p_user_id;
    
    -- Log email change audit
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (p_user_id, 'user.email_change_initiated', 'users', json_build_object('old_email', v_old_email, 'new_email', p_new_email)::jsonb);
    
    RETURN v_raw_token; -- Return raw token so the backend can email it to the OLD email
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Revert email change using the revert token (Account Recovery after hacking)
CREATE OR REPLACE FUNCTION revert_email_change(
    p_raw_token VARCHAR(64)
)
RETURNS TABLE (
    success BOOLEAN,
    user_id UUID,
    restored_email VARCHAR(255)
) AS $$
DECLARE
    v_token_hash VARCHAR(255);
    v_history_rec user_email_history%ROWTYPE;
BEGIN
    -- Hash the incoming raw token to match
    v_token_hash := encode(digest(p_raw_token, 'sha256'), 'hex');
    
    -- Find active email history record
    SELECT * INTO v_history_rec 
    FROM user_email_history 
    WHERE revert_token_hash = v_token_hash AND expires_at > now()
    LIMIT 1;
    
    IF v_history_rec.id IS NULL THEN
        RETURN QUERY SELECT FALSE, NULL::UUID, NULL::VARCHAR;
        RETURN;
    END IF;
    
    -- Revert the user's email to the old email and lock the account for security reasons
    UPDATE users 
    SET email = v_history_rec.old_email,
        failed_login_attempts = 0,
        locked_until = now() + INTERVAL '24 hours', -- Lock for 24h to allow password reset
        updated_at = now()
    WHERE id = v_history_rec.user_id;
    
    -- Delete the token / history entry to prevent double use
    DELETE FROM user_email_history WHERE id = v_history_rec.id;
    
    -- Log security audit
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (v_history_rec.user_id, 'user.email_change_reverted', 'users', json_build_object('restored_email', v_history_rec.old_email, 'locked_for_recovery', true)::jsonb);
    
    RETURN QUERY SELECT TRUE, v_history_rec.user_id, v_history_rec.old_email;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Soft delete user account (Graceful termination - 30 days recovery window)
CREATE OR REPLACE FUNCTION soft_delete_user(
    p_user_id UUID
)
RETURNS BOOLEAN AS $$
BEGIN
    -- Verify user exists and is not already deleted
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_user_id AND deleted_at IS NULL) THEN
        RETURN FALSE;
    END IF;
    
    -- Deactivate user, set deleted_at timestamp
    UPDATE users 
    SET is_active = FALSE,
        deleted_at = now(),
        updated_at = now()
    WHERE id = p_user_id;
    
    -- Revoke all active user sessions immediately
    UPDATE user_sessions 
    SET is_revoked = TRUE 
    WHERE user_id = p_user_id;
    
    -- Log soft deletion
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (p_user_id, 'user.soft_delete', 'users', json_build_object('grace_period_days', 30)::jsonb);
    
    RETURN TRUE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Restore soft deleted user account within grace period
CREATE OR REPLACE FUNCTION restore_user(
    p_user_id UUID
)
RETURNS BOOLEAN AS $$
DECLARE
    v_deleted_at TIMESTAMP WITH TIME ZONE;
BEGIN
    -- Check if user is soft deleted
    SELECT deleted_at INTO v_deleted_at FROM users WHERE id = p_user_id;
    
    IF v_deleted_at IS NULL THEN
        RETURN FALSE; -- User not deleted or not found
    END IF;
    
    -- Check if 30-day grace period has expired
    IF v_deleted_at < now() - INTERVAL '30 days' THEN
        -- Log failed restore attempt (too late)
        INSERT INTO audit_logs (user_id, action, target_resource, details)
        VALUES (p_user_id, 'user.restore_expired', 'users', json_build_object('deleted_at', v_deleted_at)::jsonb);
        
        RETURN FALSE;
    END IF;
    
    -- Restore account activity
    UPDATE users 
    SET is_active = TRUE,
        deleted_at = NULL,
        updated_at = now()
    WHERE id = p_user_id;
    
    -- Log account restoration
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (p_user_id, 'user.restore_success', 'users', '{}'::jsonb);
    
    RETURN TRUE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Create account recovery token
CREATE OR REPLACE FUNCTION create_recovery_token(
    p_user_id UUID,
    p_token_type VARCHAR(50),
    p_expiry_minutes INTEGER DEFAULT 60
)
RETURNS VARCHAR(64) AS $$
DECLARE
    v_raw_token VARCHAR(64);
    v_token_hash VARCHAR(255);
BEGIN
    -- Generate random token
    v_raw_token := encode(gen_random_bytes(32), 'hex');
    v_token_hash := encode(digest(v_raw_token, 'sha256'), 'hex');
    
    -- Invalidate previous unused recovery tokens of this type for this user
    UPDATE account_recovery_tokens 
    SET is_used = TRUE 
    WHERE user_id = p_user_id AND token_type = p_token_type AND is_used = FALSE;
    
    -- Insert new token
    INSERT INTO account_recovery_tokens (user_id, token_hash, token_type, expires_at)
    VALUES (p_user_id, v_token_hash, p_token_type, now() + (p_expiry_minutes || ' minutes')::INTERVAL);
    
    -- Log creation
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (p_user_id, 'recovery_token.created', 'account_recovery_tokens', json_build_object('type', p_token_type)::jsonb);
    
    RETURN v_raw_token;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- Consume recovery token (verify and mark as used)
CREATE OR REPLACE FUNCTION verify_recovery_token(
    p_raw_token VARCHAR(64),
    p_token_type VARCHAR(50)
)
RETURNS TABLE (
    success BOOLEAN,
    user_id UUID
) AS $$
DECLARE
    v_token_hash VARCHAR(255);
    v_token_rec account_recovery_tokens%ROWTYPE;
BEGIN
    -- Hash incoming token
    v_token_hash := encode(digest(p_raw_token, 'sha256'), 'hex');
    
    -- Find active token matching criteria
    SELECT * INTO v_token_rec 
    FROM account_recovery_tokens
    WHERE token_hash = v_token_hash 
      AND token_type = p_token_type 
      AND is_used = FALSE 
      AND expires_at > now()
    LIMIT 1;
    
    IF v_token_rec.id IS NULL THEN
        RETURN QUERY SELECT FALSE, NULL::UUID;
        RETURN;
    END IF;
    
    -- Mark token as used
    UPDATE account_recovery_tokens 
    SET is_used = TRUE 
    WHERE id = v_token_rec.id;
    
    -- Log consumption
    INSERT INTO audit_logs (user_id, action, target_resource, details)
    VALUES (v_token_rec.user_id, 'recovery_token.used', 'account_recovery_tokens', json_build_object('type', p_token_type)::jsonb);
    
    RETURN QUERY SELECT TRUE, v_token_rec.user_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;
