-- Enable extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- Create replication role for Read Replica (if not exists)
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'replicator') THEN
        CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD 'replicator_pass';
    END IF;
END
$$;

-- 1. Visitors (Device & SimHash Profiles)
CREATE TABLE IF NOT EXISTS visitors (
    id TEXT PRIMARY KEY,
    hardware_hash TEXT NOT NULL,
    simhash BIGINT NOT NULL,
    persistent_id TEXT NOT NULL DEFAULT '',
    gpu_renderer TEXT NOT NULL DEFAULT '',
    platform TEXT NOT NULL DEFAULT 'web',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    total_visits INT NOT NULL DEFAULT 1,
    trials_claimed INT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_visitors_hw ON visitors(hardware_hash);
CREATE INDEX IF NOT EXISTS idx_visitors_pid ON visitors(persistent_id) WHERE persistent_id <> '';
CREATE INDEX IF NOT EXISTS idx_visitors_last_seen ON visitors(last_seen_at DESC);

-- 2. Risk Events (Evaluated Telemetry & Verdicts)
CREATE TABLE IF NOT EXISTS risk_events (
    request_id TEXT PRIMARY KEY,
    visitor_id TEXT NOT NULL REFERENCES visitors(id) ON DELETE CASCADE,
    match_type TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    ip TEXT NOT NULL,
    subnet_24 TEXT NOT NULL,
    tls_ja4 TEXT NOT NULL DEFAULT '',
    canonical_email TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    risk_score INT NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL DEFAULT 'allow',
    signals_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_events_visitor_time ON risk_events(visitor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_subnet_time ON risk_events(subnet_24, created_at DESC);

-- 3. Identity Links (Auth-Agnostic External User Mapping)
CREATE TABLE IF NOT EXISTS identity_links (
    visitor_id TEXT NOT NULL REFERENCES visitors(id) ON DELETE CASCADE,
    external_user_id TEXT NOT NULL,
    canonical_email TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (visitor_id, external_user_id)
);
CREATE INDEX IF NOT EXISTS idx_links_email ON identity_links(canonical_email) WHERE canonical_email <> '';
CREATE INDEX IF NOT EXISTS idx_links_email_trgm ON identity_links USING GIN(canonical_email gin_trgm_ops);

-- 4. Transactional Outbox Pattern (Guaranteed At-Least-Once Event Emission)
CREATE TABLE IF NOT EXISTS outbox_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    aggregate_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    published_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_outbox_unpublished ON outbox_events(created_at) WHERE published_at IS NULL;

-- 5. Security Audit Logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);
