-- VULKN Database Schema (PostgreSQL)
-- Synchronized with models.py

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================
-- TABLE: users
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    email         VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT         NOT NULL,
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMP    NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMP    NOT NULL DEFAULT NOW()
);

-- ============================================================
-- TABLE: scans
-- ============================================================
CREATE TABLE IF NOT EXISTS scans (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_url     TEXT        NOT NULL,
    status         VARCHAR(20) NOT NULL DEFAULT 'queued',
    -- status values: queued, running, completed, failed
    scanners_run   INTEGER     NOT NULL DEFAULT 0,
    scanners_total INTEGER     NOT NULL DEFAULT 7,
    started_at     TIMESTAMP,
    completed_at   TIMESTAMP,
    created_at     TIMESTAMP   NOT NULL DEFAULT NOW()
);

-- ============================================================
-- TABLE: findings
-- ============================================================
CREATE TABLE IF NOT EXISTS findings (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id         UUID        NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    vuln_type       VARCHAR(80) NOT NULL,
    severity        VARCHAR(16) NOT NULL DEFAULT 'Medium',
    cvss_score      FLOAT,
    description     TEXT        NOT NULL,
    evidence        TEXT,
    payload_used    TEXT,
    request_url     TEXT,
    request_method  VARCHAR(10),
    ai_score        FLOAT,
    ai_label        VARCHAR(20),
    ai_reasoning    TEXT,
    nlp_summary     TEXT,
    confirmed       BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMP   NOT NULL DEFAULT NOW()
);

-- ============================================================
-- TABLE: reports
-- ============================================================
CREATE TABLE IF NOT EXISTS reports (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id         UUID        NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    s3_key          TEXT,
    s3_url          TEXT,
    status          VARCHAR(20) NOT NULL DEFAULT 'pending',
    -- status values: pending, generating, ready, failed
    generated_at    TIMESTAMP,
    created_at      TIMESTAMP   NOT NULL DEFAULT NOW()
);

-- ============================================================
-- INDEXES
-- ============================================================
CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_vuln_type ON findings(vuln_type);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports(scan_id);
