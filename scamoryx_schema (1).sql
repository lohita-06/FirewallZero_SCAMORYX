-- SCAMORYX Database Schema
-- Supabase / PostgreSQL
-- Version: 1.0
-- This file defines the 16 tables and enables Row Level Security (RLS).
-- No API keys, passwords, or service-role secrets belong in this file.
--
-- NOTE:
-- This is the database structure (schema), not a backup of database records.
-- RLS is enabled, but no client access policies are created here.
-- The backend team should manage access securely.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Main scan records
CREATE TABLE IF NOT EXISTS public.scans (
    scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_type TEXT NOT NULL CHECK (scan_type IN ('url', 'email', 'qr')),
    scan_source TEXT,
    risk_score NUMERIC CHECK (risk_score BETWEEN 0 AND 100),
    risk_level TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical', 'unknown')),
    final_verdict TEXT CHECK (final_verdict IN ('safe', 'suspicious', 'potential_phishing', 'malicious', 'unknown')),
    scanned_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. URL scan details
CREATE TABLE IF NOT EXISTS public.url_scan_details (
    url_scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES public.scans(scan_id) ON DELETE CASCADE,
    original_url TEXT NOT NULL,
    normalized_url TEXT,
    domain TEXT,
    is_https BOOLEAN,
    ssl_valid BOOLEAN,
    domain_age_days INTEGER,
    redirect_count INTEGER DEFAULT 0,
    suspicious_keywords TEXT[],
    threat_intelligence JSONB,
    scanned_url TEXT,
    domain_name TEXT,
    domain_age TEXT,
    domain_reputation TEXT,
    url_features JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 3. Email scan details
CREATE TABLE IF NOT EXISTS public.email_scan_details (
    email_scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES public.scans(scan_id) ON DELETE CASCADE,
    sender_email TEXT,
    sender_domain TEXT,
    email_subject TEXT,
    email_body TEXT,
    reply_to_email TEXT,
    has_attachments BOOLEAN DEFAULT FALSE,
    extracted_urls TEXT[],
    suspicious_indicators TEXT[],
    sender_display_name TEXT,
    email_headers JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 4. QR scan details
CREATE TABLE IF NOT EXISTS public.qr_scan_details (
    qr_scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES public.scans(scan_id) ON DELETE CASCADE,
    qr_image_name TEXT,
    decoded_url TEXT,
    decoded_text TEXT,
    qr_location TEXT,
    is_url BOOLEAN DEFAULT FALSE,
    qr_detection_status TEXT,
    suspicious_indicators TEXT[],
    qr_decoded_content TEXT,
    qr_type TEXT,
    upi_id TEXT,
    payee_name TEXT,
    payment_amount NUMERIC,
    currency TEXT,
    payment_note TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 5. Authentication events
CREATE TABLE IF NOT EXISTS public.auth_events (
    auth_event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id TEXT NOT NULL,
    ip_address TEXT,
    login_timestamp TIMESTAMPTZ NOT NULL,
    login_status TEXT NOT NULL CHECK (login_status IN ('success', 'failed', 'unknown')),
    device_info TEXT,
    location TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. Detected anomalies
CREATE TABLE IF NOT EXISTS public.anomalies (
    anomaly_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    anomaly_type TEXT NOT NULL,
    anomaly_score NUMERIC CHECK (anomaly_score BETWEEN 0 AND 100),
    anomaly_severity TEXT CHECK (anomaly_severity IN ('low', 'medium', 'high', 'critical')),
    anomaly_findings JSONB,
    anomaly_detected_at TIMESTAMPTZ DEFAULT NOW(),
    related_event_ids UUID[],
    recommended_actions JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 7. Incidents
CREATE TABLE IF NOT EXISTS public.incidents (
    incident_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_type TEXT NOT NULL,
    risk_score NUMERIC CHECK (risk_score BETWEEN 0 AND 100),
    risk_level TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical', 'unknown')),
    incident_status TEXT DEFAULT 'open' CHECK (incident_status IN ('open', 'investigating', 'resolved', 'closed')),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 8. Detection records
CREATE TABLE IF NOT EXISTS public.detections (
    detection_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID REFERENCES public.scans(scan_id) ON DELETE SET NULL,
    detection_type TEXT NOT NULL CHECK (detection_type IN ('url', 'email', 'qr', 'auth_log')),
    detection_source TEXT,
    risk_score NUMERIC CHECK (risk_score BETWEEN 0 AND 100),
    risk_level TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical', 'unknown')),
    final_verdict TEXT CHECK (final_verdict IN ('safe', 'suspicious', 'potential_phishing', 'malicious', 'unknown')),
    detection_status TEXT,
    detected_at TIMESTAMPTZ DEFAULT NOW(),
    incident_id UUID REFERENCES public.incidents(incident_id) ON DELETE SET NULL
);

-- 9. Incident timeline events
CREATE TABLE IF NOT EXISTS public.incident_events (
    incident_event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    event_id UUID NOT NULL,
    event_type TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 10. Correlations
CREATE TABLE IF NOT EXISTS public.correlations (
    correlation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    correlation_type TEXT NOT NULL,
    correlation_confidence NUMERIC CHECK (correlation_confidence BETWEEN 0 AND 100),
    correlation_reason TEXT,
    correlated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 11. Evidence
CREATE TABLE IF NOT EXISTS public.evidence (
    evidence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    evidence_type TEXT NOT NULL,
    evidence_name TEXT,
    evidence_description TEXT,
    evidence_source TEXT,
    evidence_file_url TEXT,
    evidence_hash TEXT,
    collected_at TIMESTAMPTZ DEFAULT NOW(),
    collected_by TEXT,
    evidence_status TEXT DEFAULT 'available' CHECK (evidence_status IN ('available', 'missing', 'archived'))
);

-- 12. Reports
CREATE TABLE IF NOT EXISTS public.reports (
    report_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    report_title TEXT NOT NULL,
    report_type TEXT,
    executive_summary TEXT,
    incident_description TEXT,
    affected_entities JSONB,
    risk_score NUMERIC CHECK (risk_score BETWEEN 0 AND 100),
    risk_level TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical', 'unknown')),
    findings JSONB,
    evidence_ids UUID[],
    recommended_actions JSONB,
    generated_at TIMESTAMPTZ DEFAULT NOW(),
    generated_by TEXT,
    report_status TEXT DEFAULT 'draft' CHECK (report_status IN ('draft', 'generated', 'submitted')),
    report_file_url TEXT
);

-- 13. Possible duplicate detections
CREATE TABLE IF NOT EXISTS public.duplicate_matches (
    duplicate_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    threat_fingerprint TEXT NOT NULL,
    original_threat_id UUID REFERENCES public.detections(detection_id),
    duplicate_threat_id UUID REFERENCES public.detections(detection_id),
    similarity_score NUMERIC CHECK (similarity_score BETWEEN 0 AND 100),
    matching_indicators JSONB,
    first_detected_at TIMESTAMPTZ DEFAULT NOW(),
    last_detected_at TIMESTAMPTZ DEFAULT NOW(),
    duplicate_status TEXT DEFAULT 'possible_duplicate'
        CHECK (duplicate_status IN ('possible_duplicate', 'confirmed_duplicate', 'not_duplicate', 'review_required'))
);

-- 14. Campaigns
CREATE TABLE IF NOT EXISTS public.campaigns (
    campaign_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_name TEXT,
    campaign_fingerprint TEXT UNIQUE,
    common_indicators JSONB,
    campaign_confidence NUMERIC CHECK (campaign_confidence BETWEEN 0 AND 100),
    first_detected_at TIMESTAMPTZ DEFAULT NOW(),
    last_detected_at TIMESTAMPTZ DEFAULT NOW(),
    campaign_status TEXT DEFAULT 'monitoring'
        CHECK (campaign_status IN ('monitoring', 'under_review', 'confirmed', 'closed'))
);

-- 15. Campaign-to-threat link table
CREATE TABLE IF NOT EXISTS public.campaign_threats (
    campaign_id UUID NOT NULL REFERENCES public.campaigns(campaign_id) ON DELETE CASCADE,
    threat_id UUID NOT NULL REFERENCES public.detections(detection_id) ON DELETE CASCADE,
    PRIMARY KEY (campaign_id, threat_id)
);

-- 16. Campaign-to-incident link table
CREATE TABLE IF NOT EXISTS public.campaign_incidents (
    campaign_id UUID NOT NULL REFERENCES public.campaigns(campaign_id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    PRIMARY KEY (campaign_id, incident_id)
);

-- Enable Row Level Security on all 16 tables.
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.url_scan_details ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.email_scan_details ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.qr_scan_details ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.auth_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.anomalies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.detections ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.correlations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.duplicate_matches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.campaigns ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.campaign_threats ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.campaign_incidents ENABLE ROW LEVEL SECURITY;

-- ==========================================
-- SCAMORYX DATABASE UPDATES
-- Additional columns, constraints and indexes
-- ==========================================

-- 1. Additional scan result fields
ALTER TABLE public.scans
ADD COLUMN IF NOT EXISTS confidence_score NUMERIC,
ADD COLUMN IF NOT EXISTS threat_categories JSONB DEFAULT '[]'::jsonb,
ADD COLUMN IF NOT EXISTS findings JSONB DEFAULT '[]'::jsonb,
ADD COLUMN IF NOT EXISTS checks_performed JSONB DEFAULT '[]'::jsonb,
ADD COLUMN IF NOT EXISTS checks_unavailable JSONB DEFAULT '[]'::jsonb,
ADD COLUMN IF NOT EXISTS scoring_version TEXT,
ADD COLUMN IF NOT EXISTS recommended_actions JSONB DEFAULT '[]'::jsonb,
ADD COLUMN IF NOT EXISTS status TEXT;

-- 2. Additional anomaly fields
ALTER TABLE public.anomalies
ADD COLUMN IF NOT EXISTS anomaly_description TEXT,
ADD COLUMN IF NOT EXISTS anomaly_status TEXT;

-- 3. Additional correlation fields
ALTER TABLE public.correlations
ADD COLUMN IF NOT EXISTS related_event_ids UUID[] DEFAULT '{}',
ADD COLUMN IF NOT EXISTS related_scan_ids UUID[] DEFAULT '{}',
ADD COLUMN IF NOT EXISTS related_anomaly_ids UUID[] DEFAULT '{}';

-- 4. QR fields present in the GitHub table definition
ALTER TABLE public.qr_scan_details
ADD COLUMN IF NOT EXISTS qr_decoded_content TEXT,
ADD COLUMN IF NOT EXISTS qr_type TEXT,
ADD COLUMN IF NOT EXISTS upi_id TEXT,
ADD COLUMN IF NOT EXISTS payee_name TEXT,
ADD COLUMN IF NOT EXISTS payment_amount NUMERIC,
ADD COLUMN IF NOT EXISTS currency TEXT,
ADD COLUMN IF NOT EXISTS payment_note TEXT;

-- 5. Confidence score validation (safe to rerun)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'public.scans'::regclass
          AND conname = 'scans_confidence_score_check'
    ) THEN
        ALTER TABLE public.scans
        ADD CONSTRAINT scans_confidence_score_check
        CHECK (confidence_score >= 0 AND confidence_score <= 100);
    END IF;
END $$;

-- 6. Performance indexes
CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
ON public.scans(scanned_at);

CREATE INDEX IF NOT EXISTS idx_scans_scan_type
ON public.scans(scan_type);

CREATE INDEX IF NOT EXISTS idx_scans_risk_level
ON public.scans(risk_level);

CREATE INDEX IF NOT EXISTS idx_detections_detection_type
ON public.detections(detection_type);

CREATE INDEX IF NOT EXISTS idx_detections_detected_at
ON public.detections(detected_at);

CREATE INDEX IF NOT EXISTS idx_incidents_status
ON public.incidents(incident_status);

CREATE INDEX IF NOT EXISTS idx_auth_events_timestamp
ON public.auth_events(login_timestamp);
