-- 001: users, projects, scans, findings and the finding audit trail.

CREATE EXTENSION IF NOT EXISTS citext;

CREATE TYPE user_role AS ENUM ('admin', 'triager', 'viewer');
CREATE TYPE severity AS ENUM ('critical', 'high', 'medium', 'low', 'info');
CREATE TYPE finding_status AS ENUM (
  'new', 'triaged', 'in_progress', 'fixed', 'accepted_risk', 'false_positive'
);
CREATE TYPE scan_source AS ENUM ('npm-audit', 'zap', 'trivy');
CREATE TYPE finding_event_type AS ENUM (
  'created', 'status_changed', 'assigned', 'reopened', 'comment'
);

CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email         citext NOT NULL UNIQUE,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  password_hash text NOT NULL,
  role          user_role NOT NULL DEFAULT 'viewer',
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE projects (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name       text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 120),
  repo_url   text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scans (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id    uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
  source        scan_source NOT NULL,
  file_name     text NOT NULL,
  imported_by   uuid REFERENCES users (id) ON DELETE SET NULL,
  imported_at   timestamptz NOT NULL DEFAULT now(),
  parsed_count  integer NOT NULL DEFAULT 0,
  created_count integer NOT NULL DEFAULT 0
);

-- Days allowed to fix an open finding, per severity.
CREATE TABLE sla_policies (
  severity severity PRIMARY KEY,
  days     integer NOT NULL CHECK (days > 0)
);

INSERT INTO sla_policies (severity, days) VALUES
  ('critical', 7), ('high', 30), ('medium', 90), ('low', 180), ('info', 365);

CREATE TABLE findings (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id    uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
  -- Stable hash of source + rule + component + location. Re-importing the same
  -- report updates last_seen instead of creating duplicates.
  fingerprint   text NOT NULL,
  source        scan_source NOT NULL,
  rule_id       text NOT NULL,
  title         text NOT NULL,
  description   text NOT NULL DEFAULT '',
  severity      severity NOT NULL,
  cvss_score    numeric(3, 1) CHECK (cvss_score BETWEEN 0 AND 10),
  cwe           text,
  cve           text,
  component     text,
  location      text,
  fix_available text,
  status        finding_status NOT NULL DEFAULT 'new',
  assignee_id   uuid REFERENCES users (id) ON DELETE SET NULL,
  first_seen    timestamptz NOT NULL DEFAULT now(),
  last_seen     timestamptz NOT NULL DEFAULT now(),
  due_at        timestamptz,
  resolved_at   timestamptz,
  last_scan_id  uuid REFERENCES scans (id) ON DELETE SET NULL,
  CONSTRAINT findings_project_fingerprint_key UNIQUE (project_id, fingerprint),
  CONSTRAINT findings_resolved_consistent CHECK (
    (status IN ('fixed', 'accepted_risk', 'false_positive')) = (resolved_at IS NOT NULL)
  )
);

-- The board and list views filter by project and status almost every time.
CREATE INDEX findings_project_status_idx ON findings (project_id, status);
-- SLA queries only ever look at open findings, so keep that index small.
CREATE INDEX findings_open_due_idx ON findings (due_at)
  WHERE status IN ('new', 'triaged', 'in_progress');
CREATE INDEX findings_assignee_idx ON findings (assignee_id) WHERE assignee_id IS NOT NULL;

CREATE TABLE finding_events (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  finding_id  uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
  actor_id    uuid REFERENCES users (id) ON DELETE SET NULL,
  type        finding_event_type NOT NULL,
  from_status finding_status,
  to_status   finding_status,
  note        text CHECK (note IS NULL OR length(note) <= 2000),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX finding_events_finding_idx ON finding_events (finding_id, created_at);
