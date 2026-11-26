-- BM-DDOS Nexus Cloudflare D1 Metadata Schema (Control Plane Only)
-- Strictly excludes Core admin credentials, developer private signing keys, and large binary packages.

CREATE TABLE IF NOT EXISTS d1_developers (
  id TEXT PRIMARY KEY,
  handle TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  bio TEXT NOT NULL DEFAULT '',
  public_key_id TEXT,
  public_key_fingerprint TEXT,
  verified_developer INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS d1_projects (
  id TEXT PRIMARY KEY,
  package_id TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  tagline TEXT NOT NULL,
  description TEXT NOT NULL,
  category TEXT NOT NULL,
  execution_model TEXT NOT NULL,
  artifact_kind TEXT NOT NULL,
  developer_id TEXT NOT NULL,
  license_spdx TEXT NOT NULL,
  source_repository TEXT NOT NULL,
  original_project_id TEXT,
  fork_parent_release TEXT,
  security_review_status TEXT NOT NULL DEFAULT 'NOT_REVIEWED',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS d1_releases (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  version TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  artifact_cid TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  package_size INTEGER NOT NULL,
  publisher_key_id TEXT NOT NULL,
  release_signature TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(project_id, version)
);

CREATE TABLE IF NOT EXISTS d1_key_revocations (
  key_id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  reason TEXT NOT NULL,
  revoked_at TEXT NOT NULL
);
