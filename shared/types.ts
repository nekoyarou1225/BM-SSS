export type CoreRole = 'admin' | 'operator' | 'auditor';
export type NexusRole = 'user' | 'developer' | 'moderator';

export type EvidenceClassification =
  | 'TESTED'
  | 'STATICALLY_VERIFIED'
  | 'SIMULATED'
  | 'DESIGN_ONLY'
  | 'BLOCKED'
  | 'SKIPPED'
  | 'FAILED'
  | 'NOT_VERIFIED';

export type DefenseReadinessState =
  | 'NOT_CONFIGURED'
  | 'VALIDATING'
  | 'STARTING'
  | 'HEALTH_CHECK_FAILED'
  | 'READY'
  | 'DEGRADED'
  | 'CRASHED'
  | 'STOPPING'
  | 'STOPPED'
  | 'BLOCKED';

export type IsolationRuntimeMode =
  | 'LOCAL_PROCESS_SANDBOX'
  | 'MOCK_VM_ADAPTER'
  | 'REAL_VM_BLOCKED_NO_KVM';

export type NexusCategory =
  | 'Extensions'
  | 'Defense Systems'
  | 'Security Tools'
  | 'AI Agents'
  | 'Applications'
  | 'Developer Tools'
  | 'Analytics'
  | 'Monitoring Tools'
  | 'Source Projects'
  | 'Modified Software'
  | 'Templates'
  | 'Integration Plugins'
  | 'Report Tools';

export const NEXUS_CATEGORIES: NexusCategory[] = [
  'Extensions',
  'Defense Systems',
  'Security Tools',
  'AI Agents',
  'Applications',
  'Developer Tools',
  'Analytics',
  'Monitoring Tools',
  'Source Projects',
  'Modified Software',
  'Templates',
  'Integration Plugins',
  'Report Tools',
];

export type ExtensionPermission =
  | 'READ_EVENTS'
  | 'READ_TELEMETRY'
  | 'READ_FINDINGS'
  | 'CREATE_REPORT'
  | 'ACCESS_DEFENSE_API'
  | 'REGISTER_AGENT'
  | 'ACCESS_SANDBOX_API'
  | 'MANAGE_EXTENSION_SETTINGS'
  | 'REQUEST_NETWORK_ACCESS'
  | 'REQUEST_FILE_ACCESS'
  | 'REQUEST_RUNTIME_EXECUTION';

export const ALL_EXTENSION_PERMISSIONS: ExtensionPermission[] = [
  'READ_EVENTS',
  'READ_TELEMETRY',
  'READ_FINDINGS',
  'CREATE_REPORT',
  'ACCESS_DEFENSE_API',
  'REGISTER_AGENT',
  'ACCESS_SANDBOX_API',
  'MANAGE_EXTENSION_SETTINGS',
  'REQUEST_NETWORK_ACCESS',
  'REQUEST_FILE_ACCESS',
  'REQUEST_RUNTIME_EXECUTION',
];

export type BadgeType =
  | 'VERIFIED_DEVELOPER'
  | 'OFFICIAL_PROJECT'
  | 'SIGNED_RELEASE'
  | 'SECURITY_REVIEWED';

export interface NexusManifest {
  manifest_version: string;
  project_id: string;
  package_id: string;
  project_name: string;
  version: string;
  publisher_id: string;
  publisher_key_id: string;
  publisher_public_key_fingerprint: string;
  category: NexusCategory;
  execution_model: 'BMDDOS_EXECUTABLE' | 'EXTERNAL_DISTRIBUTION_ONLY';
  artifact_kind: 'SOURCE_PACKAGE' | 'RUNTIME_PACKAGE';
  description: string;
  supported_platforms: string[];
  required_bmddos_api: string;
  artifact_cid: string;
  sha256: string;
  package_size: number;
  dependencies: string[];
  dependency_hashes: Record<string, string>;
  permissions: ExtensionPermission[];
  license_spdx: string;
  source_repository: string;
  original_project_id: string | null;
  fork_parent_release: string | null;
  created_at: string;
  release_signature: string;
}

export interface DefenseSystemRecord {
  id: string;
  name: string;
  publisher: string;
  project_id: string;
  version: string;
  package_name: string;
  package_hash: string;
  developer_signature: string;
  runtime_type: IsolationRuntimeMode;
  entry_point: string;
  startup_executable: string;
  startup_args: string[];
  working_directory: string;
  env_vars: Record<string, string>;
  startup_timeout_ms: number;
  health_check_config: {
    process_alive: boolean;
    http_endpoint: string;
    expected_component: string;
    event_stream: boolean;
  };
  shutdown_method: 'SIGTERM_GRACEFUL' | 'HTTP_SHUTDOWN_THEN_SIGTERM';
  resource_limits: {
    max_cpu_percent: number;
    max_ram_mb: number;
    max_disk_mb: number;
    execution_timeout_sec: number;
  };
  network_profile: 'LOOPBACK_ONLY' | 'ISOLATED_NONE';
  readiness_state: DefenseReadinessState;
  config_approved_by: string | null;
  config_approved_at: string | null;
  pid: number | null;
  health_port: number | null;
  last_health_check_at: string | null;
  last_health_summary: string | null;
  created_at: string;
  updated_at: string;
}

export interface HealthCheckSignal {
  name: string;
  passed: boolean;
  detail: string;
  latency_ms: number;
  measured: boolean;
}

export interface HealthCheckResult {
  id: string;
  defense_id: string;
  checked_at: string;
  overall_ready: boolean;
  readiness_state: DefenseReadinessState;
  signals: HealthCheckSignal[];
}

export interface RedTeamResult {
  id: string;
  mission_id: string;
  defense_id: string;
  test_case: string;
  started_at: string;
  ended_at: string;
  status: 'COMPLETED' | 'ABORTED_DEFENSE_CRASH' | 'BLOCKED_NOT_READY';
  classification: EvidenceClassification;
  target_defense_metrics: {
    detected: boolean;
    blocked: boolean;
    isolated: boolean;
    recovered: boolean;
    false_positives: number;
    false_negatives: number;
    mttd_ms: number | null;
    mttb_ms: number | null;
    mtti_ms: number | null;
  };
  blue_team_observation: {
    events_collected: number;
    evidence_hash: string;
    note: string;
  };
}

export interface AiFindingRecord {
  id: string;
  mission_id: string;
  source_engine: 'LOCAL_HEURISTIC' | 'DETERMINISTIC_RULE_ENGINE' | 'ACTUAL_TEST_EVIDENCE';
  status: 'UNCONFIRMED_AI_FINDING' | 'CONFIRMED_EVIDENCE' | 'DETERMINISTIC_ALERT';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  summary: string;
  evidence_ref: string | null;
  created_at: string;
}

export interface EvidenceEntry {
  id: number;
  entry_uuid: string;
  category: string;
  actor: string;
  payload_json: string;
  prev_hash: string;
  entry_hash: string;
  signer_key_id: string;
  signature_hex: string;
  created_at: string;
}

export interface TrustStoreKey {
  key_id: string;
  owner_type: 'CORE_AUTHORITY' | 'NEXUS_PUBLISHER';
  owner_name: string;
  public_key_pem: string;
  fingerprint: string;
  status: 'TRUSTED' | 'REVOKED' | 'ROTATED';
  revoked_reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface P2PPeerInfo {
  peer_id: string;
  role: 'SEEDER' | 'RELAY_SEEDER' | 'DOWNLOADER' | 'MALICIOUS_TEST_PEER';
  host: string;
  port: number;
  status: 'ONLINE' | 'OFFLINE';
  stored_cids: string[];
  reputation: number;
  bytes_sent: number;
  bytes_received: number;
}

export interface P2PSeederSettings {
  enabled: boolean;
  max_upload_kbps: number;
  max_storage_mb: number;
  schedule_window: string;
  max_concurrent_peers: number;
  pause_on_metered: boolean;
  pause_on_battery_saver: boolean;
}

export interface InstallIntentRecord {
  id: string;
  project_id: string;
  project_name: string;
  release_version: string;
  artifact_cid: string;
  nonce: string;
  status:
    | 'AWAITING_PAIRING'
    | 'PAIRED'
    | 'FETCHING_P2P'
    | 'VERIFYING'
    | 'AWAITING_USER_APPROVAL'
    | 'INSTALLED'
    | 'REJECTED'
    | 'FAILED';
  requested_permissions: ExtensionPermission[];
  dependencies: string[];
  signature_verified: boolean;
  trust_store_matched: boolean;
  hash_verified: boolean;
  p2p_summary: {
    peers_used: string[];
    chunks_verified: number;
    corrupt_chunks_rejected: number;
    bytes_transferred: number;
    duration_ms: number;
    throughput_kbps: number;
  } | null;
  error_message: string | null;
  expires_at: string;
  created_at: string;
}

export interface ExtensionInstallationRecord {
  id: string;
  project_id: string;
  package_id: string;
  project_name: string;
  version: string;
  previous_version: string | null;
  enabled: boolean;
  isolation_mode: IsolationRuntimeMode;
  granted_permissions: ExtensionPermission[];
  manifest_sha256: string;
  signer_fingerprint: string;
  installed_path: string;
  status: 'RUNNING' | 'STOPPED' | 'DISABLED' | 'CRASHED' | 'BLOCKED';
  installed_at: string;
  updated_at: string;
}

export interface NexusProjectSummary {
  id: string;
  package_id: string;
  name: string;
  tagline: string;
  description: string;
  category: NexusCategory;
  execution_model: 'BMDDOS_EXECUTABLE' | 'EXTERNAL_DISTRIBUTION_ONLY';
  artifact_kind: 'SOURCE_PACKAGE' | 'RUNTIME_PACKAGE';
  developer_id: string;
  developer_handle: string;
  developer_display_name: string;
  license_spdx: string;
  source_repository: string;
  supported_platforms: string[];
  required_bmddos_api: string;
  latest_version: string;
  release_date: string;
  updated_at: string;
  install_count: number;
  rating_avg: number | null;
  rating_count: number;
  available_peers: number;
  seeder_status: 'ONLINE_LOCAL_LOOPBACK' | 'NO_SEEDERS';
  download_size_bytes: number;
  badges: BadgeType[];
  signature_status: 'VERIFIED_TRUSTED_KEY' | 'KEY_REVOKED' | 'UNTRUSTED_KEY' | 'UNSIGNED';
  security_review_status: 'PASSED' | 'PENDING' | 'NOT_REVIEWED' | 'REJECTED';
  original_project_id: string | null;
  fork_parent_release: string | null;
  fork_count: number;
  favorite_count: number;
  permissions: ExtensionPermission[];
  dependencies: string[];
  screenshots: string[];
}
