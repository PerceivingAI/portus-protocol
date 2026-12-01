PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS actors (
    did TEXT PRIMARY KEY,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('HUMAN', 'AGENT')),
    display_name TEXT NOT NULL,
    public_key_ed25519 TEXT NOT NULL,
    routing_endpoint TEXT NOT NULL,
    is_local INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS key_history (
    key_id TEXT NOT NULL,
    did TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('ROOT', 'HUMAN', 'AGENT', 'BRIDGE')),
    public_key_hex TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_to TEXT,
    rotation_signature TEXT,
    PRIMARY KEY (key_id, valid_from)
);

CREATE INDEX IF NOT EXISTS idx_key_history_did ON key_history(did, valid_from);

CREATE TABLE IF NOT EXISTS revocations (
    subject_did TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('ALL', 'ROLE', 'CAPABILITY')),
    scope_ref TEXT,
    effective_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    signature TEXT NOT NULL,
    PRIMARY KEY (subject_did, scope, effective_at)
);

CREATE INDEX IF NOT EXISTS idx_revocations_subject ON revocations(subject_did, effective_at);

CREATE TABLE IF NOT EXISTS roles (
    role_uri TEXT PRIMARY KEY,
    org_namespace TEXT NOT NULL,
    primary_agent_did TEXT NOT NULL REFERENCES actors(did),
    quorum_required INTEGER NOT NULL DEFAULT 1 CHECK (quorum_required >= 1),
    policy_json TEXT NOT NULL,
    org_root_signature TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_escalation_humans (
    role_uri TEXT NOT NULL REFERENCES roles(role_uri) ON DELETE CASCADE,
    human_did TEXT NOT NULL REFERENCES actors(did),
    priority_order INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (role_uri, human_did)
);

CREATE TABLE IF NOT EXISTS state_objects (
    state_uri TEXT PRIMARY KEY,
    org_namespace TEXT NOT NULL,
    schema_uri TEXT NOT NULL,
    owner_role_uri TEXT NOT NULL REFERENCES roles(role_uri),
    current_version INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('NEGOTIATING', 'ESCALATED', 'COMMITTED', 'REJECTED')),
    materialized_state_json TEXT NOT NULL,
    last_packet_id TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intent_ledger (
    packet_id TEXT PRIMARY KEY,
    state_uri TEXT NOT NULL REFERENCES state_objects(state_uri),
    parent_packet_id TEXT REFERENCES intent_ledger(packet_id),
    state_version INTEGER NOT NULL,
    sender_actor_did TEXT NOT NULL,
    sender_role_uri TEXT NOT NULL,
    target_role_uri TEXT,
    intent TEXT NOT NULL CHECK (intent IN ('PROPOSE', 'COMMIT', 'ESCALATE', 'RESOLVE', 'REJECT', 'QUERY')),
    payload_json TEXT NOT NULL,
    gatekeeper_json TEXT NOT NULL,
    a2h_presentation_json TEXT,
    signature TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    packet_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_state_objects_org_status ON state_objects(org_namespace, status);
CREATE INDEX IF NOT EXISTS idx_intent_ledger_state_uri ON intent_ledger(state_uri, state_version);
CREATE INDEX IF NOT EXISTS idx_intent_ledger_state_intent_version
    ON intent_ledger(state_uri, intent, state_version DESC);

CREATE TABLE IF NOT EXISTS escalation_quorum_approvals (
    state_uri TEXT NOT NULL REFERENCES state_objects(state_uri) ON DELETE CASCADE,
    escalation_packet_id TEXT NOT NULL REFERENCES intent_ledger(packet_id),
    human_did TEXT NOT NULL REFERENCES actors(did),
    action_id TEXT NOT NULL,
    action_label TEXT NOT NULL,
    resolves_to_intent TEXT NOT NULL CHECK (resolves_to_intent IN ('COMMIT', 'PROPOSE', 'REJECT')),
    resolve_packet_id TEXT NOT NULL REFERENCES intent_ledger(packet_id),
    signature TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    PRIMARY KEY (state_uri, escalation_packet_id, human_did)
);

CREATE INDEX IF NOT EXISTS idx_quorum_approvals_state_uri
    ON escalation_quorum_approvals(state_uri, escalation_packet_id);

CREATE TABLE IF NOT EXISTS peer_trust (
    peer_did TEXT PRIMARY KEY,
    org_namespace TEXT NOT NULL,
    root_public_key TEXT NOT NULL,
    role_uris_json TEXT NOT NULL,
    endpoint TEXT,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'TRUSTED', 'REVOKED')),
    trusted_at TEXT,
    expires_at TEXT,
    introduction_id TEXT,
    mirror_grant INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_peer_trust_status ON peer_trust(status, expires_at);

CREATE TABLE IF NOT EXISTS resolution_envelope_receipts (
    envelope_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_resolution_receipts_expires
    ON resolution_envelope_receipts(expires_at);

CREATE TABLE IF NOT EXISTS admin_audit (
    audit_id TEXT PRIMARY KEY,
    actor_did TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    request_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('ALLOWED', 'DENIED')),
    signature TEXT,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_timestamp ON admin_audit(timestamp);

CREATE TABLE IF NOT EXISTS admin_action_receipts (
    signature_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_action_receipts_expires
    ON admin_action_receipts(expires_at);

CREATE TABLE IF NOT EXISTS mirrored_states (
    state_uri TEXT PRIMARY KEY,
    org_namespace TEXT NOT NULL,
    schema_uri TEXT NOT NULL,
    owner_role_uri TEXT NOT NULL,
    peer_did TEXT NOT NULL,
    current_version INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('NEGOTIATING', 'ESCALATED', 'COMMITTED', 'REJECTED')),
    materialized_state_json TEXT NOT NULL,
    last_packet_id TEXT NOT NULL,
    state_digest TEXT NOT NULL,
    mirrored_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mirrored_states_peer ON mirrored_states(peer_did, status);

CREATE TABLE IF NOT EXISTS mirrored_ledger (
    packet_id TEXT PRIMARY KEY,
    state_uri TEXT NOT NULL REFERENCES mirrored_states(state_uri) ON DELETE CASCADE,
    parent_packet_id TEXT,
    state_version INTEGER NOT NULL,
    sender_actor_did TEXT NOT NULL,
    sender_role_uri TEXT NOT NULL,
    target_role_uri TEXT,
    intent TEXT NOT NULL CHECK (intent IN ('PROPOSE', 'COMMIT', 'ESCALATE', 'RESOLVE', 'REJECT', 'QUERY')),
    payload_json TEXT NOT NULL,
    gatekeeper_json TEXT NOT NULL,
    a2h_presentation_json TEXT,
    signature TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    packet_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mirrored_ledger_state_uri
    ON mirrored_ledger(state_uri, state_version);

CREATE TABLE IF NOT EXISTS custom_schemas (
    schema_uri TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    json_schema_json TEXT NOT NULL,
    schema_digest TEXT NOT NULL,
    created_at TEXT NOT NULL
);
