const Database = require('better-sqlite3');
const path = require('path');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const crypto = require('crypto');
const { databasePath: DB_PATH } = require('./runtimePaths');

// Ensure data directory exists
const dir = path.dirname(DB_PATH);
if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

const db = new Database(DB_PATH);

// Enable WAL mode and foreign keys
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ─── Schema ───────────────────────────────────────────────────────────────────

db.exec(`
  CREATE TABLE IF NOT EXISTS roles (
    role_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    base_role   TEXT NOT NULL CHECK(base_role IN ('ADMIN','FORENSIC','OFFICER')),
    is_system   INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS permissions (
    permission_id INTEGER PRIMARY KEY AUTOINCREMENT,
    permission_key TEXT NOT NULL UNIQUE,
    description   TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       INTEGER NOT NULL,
    permission_id INTEGER NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles(role_id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(permission_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS users (
    user_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name      TEXT NOT NULL,
    email          TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK(role IN ('ADMIN','FORENSIC','OFFICER')),
    role_id        INTEGER REFERENCES roles(role_id),
    phone          TEXT NOT NULL DEFAULT '',
    city           TEXT NOT NULL DEFAULT '',
    is_active      INTEGER NOT NULL DEFAULT 1,
    failed_logins  INTEGER NOT NULL DEFAULT 0,
    locked_until   TEXT,
    created_at     TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS user_permissions (
    user_id       INTEGER NOT NULL,
    permission_id INTEGER NOT NULL,
    allowed       INTEGER NOT NULL CHECK(allowed IN (0, 1)),
    PRIMARY KEY (user_id, permission_id),
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(permission_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS case_messages (
    message_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id        INTEGER NOT NULL,
    author_id      INTEGER,
    message_type   TEXT NOT NULL CHECK(message_type IN ('NOTE','FIELD_OBSERVATION')),
    client_ref     TEXT UNIQUE,
    ciphertext     TEXT NOT NULL,
    iv             TEXT NOT NULL,
    auth_tag       TEXT NOT NULL,
    created_at     TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (author_id) REFERENCES users(user_id) ON DELETE SET NULL
  );
  CREATE INDEX IF NOT EXISTS idx_case_messages_case_created
    ON case_messages(case_id, created_at, message_id);

  CREATE TABLE IF NOT EXISTS app_settings (
    setting_key   TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS forensic_work_items (
    work_item_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       INTEGER NOT NULL,
    technician_id INTEGER NOT NULL,
    title         TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','IN_PROGRESS','COMPLETED')),
    assigned_by   INTEGER,
    assigned_at   TEXT NOT NULL DEFAULT (datetime('now')),
    completed_at  TEXT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (technician_id) REFERENCES lab_technicians(tech_id) ON DELETE RESTRICT,
    FOREIGN KEY (assigned_by) REFERENCES users(user_id) ON DELETE SET NULL
  );
  CREATE INDEX IF NOT EXISTS idx_forensic_work_items_active
    ON forensic_work_items(status, technician_id);

  CREATE TABLE IF NOT EXISTS web_sessions (
    sid        TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    user_id    INTEGER,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_web_sessions_expiry ON web_sessions(expires_at);

  CREATE TABLE IF NOT EXISTS login_rate_limits (
    ip_hash       TEXT PRIMARY KEY,
    window_start  INTEGER NOT NULL,
    attempts      INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_login_rate_limits_window ON login_rate_limits(window_start);

  CREATE TABLE IF NOT EXISTS officers (
    officer_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER UNIQUE,
    name          TEXT NOT NULL,
    designation   TEXT NOT NULL DEFAULT 'INSPECTOR',
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS lab_technicians (
    tech_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    designation  TEXT NOT NULL,
    department   TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS labs (
    lab_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    tech_id     INTEGER,
    specialty   TEXT NOT NULL,
    address     TEXT NOT NULL,
    FOREIGN KEY (tech_id) REFERENCES lab_technicians(tech_id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS cases (
    case_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_no              TEXT NOT NULL UNIQUE,
    opened_on            TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'OPENED' CHECK(status IN ('OPENED','PENDING','REOPENED','CLOSED')),
    address              TEXT NOT NULL,
    description          TEXT DEFAULT '',
    latitude             REAL,
    longitude            REAL,
    assigned_officer_id  INTEGER,
    created_by           INTEGER NOT NULL,
    created_at           TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at           TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (assigned_officer_id) REFERENCES officers(officer_id) ON DELETE SET NULL,
    FOREIGN KEY (created_by) REFERENCES users(user_id)
  );

  CREATE TABLE IF NOT EXISTS case_status_history (
    history_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      INTEGER NOT NULL,
    from_status  TEXT,
    to_status    TEXT NOT NULL,
    changed_by   INTEGER NOT NULL,
    changed_at   TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (changed_by) REFERENCES users(user_id)
  );

  CREATE TABLE IF NOT EXISTS evidence (
    evidence_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id            INTEGER NOT NULL,
    lab_id             INTEGER,
    photo_date         TEXT,
    processing_method  TEXT CHECK(processing_method IN ('RESTORATION','DIFFUSION','IMAGE_SEGMENTATION','PROJECTION_TOMOGRAPHY','FILTERATION')),
    photo_path         TEXT,
    photo_sha256       TEXT,
    fingerprint_path   TEXT,
    fingerprint_sha256 TEXT,
    qr_path            TEXT,
    qr_digest          TEXT,
    description        TEXT DEFAULT '',
    latitude           REAL,
    longitude          REAL,
    created_by         INTEGER NOT NULL,
    created_at         TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (lab_id)  REFERENCES labs(lab_id) ON DELETE SET NULL,
    FOREIGN KEY (created_by) REFERENCES users(user_id)
  );

  CREATE TABLE IF NOT EXISTS suspects (
    suspect_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id            INTEGER NOT NULL,
    name               TEXT NOT NULL,
    address            TEXT,
    age                INTEGER,
    gender             TEXT DEFAULT 'UNKNOWN',
    fingerprint_path   TEXT,
    fingerprint_sha256 TEXT,
    description        TEXT DEFAULT '',
    created_by         INTEGER NOT NULL,
    created_at         TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(user_id)
  );

  CREATE TABLE IF NOT EXISTS firearms (
    firearm_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id             INTEGER NOT NULL,
    seizing_officer_id  INTEGER,
    make_model          TEXT NOT NULL,
    location_found      TEXT,
    serial_number       TEXT DEFAULT '',
    created_at          TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (seizing_officer_id) REFERENCES officers(officer_id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS forensic_results (
    result_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id            INTEGER NOT NULL UNIQUE,
    dna_result         TEXT NOT NULL DEFAULT 'PENDING' CHECK(dna_result IN ('MATCH_FOUND','MATCH_NOT_FOUND','PENDING')),
    drug_test_result   TEXT NOT NULL DEFAULT 'PENDING' CHECK(drug_test_result IN ('MATCH_FOUND','MATCH_NOT_FOUND','PENDING')),
    ballistics_result  TEXT NOT NULL DEFAULT 'PENDING' CHECK(ballistics_result IN ('MATCH_FOUND','MATCH_NOT_FOUND','PENDING')),
    firearms_result    TEXT NOT NULL DEFAULT 'PENDING' CHECK(firearms_result IN ('MATCH_FOUND','MATCH_NOT_FOUND','PENDING')),
    blood_group        TEXT CHECK(blood_group IN ('A+','A-','B+','B-','AB+','AB-','O+','O-',NULL)),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS access_logs (
    access_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL,
    logged_in_at  TEXT NOT NULL DEFAULT (datetime('now')),
    logged_out_at TEXT,
    ip_address    TEXT,
    user_agent    TEXT,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    action      TEXT NOT NULL CHECK(action IN ('CREATE','UPDATE','DELETE','ASSIGN','VIEW','MATCH','LOGIN','LOGOUT')),
    entity_type TEXT NOT NULL,
    entity_id   INTEGER,
    old_values  TEXT,
    new_values  TEXT,
    ip_address  TEXT,
    previous_hash TEXT,
    entry_hash  TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS certified_firearm_holders (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    holder_full_name    TEXT NOT NULL,
    license_number      TEXT UNIQUE NOT NULL,
    issuing_authority   TEXT NOT NULL,
    firearm_type        TEXT NOT NULL,
    firearm_make_model  TEXT NOT NULL,
    serial_number       TEXT UNIQUE NOT NULL,
    caliber             TEXT NOT NULL,
    issue_date          TEXT NOT NULL,
    expiry_date         TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','SUSPENDED','REVOKED','EXPIRED')),
    registered_address  TEXT NOT NULL,
    contact_number      TEXT NOT NULL,
    notes               TEXT,
    created_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS anomalies (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id        INTEGER,
    audit_log_id   INTEGER NOT NULL UNIQUE,
    risk_score     INTEGER NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
    flag_reason    TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'UNRESOLVED',
    created_at     TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE SET NULL,
    FOREIGN KEY (audit_log_id) REFERENCES audit_logs(audit_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS handoff_tokens (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash     TEXT NOT NULL UNIQUE,
    case_id        INTEGER NOT NULL,
    evidence_id    INTEGER NOT NULL,
    initiated_by   INTEGER,
    expires_at     TEXT NOT NULL,
    verified_at    TEXT,
    latitude       REAL,
    longitude      REAL,
    created_at     TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (initiated_by) REFERENCES users(user_id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS anomaly_scan_state (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS ix_cases_status ON cases(status);
  CREATE INDEX IF NOT EXISTS ix_cases_officer ON cases(assigned_officer_id, status);
  CREATE INDEX IF NOT EXISTS ix_evidence_case ON evidence(case_id);
  CREATE INDEX IF NOT EXISTS ix_suspects_case ON suspects(case_id);
  CREATE INDEX IF NOT EXISTS ix_firearms_case ON firearms(case_id);
  CREATE INDEX IF NOT EXISTS ix_audit_entity ON audit_logs(entity_type, entity_id);
  CREATE INDEX IF NOT EXISTS ix_audit_user ON audit_logs(user_id, created_at);
  CREATE INDEX IF NOT EXISTS ix_holders_license ON certified_firearm_holders(license_number);
  CREATE INDEX IF NOT EXISTS ix_holders_serial ON certified_firearm_holders(serial_number);
  CREATE INDEX IF NOT EXISTS ix_holders_status ON certified_firearm_holders(status);
  CREATE INDEX IF NOT EXISTS ix_holders_name ON certified_firearm_holders(holder_full_name);
  CREATE INDEX IF NOT EXISTS ix_anomalies_status ON anomalies(status, created_at);
  CREATE INDEX IF NOT EXISTS ix_handoff_expiry ON handoff_tokens(expires_at, verified_at);
`);

const handoffInitiatorColumn = db.pragma('table_info(handoff_tokens)')
  .find((column) => column.name === 'initiated_by');
const handoffInitiatorForeignKey = db.pragma('foreign_key_list(handoff_tokens)')
  .find((foreignKey) => foreignKey.table === 'users' && foreignKey.from === 'initiated_by');
if (handoffInitiatorColumn.notnull || handoffInitiatorForeignKey?.on_delete !== 'SET NULL') {
  const migrateHandoffInitiator = db.transaction(() => {
    db.exec(`
      DROP INDEX IF EXISTS ix_handoff_expiry;
      ALTER TABLE handoff_tokens RENAME TO handoff_tokens_legacy;
      CREATE TABLE handoff_tokens (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        token_hash     TEXT NOT NULL UNIQUE,
        case_id        INTEGER NOT NULL,
        evidence_id    INTEGER NOT NULL,
        initiated_by   INTEGER,
        expires_at     TEXT NOT NULL,
        verified_at    TEXT,
        latitude       REAL,
        longitude      REAL,
        created_at     TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE,
        FOREIGN KEY (initiated_by) REFERENCES users(user_id) ON DELETE SET NULL
      );
      INSERT INTO handoff_tokens (
        id, token_hash, case_id, evidence_id, initiated_by, expires_at,
        verified_at, latitude, longitude, created_at
      )
      SELECT
        id, token_hash, case_id, evidence_id, initiated_by, expires_at,
        verified_at, latitude, longitude, created_at
      FROM handoff_tokens_legacy;
      DROP TABLE handoff_tokens_legacy;
      CREATE INDEX ix_handoff_expiry ON handoff_tokens(expires_at, verified_at);
    `);
  });
  migrateHandoffInitiator();
}

const permissionDefinitions = [
  ['view_admin_dashboard', 'View the administrative dashboard'],
  ['manage_users', 'Create, update, and delete users'],
  ['manage_roles', 'Create and configure custom roles'],
  ['manage_locker_capacity', 'Configure evidence locker capacity'],
  ['manage_forensic_workload', 'Assign and manage forensic work items'],
  ['message_cases', 'Read and post internal case notes'],
  ['assign_cases', 'Assign cases to officers'],
  ['view_audit_logs', 'View audit log entries'],
  ['verify_audit_integrity', 'Verify the audit hash chain'],
  ['review_anomalies', 'Review flagged anomalies'],
  ['manage_departments', 'Manage laboratories, technicians, and officers'],
  ['view_cases', 'View cases available to the account'],
  ['create_cases', 'Create cases'],
  ['update_case_status', 'Change case status'],
  ['can_add_evidence', 'Add evidence records'],
  ['can_modify_suspects', 'Add or modify suspect records'],
  ['can_delete_evidence', 'Delete evidence records and their associated files'],
  ['manage_firearms', 'Add firearm records'],
  ['update_forensic_results', 'Record forensic results'],
  ['handover_evidence', 'Initiate evidence handovers'],
  ['verify_handover', 'Verify evidence handovers'],
  ['view_map', 'View geotagged case and evidence locations'],
  ['compare_images', 'Run image similarity comparisons'],
  ['view_certified_holders', 'View certified firearm-holder records'],
  ['can_export_packets', 'Export case packets'],
  ['case_search', 'Search cases using the local RAG service']
];

const defaultRolePermissions = {
  ADMIN: permissionDefinitions.map(([key]) => key),
  FORENSIC: [
    'view_cases', 'message_cases', 'create_cases', 'update_case_status', 'can_add_evidence',
    'can_modify_suspects', 'manage_firearms', 'update_forensic_results',
    'handover_evidence', 'verify_handover', 'view_map', 'compare_images',
    'view_certified_holders', 'can_export_packets', 'case_search'
  ],
  OFFICER: [
    'view_cases', 'message_cases', 'create_cases', 'can_add_evidence', 'can_modify_suspects',
    'manage_firearms', 'update_forensic_results', 'handover_evidence',
    'view_map', 'compare_images', 'view_certified_holders', 'can_export_packets',
    'case_search'
  ]
};

function ensureColumn(table, column, definition) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!columns.some((item) => item.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

ensureColumn('cases', 'latitude', 'REAL');
ensureColumn('cases', 'longitude', 'REAL');
ensureColumn('evidence', 'latitude', 'REAL');
ensureColumn('evidence', 'longitude', 'REAL');
ensureColumn('evidence', 'qr_path', 'TEXT');
ensureColumn('evidence', 'qr_digest', 'TEXT');
ensureColumn('users', 'role_id', 'INTEGER REFERENCES roles(role_id)');
ensureColumn('audit_logs', 'previous_hash', 'TEXT');
ensureColumn('audit_logs', 'entry_hash', 'TEXT');

const sessionColumns = new Set(db.pragma('table_info(web_sessions)').map((column) => column.name));
if (!sessionColumns.has('user_id')) {
  db.exec('ALTER TABLE web_sessions ADD COLUMN user_id INTEGER');
}
db.exec('CREATE INDEX IF NOT EXISTS idx_web_sessions_user ON web_sessions(user_id)');

function auditEntryHash(values) {
  return crypto.createHash('sha256').update(JSON.stringify(values)).digest('hex');
}

db.function('femis_audit_hash', (
  previousHash, auditId, userId, action, entityType, entityId,
  oldValues, newValues, ipAddress, createdAt
) => auditEntryHash([
  previousHash, auditId, userId, action, entityType, entityId,
  oldValues, newValues, ipAddress, createdAt
]));
db.exec('CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (datetime(\'now\')))');

const hashChainMigration = db.prepare('SELECT version FROM schema_migrations WHERE version = ?').get('audit-hash-chain-v1');
if (!hashChainMigration) {
  const legacyRows = db.prepare(`
    SELECT audit_id, user_id, action, entity_type, entity_id, old_values, new_values, ip_address, created_at
    FROM audit_logs ORDER BY audit_id
  `).all();
  const updateHash = db.prepare('UPDATE audit_logs SET previous_hash = ?, entry_hash = ? WHERE audit_id = ?');
  const migrateHashChain = db.transaction(() => {
    let previousHash = 'GENESIS';
    for (const row of legacyRows) {
      const entryHash = auditEntryHash([
        previousHash, row.audit_id, row.user_id, row.action, row.entity_type,
        row.entity_id, row.old_values, row.new_values, row.ip_address, row.created_at
      ]);
      updateHash.run(previousHash, entryHash, row.audit_id);
      previousHash = entryHash;
    }
    db.prepare('INSERT INTO schema_migrations (version) VALUES (?)').run('audit-hash-chain-v1');
  });
  migrateHashChain();
}

db.exec(`
  CREATE TRIGGER IF NOT EXISTS audit_logs_hash_chain
  AFTER INSERT ON audit_logs
  BEGIN
    UPDATE audit_logs
    SET previous_hash = COALESCE(
          (SELECT entry_hash FROM audit_logs WHERE audit_id < NEW.audit_id ORDER BY audit_id DESC LIMIT 1),
          'GENESIS'
        ),
        entry_hash = femis_audit_hash(
          COALESCE((SELECT entry_hash FROM audit_logs WHERE audit_id < NEW.audit_id ORDER BY audit_id DESC LIMIT 1), 'GENESIS'),
          NEW.audit_id, NEW.user_id, NEW.action, NEW.entity_type, NEW.entity_id,
          NEW.old_values, NEW.new_values, NEW.ip_address, NEW.created_at
        )
    WHERE audit_id = NEW.audit_id;
  END;

  CREATE TRIGGER IF NOT EXISTS audit_logs_hash_fields_must_be_empty
  BEFORE INSERT ON audit_logs
  WHEN NEW.previous_hash IS NOT NULL OR NEW.entry_hash IS NOT NULL
  BEGIN
    SELECT RAISE(ABORT, 'Audit hashes are assigned by the database');
  END;

  CREATE TRIGGER IF NOT EXISTS audit_logs_immutable_update
  BEFORE UPDATE ON audit_logs
  WHEN NOT (
    OLD.previous_hash IS NULL AND OLD.entry_hash IS NULL
    AND NEW.previous_hash IS NOT NULL AND NEW.entry_hash IS NOT NULL
    AND NEW.audit_id IS OLD.audit_id
    AND NEW.user_id IS OLD.user_id
    AND NEW.action IS OLD.action
    AND NEW.entity_type IS OLD.entity_type
    AND NEW.entity_id IS OLD.entity_id
    AND NEW.old_values IS OLD.old_values
    AND NEW.new_values IS OLD.new_values
    AND NEW.ip_address IS OLD.ip_address
    AND NEW.created_at IS OLD.created_at
  )
  BEGIN
    SELECT RAISE(ABORT, 'Audit log entries are immutable');
  END;

  CREATE TRIGGER IF NOT EXISTS audit_logs_immutable_delete
  BEFORE DELETE ON audit_logs
  BEGIN
    SELECT RAISE(ABORT, 'Audit log entries are immutable');
  END;
`);

function initializeRolesAndPermissions() {
  const insertRole = db.prepare(`
    INSERT INTO roles (name, base_role, is_system)
    VALUES (?, ?, 1)
    ON CONFLICT(name) DO NOTHING
  `);
  for (const baseRole of ['ADMIN', 'FORENSIC', 'OFFICER']) {
    insertRole.run(baseRole, baseRole);
  }

  const insertPermission = db.prepare(`
    INSERT INTO permissions (permission_key, description) VALUES (?, ?)
    ON CONFLICT(permission_key) DO NOTHING
  `);
  for (const [key, description] of permissionDefinitions) insertPermission.run(key, description);

  const assignPermission = db.prepare(`
    INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
    SELECT r.role_id, p.permission_id
    FROM roles r JOIN permissions p ON p.permission_key = ?
    WHERE r.name = ?
  `);
  for (const [role, permissionKeys] of Object.entries(defaultRolePermissions)) {
    for (const key of permissionKeys) assignPermission.run(key, role);
  }

  db.prepare(`
    UPDATE users
    SET role_id = (SELECT role_id FROM roles WHERE roles.name = users.role)
    WHERE role_id IS NULL
  `).run();
}

initializeRolesAndPermissions();
db.prepare(`
  INSERT INTO app_settings (setting_key, setting_value)
  VALUES ('evidence_locker_capacity', '1000')
  ON CONFLICT(setting_key) DO NOTHING
`).run();

// ─── Initial Setup ────────────────────────────────────────────────────────────

function seedData() {
  const userCount = db.prepare('SELECT COUNT(*) as cnt FROM users').get();
  if (userCount.cnt === 0) {
    const initialPassword = process.env.ADMIN_INITIAL_PASSWORD;
    if (process.env.NODE_ENV === 'production' &&
        (!initialPassword || initialPassword.length < 12)) {
      throw new Error('Set ADMIN_INITIAL_PASSWORD to at least 12 characters before initializing a production database.');
    }
    const password = initialPassword || 'admin123';
    const salt = bcrypt.genSaltSync(10);

    // Root Administrator
    db.prepare(`INSERT INTO users (full_name, email, password_hash, role, role_id, phone, city)
      VALUES (?, ?, ?, ?, (SELECT role_id FROM roles WHERE name = 'ADMIN'), ?, ?)`)
      .run('Administrator', 'admin@fds.com', bcrypt.hashSync(password, salt), 'ADMIN', '', '');

    db.prepare(`INSERT INTO audit_logs (user_id, action, entity_type, entity_id, new_values, ip_address) VALUES (?, ?, ?, ?, ?, ?)`)
      .run(1, 'CREATE', 'SYSTEM', 0, JSON.stringify({ event: 'System initialized with clean database' }), '127.0.0.1');

    console.log(`Clean database initialized with root Administrator (admin@fds.com).`);
  }
}

seedData();

module.exports = db;
module.exports.permissionDefinitions = permissionDefinitions;
