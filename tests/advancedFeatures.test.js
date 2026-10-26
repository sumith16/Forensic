const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const bcrypt = require('bcryptjs');

const testDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'femis-advanced-test-'));
process.env.NODE_ENV = 'test';
process.env.DB_PATH = path.join(testDirectory, 'femis.db');
process.env.EVIDENCE_DIR = path.join(testDirectory, 'evidence');
process.env.SESSION_SECRET = 'test-session-secret-for-advanced-features';
process.env.HANDOFF_SECRET = 'test-handoff-secret-for-advanced-features';

const db = require('../src/database');
const { hasPermission } = require('../src/auth');
const { verifyAuditChainDetails } = require('../src/services/anomalyDetector');
const {
  validateImageBuffer,
  validateEmbedding,
  matchTier,
  vectorLiteral,
  compareEmbeddings,
  ensureLocalMatchingSchema
} = require('../src/routes/matchingController');

test.after(() => {
  db.close();
  fs.rmSync(testDirectory, { recursive: true, force: true });
});

test('audit chain starts at GENESIS, verifies sequential hashes, and rejects edits', () => {
  db.prepare(`
    INSERT INTO audit_logs (user_id, action, entity_type, entity_id, new_values)
    VALUES (?, 'CREATE', 'TEST', 1, ?)
  `).run(1, JSON.stringify({ value: 'integrity test' }));

  const first = db.prepare('SELECT previous_hash, entry_hash FROM audit_logs ORDER BY audit_id LIMIT 1').get();
  assert.equal(first.previous_hash, 'GENESIS');
  assert.match(first.entry_hash, /^[a-f0-9]{64}$/);
  assert.equal(verifyAuditChainDetails().valid, true);
  assert.throws(() => db.prepare('UPDATE audit_logs SET new_values = ? WHERE audit_id = 1').run('{}'), /immutable/);
  assert.throws(() => db.prepare('DELETE FROM audit_logs WHERE audit_id = 1').run(), /immutable/);
});

test('custom role permission assignments are resolved from SQLite', () => {
  const customRoleId = Number(db.prepare(
    "INSERT INTO roles (name, base_role) VALUES ('Case Reviewer Test', 'OFFICER')"
  ).run().lastInsertRowid);
  const permissionId = db.prepare(
    "SELECT permission_id FROM permissions WHERE permission_key = 'view_cases'"
  ).get().permission_id;
  db.prepare('INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)').run(customRoleId, permissionId);
  const userId = Number(db.prepare(`
    INSERT INTO users (full_name, email, password_hash, role, role_id)
    VALUES (?, ?, ?, 'OFFICER', ?)
  `).run('Reviewer', 'reviewer@test.local', bcrypt.hashSync('test-password', 4), customRoleId).lastInsertRowid);

  assert.equal(hasPermission(userId, 'view_cases'), true);
  assert.equal(hasPermission(userId, 'manage_users'), false);
});

test('matching validates image signatures and 512D embeddings without primitive pixel scoring', () => {
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
  assert.equal(validateImageBuffer(png, 'sample.png'), 'png');
  assert.throws(() => validateImageBuffer(png, 'sample.jpg'), /does not match/);

  const embedding = Array(512).fill(0);
  embedding[0] = 2;
  const normalized = validateEmbedding(embedding);
  assert.equal(normalized.length, 512);
  assert.equal(normalized[0], 1);
  assert.throws(() => validateEmbedding(Array(511).fill(0)), /512-dimensional/);
  assert.throws(() => validateEmbedding([Infinity, ...Array(511).fill(0)]), /512-dimensional/);

  assert.equal(vectorLiteral(normalized).startsWith('[1,0,0,'), true);
  assert.equal(matchTier(90), 'HIGH_SIMILARITY');
  assert.equal(matchTier(72), 'REVIEW');
  assert.equal(matchTier(20), 'LOW_SIMILARITY');
  assert.equal(compareEmbeddings(normalized, normalized), 100);
  assert.equal(compareEmbeddings(
    normalized,
    normalized.map((value, index) => index === 0 ? -value : value)
  ), -100);
});

test('local matching store initializes SQLite photo and comparison cache tables', () => {
  ensureLocalMatchingSchema();
  const photoTable = db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'evidence_photos'"
  ).get();
  const comparisonTable = db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'photo_comparisons'"
  ).get();
  assert.equal(photoTable.name, 'evidence_photos');
  assert.equal(comparisonTable.name, 'photo_comparisons');
});
