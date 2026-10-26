const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const db = require('../database');
const { evidencePath } = require('../runtimePaths');

const evidenceDir = evidencePath;

function streamSha256(filepath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filepath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

function addFlag(auditLogId, caseId, riskScore, flagReason) {
  const validCaseId = caseId === null || caseId === undefined
    ? null
    : (db.prepare('SELECT case_id FROM cases WHERE case_id = ?').get(caseId) || {}).case_id || null;
  return db.prepare(`
    INSERT INTO anomalies (case_id, audit_log_id, risk_score, flag_reason)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(audit_log_id) DO UPDATE SET
      risk_score = excluded.risk_score,
      flag_reason = excluded.flag_reason
    WHERE excluded.risk_score > anomalies.risk_score
  `).run(validCaseId, auditLogId, riskScore, flagReason).changes;
}

function auditEntryHash(values) {
  return crypto.createHash('sha256').update(JSON.stringify(values)).digest('hex');
}

function inspectAuditHashChain() {
  const rows = db.prepare(`
    SELECT audit_id, user_id, action, entity_type, entity_id, old_values, new_values,
           ip_address, created_at, previous_hash, entry_hash,
           (SELECT prior.entry_hash FROM audit_logs prior
            WHERE prior.audit_id < al.audit_id
            ORDER BY prior.audit_id DESC LIMIT 1) AS expected_previous
    FROM audit_logs al
    ORDER BY al.audit_id
  `).iterate();
  const invalidRows = [];
  let valid = true;
  let checked = 0;
  for (const row of rows) {
    checked += 1;
    const expectedPrevious = row.expected_previous || 'GENESIS';
    const expectedEntry = auditEntryHash([
      expectedPrevious, row.audit_id, row.user_id, row.action, row.entity_type,
      row.entity_id, row.old_values, row.new_values, row.ip_address, row.created_at
    ]);
    if (row.previous_hash === expectedPrevious && row.entry_hash === expectedEntry) continue;
    valid = false;
    invalidRows.push({
      audit_id: row.audit_id,
      expected_previous_hash: expectedPrevious,
      stored_previous_hash: row.previous_hash,
      expected_entry_hash: expectedEntry,
      stored_entry_hash: row.entry_hash
    });
  }

  let flagged = 0;
  for (const invalid of invalidRows) {
    const row = db.prepare(`
      SELECT audit_id, entity_type, entity_id
      FROM audit_logs WHERE audit_id = ?
    `).get(invalid.audit_id);
    let caseId = null;
    if (row.entity_type === 'CASE' || row.entity_type === 'EVIDENCE') caseId = row.entity_id;
    if (row.entity_type === 'EVIDENCE_HANDOFF') {
      const handoff = db.prepare('SELECT case_id FROM handoff_tokens WHERE id = ?').get(row.entity_id);
      caseId = handoff ? handoff.case_id : null;
    }
    const reason = 'Audit hash-chain link is missing or fails SHA-256 verification.';
    flagged += addFlag(row.audit_id, caseId, 100, reason);
    flagged += db.prepare(`
      UPDATE anomalies SET risk_score = 100, flag_reason = ?
      WHERE audit_log_id = ? AND risk_score < 100
    `).run(reason, row.audit_id).changes;
  }
  return { flagged, valid, checked, invalidRows };
}

function verifyAuditChain() {
  return inspectAuditHashChain().valid;
}

function verifyAuditChainDetails() {
  const { valid, checked, invalidRows } = inspectAuditHashChain();
  return { valid, checked, invalidRows };
}

async function inspectEvidenceIntegrity() {
  const cursorRow = db.prepare('SELECT value FROM anomaly_scan_state WHERE name = ?').get('evidence_id_cursor');
  const cursor = cursorRow ? Number(cursorRow.value) : 0;
  const rows = db.prepare(`
    SELECT e.evidence_id, e.case_id, e.photo_path, e.photo_sha256,
           e.fingerprint_path, e.fingerprint_sha256,
           (SELECT audit_id FROM audit_logs
            WHERE entity_type IN ('CASE', 'EVIDENCE') AND entity_id = e.case_id
            ORDER BY audit_id DESC LIMIT 1) AS audit_id
    FROM evidence e
    WHERE (photo_path IS NOT NULL OR fingerprint_path IS NOT NULL)
      AND evidence_id > ?
    ORDER BY evidence_id
    LIMIT 50
  `).all(cursor);
  if (!rows.length && cursor > 0) {
    db.prepare('UPDATE anomaly_scan_state SET value = ? WHERE name = ?').run('0', 'evidence_id_cursor');
    return 0;
  }
  let flagged = 0;

  for (const evidence of rows) {
    if (!evidence.audit_id) continue;
    for (const [relativePath, expectedHash, label] of [
      [evidence.photo_path, evidence.photo_sha256, 'photo'],
      [evidence.fingerprint_path, evidence.fingerprint_sha256, 'fingerprint']
    ]) {
      if (!relativePath) continue;
      if (!expectedHash) {
        flagged += addFlag(
          evidence.audit_id,
          evidence.case_id,
          90,
          `Stored ${label} file has no registered SHA-256 digest for evidence item #${evidence.evidence_id}.`
        );
        continue;
      }
      const filePath = path.resolve(evidenceDir, relativePath);
      if (!filePath.startsWith(evidenceDir + path.sep) || !fs.existsSync(filePath)) {
        flagged += addFlag(evidence.audit_id, evidence.case_id, 95, `Stored ${label} file is missing for evidence item #${evidence.evidence_id}.`);
        continue;
      }
      const realPath = fs.realpathSync(filePath);
      const relativeRealPath = path.relative(evidenceDir, realPath);
      if (relativeRealPath === '..' || relativeRealPath.startsWith('..' + path.sep) || path.isAbsolute(relativeRealPath)) {
        flagged += addFlag(evidence.audit_id, evidence.case_id, 95, `Stored ${label} path escapes the evidence store for item #${evidence.evidence_id}.`);
        continue;
      }
      const actualHash = await streamSha256(realPath);
      if (actualHash === expectedHash) continue;
      flagged += addFlag(
        evidence.audit_id,
        evidence.case_id,
        95,
        `Stored ${label} SHA-256 does not match the current file for evidence item #${evidence.evidence_id}.`
      );
    }
  }
  if (rows.length) {
    db.prepare(`
      INSERT INTO anomaly_scan_state (name, value) VALUES (?, ?)
      ON CONFLICT(name) DO UPDATE SET value = excluded.value
    `).run('evidence_id_cursor', String(rows[rows.length - 1].evidence_id));
  }
  return flagged;
}

async function performAnomalyScan() {
  let flagged = 0;
  const logs = db.prepare(`
    SELECT al.audit_id, al.user_id, al.action, al.entity_type, al.entity_id, al.created_at,
           u.role AS actor_role,
           CASE
             WHEN al.entity_type = 'CASE' THEN al.entity_id
             WHEN al.entity_type = 'EVIDENCE_HANDOFF' THEN
               (SELECT case_id FROM handoff_tokens WHERE id = al.entity_id)
             ELSE NULL
           END AS case_id
    FROM audit_logs al
    LEFT JOIN users u ON u.user_id = al.user_id
    WHERE al.created_at >= datetime('now', '-30 days')
      AND al.action IN ('UPDATE', 'DELETE')
      AND al.entity_type IN ('CASE', 'EVIDENCE', 'FORENSIC_RESULTS', 'EVIDENCE_HANDOFF')
    ORDER BY al.audit_id
  `).all();

  const rapidGroups = new Map();
  for (const log of logs) {
    const caseId = log.case_id;
    const hour = Number((log.created_at.match(/(?:T|\s)(\d{2}):/) || [])[1]);
    if (hour >= 0 && hour < 5) {
      flagged += addFlag(
        log.audit_id,
        caseId,
        70,
        `Sensitive ${log.entity_type.toLowerCase()} ${log.action.toLowerCase()} recorded between 00:00 and 05:00.`
      );
    }

    if (log.action !== 'UPDATE' || log.actor_role !== 'FORENSIC' || log.user_id === null) continue;
    const groupKey = `${log.user_id}:${log.entity_type}:${log.entity_id ?? 'null'}`;
    if (!rapidGroups.has(groupKey)) rapidGroups.set(groupKey, []);
    rapidGroups.get(groupKey).push({ log, caseId, timestamp: Date.parse(`${log.created_at.replace(' ', 'T')}Z`) });
  }

  for (const events of rapidGroups.values()) {
    events.sort((a, b) => a.timestamp - b.timestamp);
    let first = 0;
    for (let last = 0; last < events.length; last++) {
      while (events[last].timestamp - events[first].timestamp > 20 * 60 * 1000) first++;
      const count = last - first + 1;
      if (count < 4) continue;
      const { log, caseId } = events[last];
      flagged += addFlag(
        log.audit_id,
        caseId,
        Math.min(90, 50 + (count - 4) * 10),
        `${count} rapid updates to the same ${log.entity_type.toLowerCase()} by one forensic technician within a 20-minute window.`
      );
    }
  }

  flagged += inspectAuditHashChain().flagged;
  flagged += await inspectEvidenceIntegrity();
  return flagged;
}

let activeScan = null;
function runAnomalyScan() {
  if (activeScan) return activeScan;
  activeScan = performAnomalyScan().finally(() => {
    activeScan = null;
  });
  return activeScan;
}

let scanTimer;

function startAnomalyScanner() {
  if (scanTimer) return;
  const scan = async () => {
    try {
      const count = await runAnomalyScan();
      if (count > 0) console.info(`Anomaly scanner flagged ${count} new event(s).`);
    } catch (error) {
      console.error('Anomaly scanner failed:', error);
    }
  };
  scanTimer = setInterval(scan, 5 * 60 * 1000);
  scanTimer.unref();
  setTimeout(scan, 1000).unref();
}

module.exports = { runAnomalyScan, startAnomalyScanner, verifyAuditChain, verifyAuditChainDetails };
