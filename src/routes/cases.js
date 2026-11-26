const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const QRCode = require('qrcode');
const db = require('../database');
const { requirePermission, requireAnyPermission, requireAuth, csrfProtection, audit, hasPermission } = require('../auth');
const { createZip, renderHtmlToPdf, sha256 } = require('../services/courtPacket');
const { verifyAuditChain, verifyAuditChainDetails } = require('../services/anomalyDetector');
const { encryptMessage, decryptMessage } = require('../services/caseMessages');
const { removeUploadedFiles, validateImageUploads } = require('../services/imageUpload');
const { evidencePath } = require('../runtimePaths');
const router = express.Router();
const handoffSecret = process.env.HANDOFF_SECRET || process.env.SESSION_SECRET || crypto.randomBytes(32);

// Evidence file upload config
const evidenceDir = evidencePath;
if (!fs.existsSync(evidenceDir)) fs.mkdirSync(evidenceDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const yearMonth = new Date().toISOString().slice(0, 7).replace('-', '/');
    const dest = path.join(evidenceDir, yearMonth);
    if (!fs.existsSync(dest)) fs.mkdirSync(dest, { recursive: true });
    cb(null, dest);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, crypto.randomBytes(16).toString('hex') + ext);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: parseInt(process.env.MAX_UPLOAD_BYTES) || 10485760 },
  fileFilter: (req, file, cb) => {
    const allowed = ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp'];
    const ext = path.extname(file.originalname).toLowerCase();
    if (!allowed.includes(ext)) return cb(new Error('Unsupported image format.'));
    cb(null, true);
  }
});

function fileSha256(filepath) {
  const buf = fs.readFileSync(filepath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function parseCoordinate(value, minimum, maximum) {
  if (value === undefined || value === null || (typeof value === 'string' && value.trim() === '')) return null;
  const coordinate = Number(value);
  if (!Number.isFinite(coordinate) || coordinate < minimum || coordinate > maximum) return undefined;
  return coordinate;
}

function canAccessCase(req, caseData) {
  if (!caseData) return false;
  if (req.session.role !== 'OFFICER') return true;
  const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
  return Boolean(officer && caseData.assigned_officer_id === officer.officer_id);
}

function publishCaseUpdate(req, caseId, type, auditEntityType, auditEntityId) {
  const io = req.app.get('io');
  if (!io) return;
  const auditEntry = db.prepare(`
    SELECT al.audit_id, al.action, al.entity_type, al.created_at, u.full_name AS actor
    FROM audit_logs al LEFT JOIN users u ON u.user_id = al.user_id
    WHERE al.entity_type = ? AND al.entity_id = ?
    ORDER BY al.audit_id DESC LIMIT 1
  `).get(auditEntityType, auditEntityId);
  io.to(`case:${caseId}`).emit('case:updated', {
    type,
    audit: auditEntry ? {
      audit_id: auditEntry.audit_id,
      action: auditEntry.action,
      entity_type: auditEntry.entity_type,
      created_at: auditEntry.created_at,
      actor: auditEntry.actor || 'Former user'
    } : null,
  });
}

function loadReportData(caseId) {
  const caseData = db.prepare(`
    SELECT c.*, o.name AS officer_name, o.designation AS officer_designation,
           u.full_name AS creator_name, u.email AS creator_email
    FROM cases c
    LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id
    LEFT JOIN users u ON u.user_id = c.created_by
    WHERE c.case_id = ?
  `).get(caseId);
  if (!caseData) return null;
  return {
    c: caseData,
    evidence: db.prepare('SELECT e.*, l.specialty AS lab_specialty, l.address AS lab_address FROM evidence e LEFT JOIN labs l ON l.lab_id = e.lab_id WHERE e.case_id = ? ORDER BY e.created_at DESC').all(caseId),
    suspects: db.prepare('SELECT * FROM suspects WHERE case_id = ? ORDER BY created_at DESC').all(caseId),
    firearms: db.prepare('SELECT f.*, o.name AS officer_name, o.designation AS officer_designation FROM firearms f LEFT JOIN officers o ON o.officer_id = f.seizing_officer_id WHERE f.case_id = ? ORDER BY f.created_at DESC').all(caseId),
    results: db.prepare('SELECT * FROM forensic_results WHERE case_id = ?').get(caseId),
    history: db.prepare('SELECT csh.*, u.full_name AS changed_by_name FROM case_status_history csh LEFT JOIN users u ON u.user_id = csh.changed_by WHERE csh.case_id = ? ORDER BY csh.changed_at DESC').all(caseId)
  };
}

function renderReportHtml(req, report) {
  return new Promise((resolve, reject) => {
    req.app.render('cases/report', {
      ...report,
      results: report.results ? [report.results] : [],
      printedBy: req.session.username || 'Authorized Official',
      printedAt: new Date().toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'medium' })
    }, (error, html) => error ? reject(error) : resolve(html));
  });
}

function handoffEncryptionKey() {
  return Buffer.from(crypto.hkdfSync(
    'sha256',
    Buffer.from(handoffSecret),
    Buffer.from('FEMIS-HANDOFF'),
    Buffer.from('qr-token-encryption-v1'),
    32
  ));
}

function createEncryptedHandoffToken(token) {
  const signature = crypto.createHmac('sha256', handoffSecret).update(token).digest('hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', handoffEncryptionKey(), iv);
  const encrypted = Buffer.concat([
    cipher.update(`${token}.${signature}`, 'utf8'),
    cipher.final()
  ]);
  return `v1.${iv.toString('hex')}.${cipher.getAuthTag().toString('hex')}.${encrypted.toString('hex')}`;
}

function decryptHandoffToken(payload) {
  const parts = payload.split('.');
  if (parts.length !== 4 || parts[0] !== 'v1' ||
      !/^[a-f0-9]{24}$/i.test(parts[1]) ||
      !/^[a-f0-9]{32}$/i.test(parts[2]) ||
      !/^[a-f0-9]{2,400}$/i.test(parts[3]) || parts[3].length % 2 !== 0) {
    return null;
  }
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', handoffEncryptionKey(), Buffer.from(parts[1], 'hex'));
    decipher.setAuthTag(Buffer.from(parts[2], 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(parts[3], 'hex')),
      decipher.final()
    ]).toString('utf8');
    const separator = plaintext.indexOf('.');
    if (separator !== 64 || separator !== plaintext.lastIndexOf('.')) return null;
    const token = plaintext.slice(0, separator);
    const signature = plaintext.slice(separator + 1);
    if (!/^[a-f0-9]{64}$/i.test(token) || !/^[a-f0-9]{64}$/i.test(signature)) return null;
    const expected = crypto.createHmac('sha256', handoffSecret).update(token).digest();
    const supplied = Buffer.from(signature, 'hex');
    return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected) ? token : null;
  } catch (error) {
    if (error.code === 'ERR_CRYPTO_INVALID_AUTH_TAG' ||
        error.code === 'ERR_OSSL_EVP_BAD_DECRYPT' ||
        error.code === 'ERR_CRYPTO_INVALID_STATE' ||
        error.message === 'Unsupported state or unable to authenticate data') return null;
    throw error;
  }
}

function evidenceDigest(evidence) {
  return crypto.createHash('sha256')
    .update(`${evidence.photo_sha256 || ''}:${evidence.fingerprint_sha256 || ''}`)
    .digest('hex');
}

function createEvidenceQrPayload(evidence) {
  const digest = evidenceDigest(evidence);
  const message = `FEMIS-EVIDENCE-V1|${evidence.evidence_id}|${digest}`;
  const signature = crypto.createHmac('sha256', handoffSecret).update(message).digest('hex');
  return JSON.stringify({ version: 1, evidence_id: evidence.evidence_id, digest, signature });
}

async function ensureEvidenceQrImage(evidenceId) {
  const evidence = db.prepare('SELECT * FROM evidence WHERE evidence_id = ?').get(evidenceId);
  if (!evidence) throw new Error('Evidence not found while generating its QR label.');
  const digest = evidenceDigest(evidence);
  const relativePath = `labels/evidence-${evidenceId}-${digest.slice(0, 16)}.png`;
  const labelDirectory = path.resolve(evidenceDir, 'labels');
  const imagePath = path.resolve(evidenceDir, relativePath);
  if (!imagePath.startsWith(labelDirectory + path.sep)) throw new Error('Invalid evidence QR label path.');
  if (!fs.existsSync(imagePath)) {
    const image = await QRCode.toBuffer(createEvidenceQrPayload(evidence), {
      type: 'png',
      errorCorrectionLevel: 'M',
      margin: 2,
      width: 280
    });
    fs.mkdirSync(labelDirectory, { recursive: true });
    const temporaryPath = `${imagePath}.${crypto.randomBytes(8).toString('hex')}.tmp`;
    try {
      fs.writeFileSync(temporaryPath, image, { flag: 'wx' });
      if (fs.existsSync(imagePath)) fs.unlinkSync(temporaryPath);
      else fs.renameSync(temporaryPath, imagePath);
    } catch (error) {
      if (fs.existsSync(temporaryPath)) fs.unlinkSync(temporaryPath);
      throw error;
    }
  }
  if (evidence.qr_path !== relativePath || evidence.qr_digest !== digest) {
    db.prepare('UPDATE evidence SET qr_path = ?, qr_digest = ? WHERE evidence_id = ?')
      .run(relativePath, digest, evidenceId);
  }
  return imagePath;
}

function evidenceFileEntry(relativePath, expectedHash, evidenceId) {
  const filePath = path.resolve(evidenceDir, relativePath);
  const root = fs.realpathSync(path.resolve(evidenceDir));
  let realPath;
  try {
    realPath = fs.realpathSync(filePath);
  } catch {
    const error = new Error(`Evidence file is missing (item #${evidenceId}).`);
    error.status = 409;
    throw error;
  }
  const relativeRealPath = path.relative(root, realPath);
  if (relativeRealPath === '..' || relativeRealPath.startsWith('..' + path.sep) ||
      path.isAbsolute(relativeRealPath) || !fs.statSync(realPath).isFile()) {
    const error = new Error(`Evidence file is outside the evidence store (item #${evidenceId}).`);
    error.status = 409;
    throw error;
  }
  const contents = fs.readFileSync(realPath);
  const actualHash = sha256(contents);
  if (actualHash !== expectedHash) {
    const error = new Error(`SHA-256 verification failed for evidence item #${evidenceId}. The packet was not created.`);
    error.status = 409;
    throw error;
  }
  return { name: `evidence/${evidenceId}/${path.basename(relativePath)}`, data: contents, sha256: actualHash };
}

router.get('/map', requirePermission('view_map'), (req, res) => {
  res.render('cases/map', { activePage: 'map' });
});

function loadMapData(req) {
  const officer = req.session.role === 'OFFICER'
    ? db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid)
    : null;
  if (req.session.role === 'OFFICER' && !officer) return [];

  const scope = req.session.role === 'OFFICER' ? 'AND c.assigned_officer_id = ?' : '';
  const officerParams = req.session.role === 'OFFICER' ? [officer.officer_id] : [];
  return db.prepare(`
    SELECT c.case_id, NULL AS evidence_id, c.case_no, c.address AS title,
           c.latitude, c.longitude, c.status,
           (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.case_id) AS evidence_count,
           'CASE' AS point_type
    FROM cases c
    WHERE c.latitude BETWEEN -90 AND 90
      AND c.longitude BETWEEN -180 AND 180
      ${scope}
    UNION ALL
    SELECT c.case_id, e.evidence_id, c.case_no,
           COALESCE(NULLIF(e.description, ''), 'Evidence #' || e.evidence_id) AS title,
           e.latitude, e.longitude, c.status,
           (SELECT COUNT(*) FROM evidence all_evidence WHERE all_evidence.case_id = c.case_id) AS evidence_count,
           'EVIDENCE' AS point_type
    FROM evidence e
    JOIN cases c ON c.case_id = e.case_id
    WHERE e.latitude BETWEEN -90 AND 90
      AND e.longitude BETWEEN -180 AND 180
      ${scope}
    ORDER BY case_no, point_type, evidence_id
  `).all(...officerParams, ...officerParams);
}

function sendMapData(req, res) {
  res.setHeader('Cache-Control', 'private, no-store');
  return res.json(loadMapData(req));
}

router.get('/api/map-data', requirePermission('view_map'), sendMapData);
router.get('/map-data', requirePermission('view_map'), sendMapData);
router.get('/offline-sync-token', requirePermission('message_cases'), (req, res) => {
  res.setHeader('Cache-Control', 'private, no-store');
  return res.json({ csrfToken: req.session.csrf });
});

// ─── Case List ────────────────────────────────────────────────────────────────
router.get('/', requirePermission('view_cases'), (req, res) => {
  const status = req.query.status;
  const role = req.session.role;
  let cases;

  if (role === 'OFFICER') {
    const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
    if (!officer) {
      cases = [];
    } else if (status) {
      cases = db.prepare(`SELECT c.*, o.name as officer_name FROM cases c LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id WHERE c.assigned_officer_id = ? AND c.status = ? ORDER BY c.updated_at DESC`).all(officer.officer_id, status);
    } else {
      cases = db.prepare(`SELECT c.*, o.name as officer_name FROM cases c LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id WHERE c.assigned_officer_id = ? ORDER BY c.updated_at DESC`).all(officer.officer_id);
    }
  } else if (status) {
    cases = db.prepare(`SELECT c.*, o.name as officer_name FROM cases c LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id WHERE c.status = ? ORDER BY c.updated_at DESC`).all(status);
  } else {
    cases = db.prepare(`SELECT c.*, o.name as officer_name FROM cases c LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id ORDER BY c.updated_at DESC`).all();
  }
  
  res.render('cases/list', { cases, activePage: 'cases' });
});

// ─── Case Detail ──────────────────────────────────────────────────────────────
router.get('/new/create', requirePermission('create_cases'), (req, res) => {
  const labs = db.prepare('SELECT * FROM labs ORDER BY specialty').all();
  const officers = db.prepare('SELECT * FROM officers ORDER BY name').all();
  res.render('cases/create', { labs, officers, activePage: 'create-case' });
});

router.get('/:id/presentation', requirePermission('view_cases'), (req, res) => {
  const caseId = Number(req.params.id);
  if (!Number.isSafeInteger(caseId) || caseId < 1) return res.status(400).send('Invalid case ID.');
  const report = loadReportData(caseId);
  if (!report) return res.status(404).send('Case not found.');
  if (!canAccessCase(req, report.c)) return res.status(403).send('Forbidden');

  audit(req.session.uid, 'VIEW', 'CASE_PRESENTATION', caseId, null, null, req.ip);
  const integrity = verifyAuditChainDetails();
  const auditHead = db.prepare(
    'SELECT audit_id, entry_hash, created_at FROM audit_logs ORDER BY audit_id DESC LIMIT 1'
  ).get() || null;
  const messages = hasPermission(req.session.uid, 'message_cases')
    ? db.prepare(`
      SELECT m.message_id, m.message_type, m.ciphertext, m.iv, m.auth_tag,
             m.created_at, u.full_name AS author
      FROM case_messages m LEFT JOIN users u ON u.user_id = m.author_id
      WHERE m.case_id = ? ORDER BY m.message_id LIMIT 100
    `).all(caseId).map((message) => ({
      message_id: message.message_id,
      message_type: message.message_type,
      created_at: message.created_at,
      author: message.author || 'Former user',
      payload: decryptMessage(message)
    }))
    : [];
  const originalRender = Object.getPrototypeOf(res).render.bind(res);
  return originalRender('cases/presentation', {
    ...res.locals,
    ...report,
    messages,
    integrity,
    auditHead,
    printedBy: req.session.username || 'Authorized Official',
    printedAt: new Date().toISOString()
  });
});

router.get('/:id', requirePermission('view_cases'), (req, res) => {
  const caseData = db.prepare(`SELECT c.*, o.name as officer_name, u.full_name as creator_name FROM cases c LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id LEFT JOIN users u ON u.user_id = c.created_by WHERE c.case_id = ?`).get(req.params.id);
  if (!caseData) return res.status(404).send('Case not found');

  // Officers can only view their own cases
  if (req.session.role === 'OFFICER') {
    const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
    if (!officer || caseData.assigned_officer_id !== officer.officer_id) {
      return res.status(403).send('Forbidden');
    }
  }

  const evidence = db.prepare(`SELECT e.*, l.specialty as lab_specialty FROM evidence e LEFT JOIN labs l ON l.lab_id = e.lab_id WHERE e.case_id = ? ORDER BY e.created_at DESC`).all(req.params.id);
  const suspects = db.prepare('SELECT * FROM suspects WHERE case_id = ? ORDER BY created_at DESC').all(req.params.id);
  const firearms = db.prepare(`SELECT f.*, o.name as officer_name FROM firearms f LEFT JOIN officers o ON o.officer_id = f.seizing_officer_id WHERE f.case_id = ? ORDER BY f.created_at DESC`).all(req.params.id);
  const results = db.prepare('SELECT * FROM forensic_results WHERE case_id = ?').get(req.params.id);
  const history = db.prepare(`SELECT csh.*, u.full_name as changed_by_name FROM case_status_history csh LEFT JOIN users u ON u.user_id = csh.changed_by WHERE csh.case_id = ? ORDER BY csh.changed_at DESC`).all(req.params.id);
  const labs = db.prepare('SELECT * FROM labs ORDER BY specialty').all();
  const officers = db.prepare('SELECT * FROM officers ORDER BY name').all();
  const caseMessages = hasPermission(req.session.uid, 'message_cases')
    ? db.prepare(`
      SELECT m.message_id, m.message_type, m.ciphertext, m.iv, m.auth_tag,
             m.created_at, u.full_name AS author
      FROM case_messages m LEFT JOIN users u ON u.user_id = m.author_id
      WHERE m.case_id = ? ORDER BY m.message_id DESC LIMIT 100
    `).all(req.params.id).map((message) => ({
      message_id: message.message_id,
      message_type: message.message_type,
      created_at: message.created_at,
      author: message.author || 'Former user',
      payload: decryptMessage(message)
    })).reverse()
    : [];

  audit(req.session.uid, 'VIEW', 'CASE', Number(req.params.id), null, null, req.ip);

  res.render('cases/detail', { c: caseData, evidence, suspects, firearms, results: results ? [results] : [], history, labs, officers, caseMessages, activePage: 'cases' });
});

router.post('/offline-sync', requirePermission('message_cases'), csrfProtection, (req, res) => {
  const items = req.body.items;
  if (!Array.isArray(items) || items.length < 1 || items.length > 20) {
    return res.status(400).json({ error: 'Submit between 1 and 20 offline records at a time.' });
  }
  const results = [];
  for (const item of items) {
    const clientRef = typeof item?.client_ref === 'string' ? item.client_ref : '';
    const caseId = Number(item?.case_id);
    const ownerId = Number(item?.owner_id);
    const type = item?.type;
    const payload = item?.payload;
    if (!/^[a-f0-9-]{36}$/i.test(clientRef) || !Number.isSafeInteger(caseId) ||
        ownerId !== req.session.uid ||
        !['NOTE', 'FIELD_OBSERVATION'].includes(type) || !payload || typeof payload !== 'object') {
      results.push({ client_ref: clientRef, error: 'Invalid offline record.' });
      continue;
    }
    try {
      const caseData = db.prepare('SELECT case_id, assigned_officer_id FROM cases WHERE case_id = ?').get(caseId);
      if (!canAccessCase(req, caseData)) {
        results.push({ client_ref: clientRef, error: 'This case is unavailable to your account.' });
        continue;
      }
      const existing = db.prepare(
        'SELECT message_id, case_id, author_id FROM case_messages WHERE client_ref = ?'
      ).get(clientRef);
      if (existing) {
        if (existing.case_id !== caseId || existing.author_id !== req.session.uid) {
          results.push({ client_ref: clientRef, error: 'This offline record reference is already in use.' });
          continue;
        }
        results.push({ client_ref: clientRef, synced: true, duplicate: true });
        continue;
      }
      const note = typeof payload.note === 'string' ? payload.note.trim() : '';
      const latitude = payload.latitude === null ? null : Number(payload.latitude);
      const longitude = payload.longitude === null ? null : Number(payload.longitude);
      if (!note || note.length > 5000 ||
          (type === 'FIELD_OBSERVATION' &&
            (!Number.isFinite(latitude) || latitude < -90 || latitude > 90 ||
             !Number.isFinite(longitude) || longitude < -180 || longitude > 180))) {
        results.push({ client_ref: clientRef, error: 'The note or field coordinates are invalid.' });
        continue;
      }
      const encrypted = encryptMessage({
        note,
        latitude: type === 'FIELD_OBSERVATION' ? latitude : null,
        longitude: type === 'FIELD_OBSERVATION' ? longitude : null
      });
      const saveMessage = db.transaction(() => {
        const inserted = db.prepare(`
          INSERT INTO case_messages
            (case_id, author_id, message_type, client_ref, ciphertext, iv, auth_tag)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(caseId, req.session.uid, type, clientRef,
          encrypted.ciphertext, encrypted.iv, encrypted.auth_tag);
        audit(req.session.uid, 'CREATE', 'CASE_MESSAGE', Number(inserted.lastInsertRowid), null, {
          case_id: caseId, message_type: type, source: 'offline_sync'
        }, req.ip);
        return Number(inserted.lastInsertRowid);
      });
      const messageId = saveMessage();
      publishCaseUpdate(req, caseId, type, 'CASE_MESSAGE', messageId);
      results.push({ client_ref: clientRef, synced: true });
    } catch (error) {
      if (error.message.includes('CASE_MESSAGE_ENCRYPTION_KEY')) {
        return res.status(503).json({ error: 'Secure message storage is not configured on the server.' });
      }
      console.error('Offline case record sync failed:', error);
      return res.status(500).json({ error: 'A queued record could not be securely saved.' });
    }
  }
  return res.json({ results });
});

router.post('/:id/messages', requirePermission('message_cases'), csrfProtection, (req, res, next) => {
  const caseId = Number(req.params.id);
  if (!Number.isSafeInteger(caseId) || caseId < 1) return res.status(400).send('Invalid case ID.');
  const caseData = db.prepare('SELECT case_id, assigned_officer_id FROM cases WHERE case_id = ?').get(caseId);
  if (!canAccessCase(req, caseData)) return res.status(caseData ? 403 : 404).send(caseData ? 'Forbidden' : 'Case not found.');
  const note = typeof req.body.note === 'string' ? req.body.note.trim() : '';
  const messageType = req.body.record_type === 'FIELD_OBSERVATION' ? 'FIELD_OBSERVATION' : 'NOTE';
  const latitude = req.body.latitude === '' || req.body.latitude === undefined ? null : Number(req.body.latitude);
  const longitude = req.body.longitude === '' || req.body.longitude === undefined ? null : Number(req.body.longitude);
  if (!note || note.length > 5000) {
    return res.redirect(`/cases/${caseId}?error=` + encodeURIComponent('Case notes must contain 1-5000 characters.'));
  }
  if (messageType === 'FIELD_OBSERVATION' &&
      (!Number.isFinite(latitude) || latitude < -90 || latitude > 90 ||
       !Number.isFinite(longitude) || longitude < -180 || longitude > 180)) {
    return res.redirect(`/cases/${caseId}?error=` + encodeURIComponent('Field observations require valid latitude and longitude coordinates.'));
  }
  try {
    const encrypted = encryptMessage({
      note,
      latitude: messageType === 'FIELD_OBSERVATION' ? latitude : null,
      longitude: messageType === 'FIELD_OBSERVATION' ? longitude : null
    });
    const saveMessage = db.transaction(() => {
      const inserted = db.prepare(`
        INSERT INTO case_messages (case_id, author_id, message_type, ciphertext, iv, auth_tag)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(caseId, req.session.uid, messageType,
        encrypted.ciphertext, encrypted.iv, encrypted.auth_tag);
      const messageId = Number(inserted.lastInsertRowid);
      audit(req.session.uid, 'CREATE', 'CASE_MESSAGE', messageId, null, {
        case_id: caseId, message_type: messageType
      }, req.ip);
      return messageId;
    });
    const messageId = saveMessage();
    publishCaseUpdate(req, caseId, messageType, 'CASE_MESSAGE', messageId);
    return res.redirect(`/cases/${caseId}?success=Internal+case+note+added#case-messages`);
  } catch (error) {
    if (error.message.includes('CASE_MESSAGE_ENCRYPTION_KEY')) {
      return res.status(503).send('Secure case notes are unavailable. Contact an administrator to configure encryption.');
    }
    return next(error);
  }
});

// ─── Printable Case Report ──────────────────────────────────────────────────
router.get('/:id/report', requirePermission('view_cases'), (req, res) => {
  const caseData = db.prepare(`SELECT c.*, o.name as officer_name, o.designation as officer_designation, u.full_name as creator_name, u.email as creator_email FROM cases c LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id LEFT JOIN users u ON u.user_id = c.created_by WHERE c.case_id = ?`).get(req.params.id);
  if (!caseData) return res.status(404).send('Case not found');

  if (req.session.role === 'OFFICER') {
    const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
    if (!officer || caseData.assigned_officer_id !== officer.officer_id) {
      return res.status(403).send('Forbidden');
    }
  }

  const evidence = db.prepare(`SELECT e.*, l.specialty as lab_specialty, l.address as lab_address FROM evidence e LEFT JOIN labs l ON l.lab_id = e.lab_id WHERE e.case_id = ? ORDER BY e.created_at DESC`).all(req.params.id);
  const suspects = db.prepare('SELECT * FROM suspects WHERE case_id = ? ORDER BY created_at DESC').all(req.params.id);
  const firearms = db.prepare(`SELECT f.*, o.name as officer_name, o.designation as officer_designation FROM firearms f LEFT JOIN officers o ON o.officer_id = f.seizing_officer_id WHERE f.case_id = ? ORDER BY f.created_at DESC`).all(req.params.id);
  const results = db.prepare('SELECT * FROM forensic_results WHERE case_id = ?').get(req.params.id);
  const history = db.prepare(`SELECT csh.*, u.full_name as changed_by_name FROM case_status_history csh LEFT JOIN users u ON u.user_id = csh.changed_by WHERE csh.case_id = ? ORDER BY csh.changed_at DESC`).all(req.params.id);

  audit(req.session.uid, 'VIEW', 'CASE_REPORT', Number(req.params.id), null, { action: 'print_report' }, req.ip);

  // Render report directly without outer app layout wrapper
  const originalRender = Object.getPrototypeOf(res).render.bind(res);
  const opts = {
    ...res.locals,
    c: caseData,
    evidence,
    suspects,
    firearms,
    results: results ? [results] : [],
    history,
    printedBy: req.session.username || 'Authorized Official',
    printedAt: new Date().toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'medium' })
  };
  originalRender('cases/report', opts);
});

router.get('/:id/evidence/:evidenceId/qr', requirePermission('view_cases'), async (req, res, next) => {
  const caseId = Number(req.params.id);
  const evidenceId = Number(req.params.evidenceId);
  if (!Number.isSafeInteger(caseId) || !Number.isSafeInteger(evidenceId)) {
    return res.status(400).send('Invalid case or evidence ID.');
  }
  const caseData = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!caseData) return res.status(404).send('Case not found.');
  if (!canAccessCase(req, caseData)) return res.status(403).send('Forbidden');
  const evidence = db.prepare('SELECT * FROM evidence WHERE evidence_id = ? AND case_id = ?').get(evidenceId, caseId);
  if (!evidence) return res.status(404).send('Evidence not found.');
  try {
    const imagePath = await ensureEvidenceQrImage(evidenceId);
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'private, no-store');
    return res.sendFile(imagePath);
  } catch (error) {
    return next(error);
  }
});

router.get('/:id/export-packet', requirePermission('can_export_packets'), async (req, res) => {
  res.setHeader('Cache-Control', 'private, no-store');
  const caseId = Number(req.params.id);
  if (!Number.isSafeInteger(caseId) || caseId <= 0) return res.status(400).send('Invalid case ID.');
  const report = loadReportData(caseId);
  if (!report) return res.status(404).send('Case not found.');
  if (!canAccessCase(req, report.c)) return res.status(403).send('Forbidden');
  if (!verifyAuditChain()) {
    return res.status(409).send('The audit hash chain failed verification. The court packet was not generated.');
  }

  try {
    let html = await renderReportHtml(req, report);
    const entries = [];
    const mimeTypes = {
      '.jpg': 'image/jpeg',
      '.jpeg': 'image/jpeg',
      '.png': 'image/png',
      '.gif': 'image/gif',
      '.bmp': 'image/bmp',
      '.webp': 'image/webp'
    };

    for (const item of report.evidence) {
      for (const [relativePath, expectedHash] of [
        [item.photo_path, item.photo_sha256],
        [item.fingerprint_path, item.fingerprint_sha256]
      ]) {
        if (!relativePath) continue;
        if (!expectedHash) {
          const error = new Error(`Evidence item #${item.evidence_id} has no registered SHA-256 digest.`);
          error.status = 409;
          throw error;
        }
        const entry = evidenceFileEntry(relativePath, expectedHash, item.evidence_id);
        entries.push(entry);
        const extension = path.extname(relativePath).toLowerCase();
        const dataUrl = `data:${mimeTypes[extension] || 'application/octet-stream'};base64,${entry.data.toString('base64')}`;
        html = html.replaceAll(`src="/evidence-file/${relativePath}"`, `src="${dataUrl}"`);
      }
    }

    const standaloneHtml = html.replace(/<link\b[^>]*href=["']https?:\/\/[^"']*["'][^>]*>/gi, '');
    const pdf = await renderHtmlToPdf(standaloneHtml);
    entries.unshift(
      { name: 'court-dossier.pdf', data: pdf },
      { name: 'court-dossier.html', data: Buffer.from(standaloneHtml, 'utf8') }
    );

    const evidenceIds = report.evidence.map((item) => item.evidence_id);
    const evidenceClause = evidenceIds.length ? ` OR (entity_type = 'EVIDENCE' AND entity_id IN (${evidenceIds.map(() => '?').join(',')}))` : '';
    const auditRows = db.prepare(`
      SELECT al.audit_id, al.created_at, al.user_id, u.full_name AS actor,
             al.action, al.entity_type, al.entity_id, al.old_values, al.new_values,
             al.ip_address, al.previous_hash, al.entry_hash
      FROM audit_logs al
      LEFT JOIN users u ON u.user_id = al.user_id
      WHERE (al.entity_type = 'CASE' AND al.entity_id = ?)
         OR (al.entity_type = 'EVIDENCE' AND al.entity_id = ?)${evidenceClause}
         OR (al.entity_type = 'EVIDENCE_HANDOFF' AND al.entity_id IN (
           SELECT id FROM handoff_tokens WHERE case_id = ?
         ))
      ORDER BY al.audit_id
    `).all(caseId, caseId, ...evidenceIds, caseId);
    const auditText = [
      `FEMIS AUDIT TRAIL — ${report.c.case_no}`,
      `Case ID: ${caseId}`,
      `Exported: ${new Date().toISOString()}`,
      'The following rows reproduce the application audit log in audit ID order.',
      '',
      ...auditRows.map((row) => [
        `#${row.audit_id} | ${row.created_at} | ${row.actor || 'System'} (user ${row.user_id ?? 'unknown'})`,
        `${row.action} ${row.entity_type} ${row.entity_id ?? ''} | IP ${row.ip_address || 'not recorded'}`,
        `Before: ${row.old_values || '—'}`,
        `After: ${row.new_values || '—'}`,
        `Previous SHA-256: ${row.previous_hash || 'MISSING'}`,
        `Entry SHA-256: ${row.entry_hash || 'MISSING'}`
      ].join('\n'))
    ].join('\n\n');
    entries.push({ name: 'chain-of-custody-audit.txt', data: Buffer.from(auditText, 'utf8') });

    const manifest = {
      case_no: report.c.case_no,
      generated_at: new Date().toISOString(),
      hash_algorithm: 'SHA-256',
      evidence_integrity_verified: true,
      audit_chain_hashes_included: true,
      audit_chain_verified: true,
      files: entries.map((entry) => ({
        path: entry.name,
        sha256: sha256(Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8'))
      }))
    };
    entries.push({ name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8') });

    const packet = createZip(entries);
    audit(req.session.uid, 'VIEW', 'CASE_EXPORT', caseId, null, { files: entries.length }, req.ip);
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${report.c.case_no.replace(/[^a-zA-Z0-9_-]/g, '_')}-court-packet.zip"`);
    res.setHeader('Content-Length', packet.length);
    return res.send(packet);
  } catch (error) {
    console.error('Court packet generation failed:', error);
    return res.status(error.status || 500).send(error.status ? error.message : 'Court packet generation failed.');
  }
});

// ─── Create Case (Intake Wizard) ─────────────────────────────────────────────
router.post('/new/create', requirePermission('create_cases'), upload.fields([
  { name: 'photo', maxCount: 1 },
  { name: 'fingerprint', maxCount: 1 }
]), csrfProtection, validateImageUploads, async (req, res) => {
  const { title, description, lab_id, assigned_officer_id,
    evidence_type, evidence_description,
    suspect_name, suspect_age, suspect_gender, suspect_address } = req.body;
  const latitude = parseCoordinate(req.body.latitude, -90, 90);
  const longitude = parseCoordinate(req.body.longitude, -180, 180);
  const evidenceLatitude = parseCoordinate(req.body.evidence_latitude, -90, 90);
  const evidenceLongitude = parseCoordinate(req.body.evidence_longitude, -180, 180);
  if ([latitude, longitude, evidenceLatitude, evidenceLongitude].includes(undefined) ||
      ((latitude === null) !== (longitude === null)) ||
      ((evidenceLatitude === null) !== (evidenceLongitude === null))) {
    await removeUploadedFiles(req);
    return res.redirect('/cases/new/create?error=' + encodeURIComponent('Enter valid latitude and longitude pairs.'));
  }
  if (!evidence_type && req.files && Object.values(req.files).some((files) => files.length > 0)) {
    await removeUploadedFiles(req);
    return res.status(400).send('Select an evidence type before uploading evidence files.');
  }

  // Generate case number
  const count = db.prepare('SELECT COUNT(*) as c FROM cases').get().c;
  const caseNo = 'FD-' + new Date().getFullYear() + '-' + String(count + 1).padStart(3, '0');

  let officerIdToAssign = assigned_officer_id ? parseInt(assigned_officer_id) : null;
  if (req.session.role === 'OFFICER') {
    let officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
    if (!officer) {
      const ins = db.prepare('INSERT INTO officers (name, designation, user_id) VALUES (?, ?, ?)')
        .run(req.session.username || 'Officer', 'INSPECTOR', req.session.uid);
      officerIdToAssign = Number(ins.lastInsertRowid);
    } else {
      officerIdToAssign = officer.officer_id;
    }
  }

  let createdEvidenceId = null;
  const insertCase = db.transaction(() => {
    // 1. Insert case
    const caseInfo = db.prepare(
      "INSERT INTO cases (case_no, opened_on, status, address, description, latitude, longitude, assigned_officer_id, created_by) VALUES (?, date('now'), ?, ?, ?, ?, ?, ?, ?)"
    ).run(caseNo, 'OPENED', title || 'N/A', description || '', latitude, longitude, officerIdToAssign, req.session.uid);
    const caseId = Number(caseInfo.lastInsertRowid);

    // Status history
    db.prepare('INSERT INTO case_status_history (case_id, from_status, to_status, changed_by) VALUES (?, NULL, ?, ?)')
      .run(caseId, 'OPENED', req.session.uid);

    // 2. Evidence (optional)
    if (evidence_type) {
      let photoPath = null, photoHash = null, fpPath = null, fpHash = null;
      if (req.files?.photo?.[0]) {
        const f = req.files.photo[0];
        photoPath = path.relative(evidenceDir, f.path).replace(/\\/g, '/');
        photoHash = fileSha256(f.path);
      }
      if (req.files?.fingerprint?.[0]) {
        const f = req.files.fingerprint[0];
        fpPath = path.relative(evidenceDir, f.path).replace(/\\/g, '/');
        fpHash = fileSha256(f.path);
      }
      const evidenceInfo = db.prepare(
        `INSERT INTO evidence (case_id, lab_id, photo_path, photo_sha256, fingerprint_path, fingerprint_sha256, description, latitude, longitude, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(caseId, lab_id || null, photoPath, photoHash, fpPath, fpHash, evidence_description || evidence_type, evidenceLatitude, evidenceLongitude, req.session.uid);
      createdEvidenceId = Number(evidenceInfo.lastInsertRowid);
    }

    // 3. Forensic results placeholder
    db.prepare(
      'INSERT INTO forensic_results (case_id) VALUES (?)'
    ).run(caseId);

    // 4. Suspect (optional)
    if (suspect_name) {
      db.prepare(
        'INSERT INTO suspects (case_id, name, address, age, gender, created_by) VALUES (?, ?, ?, ?, ?, ?)'
      ).run(caseId, suspect_name, suspect_address || null, suspect_age || null, suspect_gender || 'UNKNOWN', req.session.uid);
    }

    audit(req.session.uid, 'CREATE', 'CASE', caseId, null, { case_no: caseNo, title }, req.ip);
    return caseId;
  });

  try {
    const caseId = insertCase();
    if (createdEvidenceId !== null) {
      try {
        await ensureEvidenceQrImage(createdEvidenceId);
      } catch (error) {
        console.error('Evidence QR label generation failed after case creation:', error);
        return res.status(500).send('The case and evidence were saved, but the QR label could not be generated. Contact an administrator before retrying.');
      }
    }
    res.redirect(`/cases/${caseId}?success=Case+created+successfully`);
  } catch (e) {
    await removeUploadedFiles(req);
    console.error('Case creation error:', e);
    res.redirect('/cases/new/create?error=' + encodeURIComponent(e.message));
  }
});

// ─── Update Case Status ──────────────────────────────────────────────────────
router.post('/:id/status', requirePermission('update_case_status'), csrfProtection, (req, res) => {
  const caseId = parseInt(req.params.id);
  const old = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!old) return res.status(404).send('Case not found');
  if (!canAccessCase(req, old)) return res.status(403).send('Forbidden');

  const { status, reason } = req.body;

  const updateCase = db.transaction(() => {
    db.prepare("UPDATE cases SET status = ?, updated_at = datetime('now') WHERE case_id = ?")
      .run(status, caseId);

    db.prepare('INSERT INTO case_status_history (case_id, from_status, to_status, changed_by) VALUES (?, ?, ?, ?)')
      .run(caseId, old.status, status, req.session.uid);

    audit(req.session.uid, 'UPDATE', 'CASE', caseId,
      { status: old.status },
      { status, reason: reason || '' }, req.ip);
  });

  try {
    updateCase();
    publishCaseUpdate(req, caseId, 'status', 'CASE', caseId);
    res.redirect(`/cases/${caseId}?success=Status+updated+to+${status}`);
  } catch (e) {
    res.redirect(`/cases/${caseId}?error=` + encodeURIComponent(e.message));
  }
});

// ─── Add Evidence ─────────────────────────────────────────────────────────────
router.post('/:id/evidence', requirePermission('can_add_evidence'), upload.fields([
  { name: 'photo', maxCount: 1 },
  { name: 'fingerprint', maxCount: 1 }
]), csrfProtection, validateImageUploads, async (req, res, next) => {
  const caseId = parseInt(req.params.id);
  const caseData = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!canAccessCase(req, caseData)) {
    await removeUploadedFiles(req);
    return res.status(caseData ? 403 : 404).send(caseData ? 'Forbidden' : 'Case not found.');
  }

  const { type, description, lab_id, processing_method } = req.body;
  const latitude = parseCoordinate(req.body.latitude, -90, 90);
  const longitude = parseCoordinate(req.body.longitude, -180, 180);
  if (latitude === undefined || longitude === undefined || ((latitude === null) !== (longitude === null))) {
    await removeUploadedFiles(req);
    return res.redirect(`/cases/${caseId}?error=` + encodeURIComponent('Enter a valid latitude and longitude pair.'));
  }

  let photoPath = null, photoHash = null, fpPath = null, fpHash = null;
  if (req.files?.photo?.[0]) {
    const f = req.files.photo[0];
    photoPath = path.relative(evidenceDir, f.path).replace(/\\/g, '/');
    photoHash = fileSha256(f.path);
  }
  if (req.files?.fingerprint?.[0]) {
    const f = req.files.fingerprint[0];
    fpPath = path.relative(evidenceDir, f.path).replace(/\\/g, '/');
    fpHash = fileSha256(f.path);
  }

  const validMethods = ['RESTORATION', 'DIFFUSION', 'IMAGE_SEGMENTATION', 'PROJECTION_TOMOGRAPHY', 'FILTERATION'];
  const method = validMethods.includes(processing_method) ? processing_method : null;

  let evidenceInfo;
  try {
    evidenceInfo = db.prepare(
      'INSERT INTO evidence (case_id, lab_id, processing_method, photo_path, photo_sha256, fingerprint_path, fingerprint_sha256, description, latitude, longitude, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)'
    ).run(caseId, lab_id ? parseInt(lab_id) : null, method, photoPath, photoHash, fpPath, fpHash, description || type || '', latitude, longitude, req.session.uid);
  } catch (error) {
    await removeUploadedFiles(req);
    return next(error);
  }

  const evidenceId = Number(evidenceInfo.lastInsertRowid);
  audit(req.session.uid, 'CREATE', 'EVIDENCE', caseId, null, {
    evidence_id: evidenceId, type, description, processing_method: method
  }, req.ip);
  try {
    await ensureEvidenceQrImage(evidenceId);
  } catch (error) {
    console.error('Evidence QR label generation failed after evidence creation:', error);
    return res.status(500).send('The evidence was saved, but its QR label could not be generated. Contact an administrator before retrying.');
  }
  publishCaseUpdate(req, caseId, 'evidence', 'EVIDENCE', caseId);
  res.redirect(`/cases/${caseId}?success=Evidence+added`);
});

router.post('/:id/evidence/:evidenceId/delete', requirePermission('can_delete_evidence'), csrfProtection, (req, res) => {
  const caseId = Number(req.params.id);
  const evidenceId = Number(req.params.evidenceId);
  if (!Number.isSafeInteger(caseId) || !Number.isSafeInteger(evidenceId)) {
    return res.status(400).send('Invalid case or evidence ID.');
  }
  const caseData = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!canAccessCase(req, caseData)) return res.status(caseData ? 403 : 404).send(caseData ? 'Forbidden' : 'Case not found.');
  const evidence = db.prepare('SELECT * FROM evidence WHERE evidence_id = ? AND case_id = ?').get(evidenceId, caseId);
  if (!evidence) return res.status(404).send('Evidence not found.');

  const evidenceRoot = fs.realpathSync(evidenceDir);
  const movedFiles = [];
  try {
    const paths = [...new Set([
      evidence.photo_path,
      evidence.fingerprint_path,
      evidence.qr_path
    ].filter(Boolean))];
    for (const relativePath of paths) {
      const absolutePath = path.resolve(evidenceDir, relativePath);
      const relative = path.relative(evidenceDir, absolutePath);
      if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
        throw new Error('An evidence file path is outside the evidence store.');
      }
      if (!fs.existsSync(absolutePath)) continue;
      const realPath = fs.realpathSync(absolutePath);
      const realRelative = path.relative(evidenceRoot, realPath);
      if (realRelative === '..' || realRelative.startsWith('..' + path.sep) ||
          path.isAbsolute(realRelative) || !fs.statSync(realPath).isFile()) {
        throw new Error('An evidence file is outside the evidence store or is not a regular file.');
      }
      const quarantinePath = path.join(
        path.dirname(realPath),
        `.femis-delete-${crypto.randomBytes(16).toString('hex')}`
      );
      fs.renameSync(realPath, quarantinePath);
      movedFiles.push({ originalPath: realPath, quarantinePath });
    }

    const removeEvidence = db.transaction(() => {
      db.prepare('DELETE FROM evidence WHERE evidence_id = ? AND case_id = ?').run(evidenceId, caseId);
      audit(req.session.uid, 'DELETE', 'EVIDENCE', caseId, {
        evidence_id: evidenceId,
        description: evidence.description,
        photo_sha256: evidence.photo_sha256,
        fingerprint_sha256: evidence.fingerprint_sha256
      }, null, req.ip);
    });
    removeEvidence();
  } catch (error) {
    for (const file of movedFiles.reverse()) {
      try {
        fs.renameSync(file.quarantinePath, file.originalPath);
      } catch (restoreError) {
        console.error('Evidence file rollback failed:', restoreError);
      }
    }
    console.error('Evidence deletion failed:', error);
    return res.status(500).send('Evidence was not deleted. Verify storage permissions and try again.');
  }

  const cleanupErrors = [];
  for (const file of movedFiles) {
    try {
      fs.unlinkSync(file.quarantinePath);
    } catch (error) {
      cleanupErrors.push(error);
    }
  }
  if (cleanupErrors.length) {
    cleanupErrors.forEach((error) => console.error('Quarantined evidence cleanup failed:', error));
    return res.status(500).send('The evidence record was deleted, but one or more quarantined files could not be removed. Contact an administrator.');
  }
  return res.redirect(`/cases/${caseId}?success=Evidence+deleted`);
});

// ─── Add Suspect ──────────────────────────────────────────────────────────────
router.post('/:id/suspect', requirePermission('can_modify_suspects'), upload.single('fingerprint'), csrfProtection, validateImageUploads, async (req, res, next) => {
  const caseId = parseInt(req.params.id);
  const caseData = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!canAccessCase(req, caseData)) {
    await removeUploadedFiles(req);
    return res.status(caseData ? 403 : 404).send(caseData ? 'Forbidden' : 'Case not found.');
  }

  const { name, age, gender, phone, address } = req.body;
  try {
    const fpPath = req.file ? path.relative(evidenceDir, req.file.path).replace(/\\/g, '/') : null;
    const fpHash = req.file ? fileSha256(req.file.path) : null;
    const addSuspect = db.transaction(() => {
      db.prepare(
        'INSERT INTO suspects (case_id, name, address, age, gender, fingerprint_path, fingerprint_sha256, created_by) VALUES (?,?,?,?,?,?,?,?)'
      ).run(caseId, name, address || null, age ? parseInt(age) : null, gender || 'UNKNOWN', fpPath, fpHash, req.session.uid);

      audit(req.session.uid, 'CREATE', 'SUSPECT', caseId, null, { name, has_fingerprint: !!fpPath }, req.ip);
    });
    addSuspect();
  } catch (error) {
    await removeUploadedFiles(req);
    return next(error);
  }
  res.redirect(`/cases/${caseId}?success=Suspect+added`);
});

// ─── Add Firearm ──────────────────────────────────────────────────────────────
router.post('/:id/firearm', requirePermission('manage_firearms'), csrfProtection, (req, res) => {
  const caseId = parseInt(req.params.id);
  const caseData = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!canAccessCase(req, caseData)) return res.status(caseData ? 403 : 404).send(caseData ? 'Forbidden' : 'Case not found.');

  const { make, model, caliber, serial_number, seizing_officer_id, notes } = req.body;
  const makeModel = [make, model, caliber ? `(${caliber})` : ''].filter(Boolean).join(' ');

  db.prepare(
    'INSERT INTO firearms (case_id, seizing_officer_id, make_model, location_found, serial_number) VALUES (?,?,?,?,?)'
  ).run(caseId, seizing_officer_id ? parseInt(seizing_officer_id) : null, makeModel, notes || null, serial_number || '');

  audit(req.session.uid, 'CREATE', 'FIREARM', caseId, null, { make_model: makeModel }, req.ip);
  res.redirect(`/cases/${caseId}?success=Firearm+added`);
});

// ─── Add / Update Forensic Result ─────────────────────────────────────────────
router.post('/:id/result', requirePermission('update_forensic_results'), csrfProtection, (req, res) => {
  const caseId = parseInt(req.params.id);
  const caseData = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!canAccessCase(req, caseData)) return res.status(caseData ? 403 : 404).send(caseData ? 'Forbidden' : 'Case not found.');

  const { dna_result, drug_test_result, ballistics_result, firearms_result, blood_group } = req.body;

  const validStatuses = ['MATCH_FOUND', 'MATCH_NOT_FOUND', 'PENDING'];
  const validBlood = ['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'];

  const dna = validStatuses.includes(dna_result) ? dna_result : 'PENDING';
  const drug = validStatuses.includes(drug_test_result) ? drug_test_result : 'PENDING';
  const ballistics = validStatuses.includes(ballistics_result) ? ballistics_result : 'PENDING';
  const firearms = validStatuses.includes(firearms_result) ? firearms_result : 'PENDING';
  const blood = validBlood.includes(blood_group) ? blood_group : null;

  const existing = db.prepare('SELECT result_id FROM forensic_results WHERE case_id = ?').get(caseId);
  if (existing) {
    db.prepare(`
      UPDATE forensic_results 
      SET dna_result = ?, drug_test_result = ?, ballistics_result = ?, firearms_result = ?, blood_group = ? 
      WHERE case_id = ?
    `).run(dna, drug, ballistics, firearms, blood, caseId);
  } else {
    db.prepare(`
      INSERT INTO forensic_results (case_id, dna_result, drug_test_result, ballistics_result, firearms_result, blood_group)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(caseId, dna, drug, ballistics, firearms, blood);
  }

  audit(req.session.uid, 'UPDATE', 'FORENSIC_RESULTS', caseId, null, { dna, drug, ballistics, firearms, blood }, req.ip);
  res.redirect(`/cases/${caseId}?success=Forensic+results+saved`);
});

router.post('/:id/evidence/:evidenceId/handover', requirePermission('handover_evidence'), csrfProtection, (req, res) => {
  const caseId = Number(req.params.id);
  const evidenceId = Number(req.params.evidenceId);
  if (!Number.isSafeInteger(caseId) || !Number.isSafeInteger(evidenceId)) return res.status(400).send('Invalid case or evidence ID.');
  const caseData = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
  if (!canAccessCase(req, caseData)) return res.status(caseData ? 403 : 404).send(caseData ? 'Forbidden' : 'Case not found.');
  const evidence = db.prepare('SELECT * FROM evidence WHERE evidence_id = ? AND case_id = ?').get(evidenceId, caseId);
  if (!evidence) return res.status(404).send('Evidence not found for this case.');
  if (!process.env.HANDOFF_SECRET && !process.env.SESSION_SECRET) {
    return res.status(503).send('Configure HANDOFF_SECRET before initiating QR handoffs.');
  }

  const rawToken = crypto.randomBytes(32).toString('hex');
  const signedToken = createEncryptedHandoffToken(rawToken);
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  const now = new Date().toISOString();
  const createHandoff = db.transaction(() => {
    db.prepare(`
      UPDATE handoff_tokens SET expires_at = ?
      WHERE evidence_id = ? AND verified_at IS NULL AND expires_at > ?
    `).run(now, evidenceId, now);
    const inserted = db.prepare(`
      INSERT INTO handoff_tokens (token_hash, case_id, evidence_id, initiated_by, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(tokenHash, caseId, evidenceId, req.session.uid, expiresAt);
    audit(req.session.uid, 'CREATE', 'EVIDENCE_HANDOFF', Number(inserted.lastInsertRowid), null, {
      evidence_id: evidenceId, case_id: caseId, expires_at: expiresAt, source: 'case_detail'
    }, req.ip);
  });
  createHandoff();
  res.setHeader('Cache-Control', 'private, no-store');
  res.render('cases/handover', {
    mode: 'issue',
    token: signedToken,
    expiresAt,
    evidence,
    c: caseData,
    activePage: 'cases'
  });
});

router.get('/handover/scan', requireAnyPermission('handover_evidence', 'verify_handover'), (req, res) => {
  res.render('cases/handover', {
    mode: 'scan',
    canInitiateHandover: hasPermission(req.session.uid, 'handover_evidence'),
    canVerifyHandover: hasPermission(req.session.uid, 'verify_handover'),
    activePage: 'handover'
  });
});

router.post('/handover/scan-evidence', requirePermission('handover_evidence'), csrfProtection, (req, res) => {
  const qrText = typeof req.body.qr === 'string' ? req.body.qr : '';
  if (qrText.length > 2048) return res.status(400).json({ error: 'Invalid evidence QR code.' });
  let payload;
  try {
    payload = JSON.parse(qrText);
  } catch {
    return res.status(400).json({ error: 'This QR code is not a FEMIS evidence label.' });
  }
  const evidenceId = Number(payload.evidence_id);
  if (payload.version !== 1 || !Number.isSafeInteger(evidenceId) ||
      !/^[a-f0-9]{64}$/i.test(payload.digest || '') ||
      !/^[a-f0-9]{64}$/i.test(payload.signature || '')) {
    return res.status(400).json({ error: 'Invalid evidence QR code.' });
  }
  const message = `FEMIS-EVIDENCE-V1|${evidenceId}|${payload.digest}`;
  const expectedSignature = crypto.createHmac('sha256', handoffSecret).update(message).digest();
  const receivedSignature = Buffer.from(payload.signature, 'hex');
  if (receivedSignature.length !== expectedSignature.length ||
      !crypto.timingSafeEqual(receivedSignature, expectedSignature)) {
    return res.status(400).json({ error: 'Evidence QR signature is invalid.' });
  }
  const evidence = db.prepare(`
    SELECT e.*, c.case_no, c.assigned_officer_id
    FROM evidence e JOIN cases c ON c.case_id = e.case_id
    WHERE e.evidence_id = ?
  `).get(evidenceId);
  if (!evidence || evidenceDigest(evidence) !== payload.digest) {
    return res.status(409).json({ error: 'Evidence record or digital hash does not match this QR label.' });
  }
  if (!canAccessCase(req, evidence)) return res.status(403).json({ error: 'Not authorized to access this case.' });
  try {
    for (const [relativePath, expectedHash] of [
      [evidence.photo_path, evidence.photo_sha256],
      [evidence.fingerprint_path, evidence.fingerprint_sha256]
    ]) {
      if (!relativePath) continue;
      if (!expectedHash) throw new Error('An evidence file has no registered SHA-256 digest.');
      evidenceFileEntry(relativePath, expectedHash, evidenceId);
    }
  } catch (error) {
    return res.status(409).json({ error: error.message });
  }

  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const signedToken = createEncryptedHandoffToken(rawToken);
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  const now = new Date().toISOString();
  const createHandoff = db.transaction(() => {
    db.prepare(`
      UPDATE handoff_tokens SET expires_at = ?
      WHERE evidence_id = ? AND verified_at IS NULL AND expires_at > ?
    `).run(now, evidenceId, now);
    const result = db.prepare(`
      INSERT INTO handoff_tokens (token_hash, case_id, evidence_id, initiated_by, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(tokenHash, evidence.case_id, evidenceId, req.session.uid, expiresAt);
    audit(req.session.uid, 'CREATE', 'EVIDENCE_HANDOFF', Number(result.lastInsertRowid), null, {
      evidence_id: evidenceId, case_id: evidence.case_id, expires_at: expiresAt, source: 'evidence_qr'
    }, req.ip);
  });
  createHandoff();
  res.setHeader('Cache-Control', 'private, no-store');
  return res.json({
    success: true,
    handoff_qr: signedToken,
    case_no: evidence.case_no,
    evidence_id: evidenceId,
    expires_at: expiresAt
  });
});

router.post('/handover/verify', requirePermission('verify_handover'), csrfProtection, (req, res) => {
  res.setHeader('Cache-Control', 'private, no-store');
  const signedToken = typeof req.body.token === 'string' ? req.body.token : '';
  if (signedToken.length > 512) return res.status(400).json({ error: 'Invalid or expired handoff token.' });
  const rawToken = decryptHandoffToken(signedToken);
  if (!rawToken) {
    return res.status(400).json({ error: 'Invalid or expired handoff token.' });
  }

  const latitude = parseCoordinate(req.body.latitude, -90, 90);
  const longitude = parseCoordinate(req.body.longitude, -180, 180);
  if (latitude === undefined || longitude === undefined || latitude === null || longitude === null) {
    return res.status(400).json({ error: 'A valid GPS location is required to record the transfer.' });
  }
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const now = new Date().toISOString();
  const handoff = db.prepare(`
    SELECT h.id, h.case_id, h.evidence_id, h.initiated_by, h.expires_at, e.description, c.case_no
    FROM handoff_tokens h
    JOIN evidence e ON e.evidence_id = h.evidence_id
    JOIN cases c ON c.case_id = h.case_id
    WHERE h.token_hash = ? AND h.verified_at IS NULL
  `).get(tokenHash);
  if (!handoff || new Date(handoff.expires_at).getTime() <= Date.now()) {
    return res.status(410).json({ error: 'This handoff token is invalid, expired, or already used.' });
  }

  try {
    const completeHandoff = db.transaction(() => {
      const claimed = db.prepare(`
        UPDATE handoff_tokens
        SET verified_at = ?, latitude = ?, longitude = ?
        WHERE id = ? AND verified_at IS NULL AND expires_at > ?
      `).run(now, latitude, longitude, handoff.id, now);
      if (claimed.changes !== 1) return false;
      db.prepare(`
        INSERT INTO audit_logs (user_id, action, entity_type, entity_id, old_values, new_values, ip_address)
        VALUES (?, 'UPDATE', 'EVIDENCE_HANDOFF', ?, ?, ?, ?)
      `).run(
        req.session.uid,
        handoff.id,
        JSON.stringify({ status: 'PENDING', evidence_id: handoff.evidence_id }),
        JSON.stringify({
          status: 'TRANSFERRED',
          case_id: handoff.case_id,
          evidence_id: handoff.evidence_id,
          case_no: handoff.case_no,
          from_user_id: handoff.initiated_by,
          to_user_id: req.session.uid,
          latitude,
          longitude,
          transferred_at: now
        }),
        req.ip
      );
      return true;
    });
    if (!completeHandoff()) return res.status(410).json({ error: 'This handoff token is expired or already used.' });
    publishCaseUpdate(req, handoff.case_id, 'handover', 'EVIDENCE_HANDOFF', handoff.id);
    return res.json({
      success: true,
      case_no: handoff.case_no,
      evidence_id: handoff.evidence_id,
      description: handoff.description || '',
      transferred_at: now
    });
  } catch (error) {
    console.error('Evidence handoff verification failed:', error);
    return res.status(500).json({ error: 'Transfer could not be recorded. No handoff was completed.' });
  }
});

module.exports = router;
