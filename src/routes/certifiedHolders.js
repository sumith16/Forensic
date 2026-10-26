const express = require('express');
const db = require('../database');
const { requirePermission, csrfProtection, audit } = require('../auth');
const router = express.Router();

// Enforce RBAC for all certified holder routes: ADMIN, FORENSIC, OFFICER
const holderAuth = [requirePermission('view_certified_holders')];

// ─── 1. List Certified Holders ────────────────────────────────────────────────
router.get('/', ...holderAuth, (req, res) => {
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(50, Math.max(5, parseInt(req.query.limit, 10) || 10));
  const offset = (page - 1) * limit;

  const q = (req.query.q || '').trim();
  const status = (req.query.status || '').trim().toUpperCase();
  const firearmType = (req.query.type || '').trim();

  const whereClauses = [];
  const params = [];

  // Search filter by license number, serial number, or holder name
  if (q) {
    whereClauses.push('(holder_full_name LIKE ? OR license_number LIKE ? OR serial_number LIKE ? OR firearm_make_model LIKE ?)');
    const searchTerm = `%${q}%`;
    params.push(searchTerm, searchTerm, searchTerm, searchTerm);
  }

  // Status filter
  if (status && ['ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED'].includes(status)) {
    whereClauses.push('status = ?');
    params.push(status);
  }

  // Optional Firearm Type filter
  if (firearmType && ['Handgun', 'Rifle', 'Shotgun', 'Semi-Automatic', 'Revolver'].includes(firearmType)) {
    whereClauses.push('firearm_type = ?');
    params.push(firearmType);
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

  // Get total count for pagination
  const totalRow = db.prepare(`SELECT COUNT(*) as total FROM certified_firearm_holders ${whereSql}`).get(...params);
  const total = totalRow ? totalRow.total : 0;
  const totalPages = Math.max(1, Math.ceil(total / limit));

  // Fetch paginated holders
  const holders = db.prepare(`
    SELECT * FROM certified_firearm_holders 
    ${whereSql} 
    ORDER BY id DESC 
    LIMIT ? OFFSET ?
  `).all(...params, limit, offset);

  // Status telemetry counters for filter tabs
  const counts = {
    ALL: db.prepare('SELECT COUNT(*) as c FROM certified_firearm_holders').get().c,
    ACTIVE: db.prepare("SELECT COUNT(*) as c FROM certified_firearm_holders WHERE status = 'ACTIVE'").get().c,
    SUSPENDED: db.prepare("SELECT COUNT(*) as c FROM certified_firearm_holders WHERE status = 'SUSPENDED'").get().c,
    REVOKED: db.prepare("SELECT COUNT(*) as c FROM certified_firearm_holders WHERE status = 'REVOKED'").get().c,
    EXPIRED: db.prepare("SELECT COUNT(*) as c FROM certified_firearm_holders WHERE status = 'EXPIRED'").get().c,
  };

  res.render('certified-holders/list', {
    holders,
    total,
    page,
    limit,
    totalPages,
    q,
    status,
    firearmType,
    counts,
    activePage: 'certified-holders'
  });
});

// ─── 2. Create Certified Holder Form ──────────────────────────────────────────
router.get('/create', ...holderAuth, (req, res) => {
  res.render('certified-holders/create', {
    activePage: 'certified-holders',
    formData: {},
    errorMessage: null
  });
});

// ─── 3. Register Certified Holder ─────────────────────────────────────────────
router.post('/create', ...holderAuth, csrfProtection, (req, res) => {
  const {
    holder_full_name,
    license_number,
    issuing_authority,
    firearm_type,
    firearm_make_model,
    serial_number,
    caliber,
    issue_date,
    expiry_date,
    status,
    registered_address,
    contact_number,
    notes
  } = req.body;

  // Validate required inputs
  const fullName = (holder_full_name || '').trim();
  const licNum = (license_number || '').trim().toUpperCase();
  const authority = (issuing_authority || '').trim();
  const fType = (firearm_type || '').trim();
  const makeModel = (firearm_make_model || '').trim();
  const serialNum = (serial_number || '').trim().toUpperCase();
  const cal = (caliber || '').trim();
  const issDate = (issue_date || '').trim();
  const expDate = (expiry_date || '').trim();
  const stat = (status || 'ACTIVE').trim().toUpperCase();
  const address = (registered_address || '').trim();
  const contact = (contact_number || '').trim();
  const noteContent = (notes || '').trim();

  if (!fullName || !licNum || !authority || !fType || !makeModel || !serialNum || !cal || !issDate || !expDate || !address || !contact) {
    return res.status(400).render('certified-holders/create', {
      activePage: 'certified-holders',
      formData: req.body,
      errorMessage: 'Please fill in all required fields marked with an asterisk (*).'
    });
  }

  // Validate status constraint
  if (!['ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED'].includes(stat)) {
    return res.status(400).render('certified-holders/create', {
      activePage: 'certified-holders',
      formData: req.body,
      errorMessage: 'Invalid holder license status specified.'
    });
  }

  // Check unique constraints for license_number and serial_number
  const existingLicense = db.prepare('SELECT id, holder_full_name FROM certified_firearm_holders WHERE license_number = ?').get(licNum);
  if (existingLicense) {
    return res.status(409).render('certified-holders/create', {
      activePage: 'certified-holders',
      formData: req.body,
      errorMessage: `License number "${licNum}" is already registered to ${existingLicense.holder_full_name}.`
    });
  }

  const existingSerial = db.prepare('SELECT id, firearm_make_model, holder_full_name FROM certified_firearm_holders WHERE serial_number = ?').get(serialNum);
  if (existingSerial) {
    return res.status(409).render('certified-holders/create', {
      activePage: 'certified-holders',
      formData: req.body,
      errorMessage: `Firearm serial number "${serialNum}" is already recorded for another weapon (${existingSerial.firearm_make_model} registered to ${existingSerial.holder_full_name}).`
    });
  }

  try {
    const insertStmt = db.prepare(`
      INSERT INTO certified_firearm_holders (
        holder_full_name, license_number, issuing_authority, firearm_type,
        firearm_make_model, serial_number, caliber, issue_date, expiry_date,
        status, registered_address, contact_number, notes
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const result = insertStmt.run(
      fullName,
      licNum,
      authority,
      fType,
      makeModel,
      serialNum,
      cal,
      issDate,
      expDate,
      stat,
      address,
      contact,
      noteContent
    );

    const newId = Number(result.lastInsertRowid);

    // Audit logging
    audit(req, 'CREATE_CERTIFIED_HOLDER', newId, null, {
      holder_full_name: fullName,
      license_number: licNum,
      serial_number: serialNum,
      firearm_make_model: makeModel,
      firearm_type: fType,
      status: stat
    });

    res.redirect(`/certified-holders/${newId}?success=Certified+holder+record+created+successfully`);
  } catch (err) {
    console.error('Error inserting certified holder:', err);
    res.status(500).render('certified-holders/create', {
      activePage: 'certified-holders',
      formData: req.body,
      errorMessage: 'Database error while saving certified holder: ' + err.message
    });
  }
});

// ─── 4. View Dossier of Certified Holder ──────────────────────────────────────
router.get('/:id', ...holderAuth, (req, res) => {
  const holderId = parseInt(req.params.id, 10);
  if (isNaN(holderId)) {
    return res.redirect('/certified-holders?error=Invalid+holder+ID');
  }

  const holder = db.prepare('SELECT * FROM certified_firearm_holders WHERE id = ?').get(holderId);
  if (!holder) {
    return res.redirect('/certified-holders?error=Certified+holder+record+not+found');
  }

  // Cross-reference: Check if firearm serial number matches any evidence or confiscated firearms across cases
  const matchingEvidence = db.prepare(`
    SELECT f.*, c.case_no, c.address as case_address, c.status as case_status, c.opened_on, o.name as officer_name
    FROM firearms f
    JOIN cases c ON c.case_id = f.case_id
    LEFT JOIN officers o ON o.officer_id = c.assigned_officer_id
    WHERE f.serial_number = ? OR (f.serial_number != '' AND f.serial_number LIKE ?)
  `).all(holder.serial_number, `%${holder.serial_number}%`);

  // Log audit view event
  audit(req.session.uid, 'VIEW', 'CERTIFIED_HOLDER', holder.id, null, {
    license_number: holder.license_number,
    serial_number: holder.serial_number
  }, req.ip);

  res.render('certified-holders/detail', {
    holder,
    matchingEvidence,
    isPrint: req.query.print === 'true',
    activePage: 'certified-holders'
  });
});

// ─── 5. Update Holder Status ──────────────────────────────────────────────────
router.post('/:id/status', ...holderAuth, csrfProtection, (req, res) => {
  const holderId = parseInt(req.params.id, 10);
  if (isNaN(holderId)) {
    return res.redirect('/certified-holders?error=Invalid+holder+ID');
  }

  const holder = db.prepare('SELECT * FROM certified_firearm_holders WHERE id = ?').get(holderId);
  if (!holder) {
    return res.redirect('/certified-holders?error=Certified+holder+not+found');
  }

  const newStatus = (req.body.status || '').trim().toUpperCase();
  const statusReason = (req.body.status_reason || '').trim();

  if (!['ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED'].includes(newStatus)) {
    return res.redirect(`/certified-holders/${holderId}?error=Invalid+status+selection`);
  }

  // Append audit trail note
  let updatedNotes = holder.notes || '';
  const timestamp = new Date().toISOString().replace('T', ' ').slice(0, 19);
  const userLabel = req.session.username || `User #${req.session.uid}`;
  const statusNoteEntry = `[${timestamp}] Status updated from ${holder.status} to ${newStatus} by ${userLabel}${statusReason ? ': ' + statusReason : '.'}`;

  updatedNotes = updatedNotes ? `${updatedNotes}\n\n${statusNoteEntry}` : statusNoteEntry;

  db.prepare(`
    UPDATE certified_firearm_holders 
    SET status = ?, notes = ?, updated_at = datetime('now') 
    WHERE id = ?
  `).run(newStatus, updatedNotes, holderId);

  // Audit trailing
  audit(req.session.uid, 'UPDATE', 'CERTIFIED_HOLDER', holderId, 
    { status: holder.status }, 
    { status: newStatus, reason: statusReason || null }, 
    req.ip
  );

  res.redirect(`/certified-holders/${holderId}?success=Holder+status+successfully+updated+to+${newStatus}`);
});

module.exports = router;
