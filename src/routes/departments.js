const express = require('express');
const db = require('../database');
const { requirePermission, csrfProtection, audit } = require('../auth');
const router = express.Router();

const SPECIALIZATIONS = [
  'DNA & Biological Evidence Analysis (dna_serology)',
  'Forensic Chemistry & Toxicology (chemistry_toxicology)',
  'Latent Print & Fingerprint Analysis (latent_prints)',
  'Firearms & Toolmark Examination (firearms_ballistics)',
  'Digital & Cyber Forensics (digital_forensics)',
  'Trace Evidence Analysis (trace_evidence)',
  'Questioned Document Examination (document_examination)',
  'Audio, Video & Image Forensics (av_forensics)',
  'Arson & Explosives Analysis (arson_explosives)',
  'General Evidence Intake & Custody (evidence_intake)'
];

const OFFICER_RANKS = [
  {
    category: '1. Executive Police / Investigative Ranks',
    ranks: [
      'Director General of Police (DGP) / Commissioner of Police (CP)',
      'Inspector General (IG) / Deputy Inspector General (DIG)',
      'Superintendent of Police (SP) / Deputy Commissioner of Police (DCP)',
      'Additional Superintendent of Police (Addl. SP) / Additional DCP',
      'Deputy Superintendent of Police (DSP) / Assistant Commissioner of Police (ACP)',
      'Inspector of Police (PI)',
      'Sub-Inspector (SI)',
      'Assistant Sub-Inspector (ASI)',
      'Head Constable (HC) / Constable (PC)'
    ]
  },
  {
    category: '2. Forensic Laboratory Ranks',
    ranks: [
      'Director / Chief Forensic Scientist',
      'Senior Forensic Scientist / Assistant Director',
      'Forensic Analyst / Expert',
      'Junior Scientific Officer (JSO) / Lab Assistant',
      'Lab Technician / Evidence Custodian'
    ]
  },
  {
    category: '3. Judicial / Legal Ranks',
    ranks: [
      'Judge / Magistrate',
      'Public Prosecutor (PP) / Government Pleader',
      'Defense Counsel / Advocate',
      'Court Registrar / Evidence Clerk'
    ]
  }
];

// ─── Departments Overview ─────────────────────────────────────────────────────
router.get('/', requirePermission('manage_departments'), (req, res) => {
  const labs = db.prepare(`
    SELECT l.*, lt.name as tech_name, lt.designation as tech_designation 
    FROM labs l 
    LEFT JOIN lab_technicians lt ON lt.tech_id = l.tech_id 
    ORDER BY l.lab_id
  `).all();

  const technicians = db.prepare(`
    SELECT lt.*, l.lab_id, l.specialty as lab_name 
    FROM lab_technicians lt 
    LEFT JOIN labs l ON l.tech_id = lt.tech_id 
    ORDER BY lt.tech_id
  `).all();

  const officers = db.prepare(`
    SELECT o.*, u.email, u.phone as user_phone 
    FROM officers o 
    LEFT JOIN users u ON u.user_id = o.user_id 
    ORDER BY o.officer_id
  `).all();

  const allTechnicians = db.prepare('SELECT tech_id, name, designation FROM lab_technicians ORDER BY name').all();
  const officerUsers = db.prepare("SELECT user_id, full_name, email FROM users WHERE role = 'OFFICER' AND is_active = 1 ORDER BY full_name").all();

  res.render('departments/index', { 
    labs, 
    technicians, 
    officers, 
    allTechnicians,
    officerUsers,
    specializations: SPECIALIZATIONS,
    officerRanks: OFFICER_RANKS,
    activePage: 'departments' 
  });
});

// ─── Labs: Create ─────────────────────────────────────────────────────────────
router.post('/labs', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const { name, location, tech_id } = req.body;
  try {
    const info = db.prepare('INSERT INTO labs (specialty, address, tech_id) VALUES (?, ?, ?)')
      .run(name || 'General', location || '', tech_id ? parseInt(tech_id) : null);
    audit(req.session.uid, 'CREATE', 'LAB', Number(info.lastInsertRowid), null, { name, location, tech_id }, req.ip);
    res.redirect('/departments?success=Lab+created+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Labs: Edit ───────────────────────────────────────────────────────────────
router.post('/labs/:id/edit', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const labId = parseInt(req.params.id);
  const { name, location, tech_id } = req.body;
  const old = db.prepare('SELECT * FROM labs WHERE lab_id = ?').get(labId);
  if (!old) return res.redirect('/departments?error=Lab+not+found');

  try {
    db.prepare('UPDATE labs SET specialty = ?, address = ?, tech_id = ? WHERE lab_id = ?')
      .run(name || 'General', location || '', tech_id ? parseInt(tech_id) : null, labId);
    audit(req.session.uid, 'UPDATE', 'LAB', labId, old, { specialty: name, address: location, tech_id }, req.ip);
    res.redirect('/departments?success=Lab+updated+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Labs: Delete ─────────────────────────────────────────────────────────────
router.post('/labs/:id/delete', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const labId = parseInt(req.params.id);
  const old = db.prepare('SELECT * FROM labs WHERE lab_id = ?').get(labId);
  if (!old) return res.redirect('/departments?error=Lab+not+found');

  const deleteLab = db.transaction(() => {
    db.prepare('UPDATE evidence SET lab_id = NULL WHERE lab_id = ?').run(labId);
    db.prepare('DELETE FROM labs WHERE lab_id = ?').run(labId);
    audit(req.session.uid, 'DELETE', 'LAB', labId, old, null, req.ip);
  });

  try {
    deleteLab();
    res.redirect('/departments?success=Lab+deleted+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Technicians: Create ──────────────────────────────────────────────────────
router.post('/technicians', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const { name, specialization, lab_id } = req.body;
  try {
    const info = db.prepare('INSERT INTO lab_technicians (name, designation, department) VALUES (?, ?, ?)')
      .run(name, specialization || 'Analyst', 'General');
    const techId = Number(info.lastInsertRowid);

    if (lab_id) {
      db.prepare('UPDATE labs SET tech_id = ? WHERE lab_id = ?').run(techId, parseInt(lab_id));
    }
    audit(req.session.uid, 'CREATE', 'LAB_TECH', techId, null, { name, specialization, lab_id }, req.ip);
    res.redirect('/departments?success=Technician+added+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Technicians: Edit ────────────────────────────────────────────────────────
router.post('/technicians/:id/edit', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const techId = parseInt(req.params.id);
  const { name, specialization, lab_id } = req.body;
  const old = db.prepare('SELECT * FROM lab_technicians WHERE tech_id = ?').get(techId);
  if (!old) return res.redirect('/departments?error=Technician+not+found');

  const updateTech = db.transaction(() => {
    db.prepare('UPDATE lab_technicians SET name = ?, designation = ? WHERE tech_id = ?')
      .run(name, specialization || 'Analyst', techId);

    // Unlink old labs then link new lab if specified
    db.prepare('UPDATE labs SET tech_id = NULL WHERE tech_id = ?').run(techId);
    if (lab_id) {
      db.prepare('UPDATE labs SET tech_id = ? WHERE lab_id = ?').run(techId, parseInt(lab_id));
    }
    audit(req.session.uid, 'UPDATE', 'LAB_TECH', techId, old, { name, specialization, lab_id }, req.ip);
  });

  try {
    updateTech();
    res.redirect('/departments?success=Technician+updated+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Technicians: Delete ──────────────────────────────────────────────────────
router.post('/technicians/:id/delete', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const techId = parseInt(req.params.id);
  const old = db.prepare('SELECT * FROM lab_technicians WHERE tech_id = ?').get(techId);
  if (!old) return res.redirect('/departments?error=Technician+not+found');

  const deleteTech = db.transaction(() => {
    db.prepare('UPDATE labs SET tech_id = NULL WHERE tech_id = ?').run(techId);
    db.prepare('DELETE FROM lab_technicians WHERE tech_id = ?').run(techId);
    audit(req.session.uid, 'DELETE', 'LAB_TECH', techId, old, null, req.ip);
  });

  try {
    deleteTech();
    res.redirect('/departments?success=Technician+deleted+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Officers: Create ─────────────────────────────────────────────────────────
router.post('/officers', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const { name, rank, user_id } = req.body;
  try {
    const info = db.prepare('INSERT INTO officers (name, designation, user_id) VALUES (?, ?, ?)')
      .run(name, rank || 'INSPECTOR', user_id ? parseInt(user_id) : null);
    audit(req.session.uid, 'CREATE', 'OFFICER', Number(info.lastInsertRowid), null, { name, rank, user_id }, req.ip);
    res.redirect('/departments?success=Officer+added+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Officers: Edit ───────────────────────────────────────────────────────────
router.post('/officers/:id/edit', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const officerId = parseInt(req.params.id);
  const { name, rank, user_id } = req.body;
  const old = db.prepare('SELECT * FROM officers WHERE officer_id = ?').get(officerId);
  if (!old) return res.redirect('/departments?error=Officer+not+found');

  try {
    db.prepare('UPDATE officers SET name = ?, designation = ?, user_id = ? WHERE officer_id = ?')
      .run(name, rank || 'INSPECTOR', user_id ? parseInt(user_id) : null, officerId);
    audit(req.session.uid, 'UPDATE', 'OFFICER', officerId, old, { name, rank, user_id }, req.ip);
    res.redirect('/departments?success=Officer+updated+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

// ─── Officers: Delete ─────────────────────────────────────────────────────────
router.post('/officers/:id/delete', requirePermission('manage_departments'), csrfProtection, (req, res) => {
  const officerId = parseInt(req.params.id);
  const old = db.prepare('SELECT * FROM officers WHERE officer_id = ?').get(officerId);
  if (!old) return res.redirect('/departments?error=Officer+not+found');

  const deleteOfficer = db.transaction(() => {
    db.prepare('UPDATE cases SET assigned_officer_id = NULL WHERE assigned_officer_id = ?').run(officerId);
    db.prepare('UPDATE firearms SET seizing_officer_id = NULL WHERE seizing_officer_id = ?').run(officerId);
    db.prepare('DELETE FROM officers WHERE officer_id = ?').run(officerId);
    audit(req.session.uid, 'DELETE', 'OFFICER', officerId, old, null, req.ip);
  });

  try {
    deleteOfficer();
    res.redirect('/departments?success=Officer+deleted+successfully');
  } catch (e) {
    res.redirect('/departments?error=' + encodeURIComponent(e.message));
  }
});

module.exports = router;
