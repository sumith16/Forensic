const express = require('express');
const db = require('../database');
const { requirePermission, requireAnyPermission, hasPermission, csrfProtection, audit } = require('../auth');
const { runAnomalyScan } = require('../services/anomalyDetector');
const { verifyAuditChainDetails } = require('../services/anomalyDetector');
const bcrypt = require('bcryptjs');
const router = express.Router();

// ─── Admin Dashboard ──────────────────────────────────────────────────────────
router.get('/', requirePermission('view_admin_dashboard'), (req, res) => {
  const stats = {
    totalCases: db.prepare('SELECT COUNT(*) as c FROM cases').get().c,
    openCases: db.prepare("SELECT COUNT(*) as c FROM cases WHERE status = 'OPENED'").get().c,
    pendingCases: db.prepare("SELECT COUNT(*) as c FROM cases WHERE status = 'PENDING'").get().c,
    closedCases: db.prepare("SELECT COUNT(*) as c FROM cases WHERE status = 'CLOSED'").get().c,
    reopenedCases: db.prepare("SELECT COUNT(*) as c FROM cases WHERE status = 'REOPENED'").get().c,
    totalUsers: db.prepare('SELECT COUNT(*) as c FROM users').get().c,
    totalEvidence: db.prepare('SELECT COUNT(*) as c FROM evidence').get().c,
  };

  const unassigned = db.prepare("SELECT * FROM cases WHERE assigned_officer_id IS NULL AND status != 'CLOSED' ORDER BY opened_on DESC").all();
  const officers = db.prepare('SELECT * FROM officers ORDER BY name').all();
  const recentAudit = db.prepare(`SELECT al.*, u.full_name as username FROM audit_logs al LEFT JOIN users u ON u.user_id = al.user_id ORDER BY al.created_at DESC LIMIT 10`).all();
  const lockerCapacity = Number(db.prepare(
    'SELECT setting_value FROM app_settings WHERE setting_key = ?'
  ).get('evidence_locker_capacity')?.setting_value || 1000);
  const resolutionTrend = db.prepare(`
    WITH RECURSIVE months(month_start, offset) AS (
      SELECT date('now', 'start of month', '-11 months'), 0
      UNION ALL SELECT date(month_start, '+1 month'), offset + 1 FROM months WHERE offset < 11
    ),
    first_closures AS (
      SELECT case_id, MIN(changed_at) AS closed_at
      FROM case_status_history
      WHERE to_status = 'CLOSED'
      GROUP BY case_id
    )
    SELECT strftime('%Y-%m', months.month_start) AS month,
           COALESCE(AVG(julianday(first_closures.closed_at) - julianday(c.opened_on)), 0) AS average_days
    FROM months
    LEFT JOIN first_closures
      ON first_closures.closed_at >= months.month_start
      AND first_closures.closed_at < date(months.month_start, '+1 month')
    LEFT JOIN cases c ON c.case_id = first_closures.case_id
    GROUP BY months.month_start ORDER BY months.month_start
  `).all();
  const evidenceTrend = db.prepare(`
    WITH RECURSIVE months(month_start, offset) AS (
      SELECT date('now', 'start of month', '-11 months'), 0
      UNION ALL SELECT date(month_start, '+1 month'), offset + 1 FROM months WHERE offset < 11
    )
    SELECT strftime('%Y-%m', months.month_start) AS month,
           (SELECT COUNT(*) FROM evidence e
            WHERE date(e.created_at) < date(months.month_start, '+1 month')) AS occupied
    FROM months ORDER BY months.month_start
  `).all();
  const technicianWorkload = db.prepare(`
    SELECT t.name AS technician,
           SUM(CASE WHEN w.status IN ('PENDING','IN_PROGRESS') THEN 1 ELSE 0 END) AS active_items
    FROM lab_technicians t
    LEFT JOIN forensic_work_items w ON w.technician_id = t.tech_id
    GROUP BY t.tech_id, t.name ORDER BY active_items DESC, t.name
  `).all();
  const workloadTechnicians = db.prepare(
    'SELECT tech_id, name FROM lab_technicians ORDER BY name'
  ).all();
  const workloadCases = db.prepare(
    "SELECT case_id, case_no FROM cases WHERE status != 'CLOSED' ORDER BY case_no"
  ).all();
  const activeWorkItems = db.prepare(`
    SELECT w.work_item_id, w.title, w.status, w.assigned_at,
           c.case_id, c.case_no, t.name AS technician
    FROM forensic_work_items w
    JOIN cases c ON c.case_id = w.case_id
    JOIN lab_technicians t ON t.tech_id = w.technician_id
    WHERE w.status != 'COMPLETED'
    ORDER BY CASE w.status WHEN 'IN_PROGRESS' THEN 0 ELSE 1 END, w.assigned_at
    LIMIT 50
  `).all();
  const anomalyCounts = db.prepare(`
    SELECT date(al.created_at) AS day,
           COUNT(*) AS count,
           COALESCE(AVG(a.risk_score), 0) AS average_risk
    FROM anomalies a JOIN audit_logs al ON al.audit_id = a.audit_log_id
    WHERE date(al.created_at) >= date('now', '-27 days')
    GROUP BY date(al.created_at)
  `).all();
  const anomalyByDay = new Map(anomalyCounts.map((row) => [row.day, row]));
  const anomalyHeatmap = Array.from({ length: 28 }, (_, index) => {
    const date = new Date();
    date.setUTCHours(0, 0, 0, 0);
    date.setUTCDate(date.getUTCDate() - (27 - index));
    const day = date.toISOString().slice(0, 10);
    const value = anomalyByDay.get(day);
    return { day, count: value?.count || 0, average_risk: value?.average_risk || 0 };
  });

  res.render('admin/dashboard', {
    stats, unassigned, officers, recentAudit, lockerCapacity,
    workloadTechnicians, workloadCases, activeWorkItems,
    analytics: { resolutionTrend, evidenceTrend, technicianWorkload, anomalyHeatmap },
    activePage: 'dashboard'
  });
});

function permissionOverridesFromBody(body) {
  const overrides = {};
  for (const [permissionKey] of db.permissionDefinitions) {
    const field = `permission_${permissionKey}`;
    if (!Object.prototype.hasOwnProperty.call(body, field)) continue;
    const state = body[field];
    if (!['inherit', 'allow', 'deny'].includes(state)) {
      return { overrides, error: `Invalid access setting for ${permissionKey}.` };
    }
    if (state !== 'inherit') overrides[permissionKey] = state === 'allow' ? 1 : 0;
  }
  return { overrides, error: null };
}

function isValidEmail(email) {
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// ─── Unified Access Control & Users ───────────────────────────────────────────
router.get('/users', requirePermission('manage_users'), (req, res) => {
  res.redirect('/admin/users-and-roles');
});

router.get('/roles', requirePermission('manage_roles'), (req, res) => {
  res.redirect('/admin/users-and-roles#roles');
});

router.get('/users-and-roles', requireAnyPermission('manage_users', 'manage_roles'), (req, res) => {
  const users = db.prepare(`
    SELECT u.user_id, u.full_name, u.email, u.role,
           COALESCE(u.role_id, (SELECT legacy.role_id FROM roles legacy WHERE legacy.name = u.role)) AS role_id,
           u.phone, u.city,
           u.is_active, u.created_at, r.name AS role_name, r.base_role
    FROM users u LEFT JOIN roles r ON r.role_id = COALESCE(
      u.role_id,
      (SELECT legacy.role_id FROM roles legacy WHERE legacy.name = u.role)
    )
    ORDER BY u.user_id
  `).all();
  const roles = db.prepare(`
    SELECT r.role_id, r.name, r.base_role, r.is_system, COUNT(DISTINCT u.user_id) AS user_count
    FROM roles r LEFT JOIN users u ON COALESCE(
      u.role_id,
      (SELECT legacy.role_id FROM roles legacy WHERE legacy.name = u.role)
    ) = r.role_id
    GROUP BY r.role_id ORDER BY r.is_system DESC, r.name
  `).all();
  const permissions = db.prepare('SELECT permission_key, description FROM permissions ORDER BY permission_key').all();
  const assignments = db.prepare('SELECT role_id, permission_key FROM role_permissions JOIN permissions USING (permission_id)').all();
  const userOverrides = db.prepare(`
    SELECT up.user_id, p.permission_key, up.allowed
    FROM user_permissions up JOIN permissions p ON p.permission_id = up.permission_id
  `).all();
  const rolesByPermission = {};
  for (const assignment of assignments) {
    (rolesByPermission[assignment.role_id] ||= []).push(assignment.permission_key);
  }
  const overridesByUser = {};
  for (const override of userOverrides) {
    (overridesByUser[override.user_id] ||= {})[override.permission_key] = override.allowed;
  }
  const requestedUserId = Number(req.query.user);
  const selectedUserId = users.some((user) => user.user_id === requestedUserId)
    ? requestedUserId
    : (users[0]?.user_id || null);
  const canManageUsers = hasPermission(req.session.uid, 'manage_users');
  const canManageRoles = hasPermission(req.session.uid, 'manage_roles');
  res.render('admin/access-control', {
    users,
    roles,
    permissions,
    rolesByPermission,
    overridesByUser: canManageRoles ? overridesByUser : {},
    selectedUserId,
    canManageUsers,
    canManageRoles,
    activePage: 'access-control'
  });
});

router.post('/users', requirePermission('manage_users'), csrfProtection, (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim() : '';
  const { password } = req.body;
  const roleId = Number(req.body.role_id);
  const selectedRole = db.prepare('SELECT role_id, base_role, name FROM roles WHERE role_id = ?').get(roleId);
  if (!username || username.length > 120 || !selectedRole) {
    return res.redirect('/admin/users-and-roles?error=Enter+a+valid+name+and+role');
  }
  if (!isValidEmail(email)) {
    return res.redirect('/admin/users-and-roles?error=Enter+a+valid+email+address');
  }
  if (typeof password !== 'string' || password.length < 12) {
    return res.redirect('/admin/users-and-roles?error=' + encodeURIComponent('Passwords must be at least 12 characters.'));
  }
  const canManageRoles = hasPermission(req.session.uid, 'manage_roles');
  const { overrides, error } = permissionOverridesFromBody(req.body);
  if (error) return res.redirect('/admin/users-and-roles?error=' + encodeURIComponent(error));
  if (!canManageRoles && Object.keys(overrides).length) {
    return res.status(403).send('You do not have permission to configure user permission overrides.');
  }
  try {
    const hash = bcrypt.hashSync(password, 10);
    const createUser = db.transaction(() => {
      const info = db.prepare('INSERT INTO users (full_name, email, password_hash, role, role_id) VALUES (?, ?, ?, ?, ?)')
        .run(username, email, hash, selectedRole.base_role, roleId);
      const userId = Number(info.lastInsertRowid);
      if (selectedRole.base_role === 'OFFICER') {
        db.prepare('INSERT INTO officers (user_id, name, designation) VALUES (?, ?, ?)').run(userId, username, 'INSPECTOR');
      }
      const insertOverride = db.prepare(`
        INSERT INTO user_permissions (user_id, permission_id, allowed)
        SELECT ?, permission_id, ? FROM permissions WHERE permission_key = ?
      `);
      for (const [permissionKey, allowed] of Object.entries(overrides)) {
        insertOverride.run(userId, allowed, permissionKey);
      }
      audit(req.session.uid, 'CREATE', 'USER', userId, null, {
        username, email, role: selectedRole.name, permission_overrides: overrides
      }, req.ip);
      return userId;
    });
    const userId = createUser();
    res.redirect(`/admin/users-and-roles?user=${userId}&success=User+created+successfully`);
  } catch (e) {
    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.redirect('/admin/users-and-roles?error=Email+address+already+exists');
    }
    throw e;
  }
});

router.post('/users-and-roles/:id/access', requireAnyPermission('manage_users', 'manage_roles'), csrfProtection, (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isSafeInteger(userId) || userId < 1) {
    return res.status(400).send('Invalid user identifier.');
  }
  const user = db.prepare(`
    SELECT u.user_id, u.full_name, u.email, u.role_id, u.role, r.name AS role_name
    FROM users u LEFT JOIN roles r ON r.role_id = COALESCE(
      u.role_id,
      (SELECT legacy.role_id FROM roles legacy WHERE legacy.name = u.role)
    )
    WHERE u.user_id = ?
  `).get(userId);
  if (!user) return res.status(404).send('User not found.');

  const canManageUsers = hasPermission(req.session.uid, 'manage_users');
  const canManageRoles = hasPermission(req.session.uid, 'manage_roles');
  const fullName = typeof req.body.full_name === 'string' ? req.body.full_name.trim() : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim() : '';
  const oldRoleId = user.role_id || db.prepare('SELECT role_id FROM roles WHERE name = ?').get(user.role)?.role_id;
  const roleId = canManageUsers ? Number(req.body.role_id) : oldRoleId;
  const selectedRole = db.prepare('SELECT role_id, name, base_role FROM roles WHERE role_id = ?').get(roleId);
  if (!fullName || fullName.length > 120 || !isValidEmail(email) || !selectedRole) {
    return res.redirect(`/admin/users-and-roles?user=${userId}&error=Enter+a+valid+name,+email,+and+role`);
  }

  const { overrides, error } = permissionOverridesFromBody(req.body);
  if (error) return res.redirect(`/admin/users-and-roles?user=${userId}&error=${encodeURIComponent(error)}`);
  if (!canManageRoles && Object.keys(overrides).length) {
    return res.status(403).send('You do not have permission to configure user permission overrides.');
  }
  if (!canManageUsers && (fullName !== user.full_name || email !== user.email)) {
    return res.status(403).send('You do not have permission to change user account details.');
  }

  const storedOverrides = db.prepare(`
    SELECT p.permission_key, up.allowed
    FROM user_permissions up JOIN permissions p ON p.permission_id = up.permission_id
    WHERE up.user_id = ?
  `).all(userId);
  const currentOverrides = Object.fromEntries(storedOverrides.map((item) => [item.permission_key, item.allowed]));
  const overridesChanged = canManageRoles &&
    (Object.keys(currentOverrides).length !== Object.keys(overrides).length ||
      Object.entries(currentOverrides).some(([key, value]) => overrides[key] !== value));
  if (userId === req.session.uid) {
    if (roleId !== oldRoleId || overridesChanged) {
      return res.redirect(`/admin/users-and-roles?user=${userId}&error=You+cannot+change+your+own+role+or+permission+overrides`);
    }
  }

  try {
    const updateAccess = db.transaction(() => {
      if (canManageUsers) {
        db.prepare('UPDATE users SET full_name = ?, email = ?, role = ?, role_id = ? WHERE user_id = ?')
          .run(fullName, email, selectedRole.base_role, roleId, userId);
      }
      if (canManageUsers && selectedRole.base_role === 'OFFICER' &&
          !db.prepare('SELECT 1 FROM officers WHERE user_id = ?').get(userId)) {
        db.prepare('INSERT INTO officers (user_id, name, designation) VALUES (?, ?, ?)').run(userId, fullName, 'INSPECTOR');
      }

      if (canManageRoles) {
        db.prepare('DELETE FROM user_permissions WHERE user_id = ?').run(userId);
        const insertOverride = db.prepare(`
          INSERT INTO user_permissions (user_id, permission_id, allowed)
          SELECT ?, permission_id, ? FROM permissions WHERE permission_key = ?
        `);
        for (const [permissionKey, allowed] of Object.entries(overrides)) {
          insertOverride.run(userId, allowed, permissionKey);
        }
      }

      const roleChanged = roleId !== oldRoleId;
      if (roleChanged || overridesChanged) db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(userId);
      audit(req.session.uid, 'UPDATE', 'USER', userId, {
        full_name: user.full_name, email: user.email, role_id: oldRoleId
      }, {
        full_name: fullName, email, role_id: roleId, permission_overrides: canManageRoles ? overrides : undefined
      }, req.ip);
    });
    updateAccess();
    return res.redirect(`/admin/users-and-roles?user=${userId}&success=User+access+updated`);
  } catch (e) {
    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.redirect(`/admin/users-and-roles?user=${userId}&error=Email+address+already+exists`);
    }
    throw e;
  }
});

router.post('/users/:id/toggle', requirePermission('manage_users'), csrfProtection, (req, res) => {
  const user = db.prepare('SELECT user_id, is_active, full_name FROM users WHERE user_id = ?').get(req.params.id);
  if (!user) return res.redirect('/admin/users-and-roles?error=User+not+found');
  if (user.user_id === req.session.uid) return res.redirect('/admin/users-and-roles?error=Cannot+deactivate+yourself');
  
  const newStatus = user.is_active ? 0 : 1;
  db.prepare('UPDATE users SET is_active = ? WHERE user_id = ?').run(newStatus, req.params.id);
  if (!newStatus) db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(user.user_id);
  audit(req.session.uid, 'UPDATE', 'USER', Number(req.params.id), { is_active: user.is_active }, { is_active: newStatus }, req.ip);
  res.redirect(`/admin/users-and-roles?user=${user.user_id}&success=User+status+updated`);
});

router.post('/users/:id/reset-password', requirePermission('manage_users'), csrfProtection, (req, res) => {
  const user = db.prepare('SELECT user_id FROM users WHERE user_id = ?').get(req.params.id);
  if (!user) return res.redirect('/admin/users-and-roles?error=User+not+found');
  if (user.user_id === req.session.uid) {
    return res.redirect('/admin/users-and-roles?error=Use+Change+Password+to+update+your+own+password');
  }
  const newPassword = req.body.new_password;
  if (typeof newPassword !== 'string' || newPassword.length < 12) {
    return res.redirect('/admin/users-and-roles?error=' + encodeURIComponent('Passwords must be at least 12 characters.'));
  }

  const hash = bcrypt.hashSync(newPassword, 10);
  db.prepare('UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = NULL WHERE user_id = ?').run(hash, req.params.id);
  db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(user.user_id);
  audit(req.session.uid, 'UPDATE', 'USER', Number(req.params.id), null, { action: 'password_reset' }, req.ip);
  res.redirect(`/admin/users-and-roles?user=${user.user_id}&success=Password+updated+and+sessions+revoked`);
});

router.post('/users/:id/delete', requirePermission('manage_users'), csrfProtection, (req, res) => {
  const userId = parseInt(req.params.id);
  const user = db.prepare('SELECT user_id, full_name, email FROM users WHERE user_id = ?').get(userId);
  if (!user) return res.redirect('/admin/users-and-roles?error=User+not+found');
  if (user.user_id === req.session.uid) return res.redirect('/admin/users-and-roles?error=Cannot+delete+yourself');

  try {
    const deleteUser = db.transaction(() => {
      db.prepare('UPDATE cases SET created_by = ? WHERE created_by = ?').run(req.session.uid, userId);
      db.prepare('UPDATE evidence SET created_by = ? WHERE created_by = ?').run(req.session.uid, userId);
      db.prepare('UPDATE suspects SET created_by = ? WHERE created_by = ?').run(req.session.uid, userId);
      db.prepare('UPDATE case_status_history SET changed_by = ? WHERE changed_by = ?').run(req.session.uid, userId);
      db.prepare('UPDATE officers SET user_id = NULL WHERE user_id = ?').run(userId);
      db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(userId);
      db.prepare('DELETE FROM access_logs WHERE user_id = ?').run(userId);
      db.prepare('DELETE FROM users WHERE user_id = ?').run(userId);
      audit(req.session.uid, 'DELETE', 'USER', userId, { email: user.email, name: user.full_name }, null, req.ip);
    });

    deleteUser();
    res.redirect('/admin/users-and-roles?success=User+' + encodeURIComponent(user.full_name) + '+deleted+successfully');
  } catch (e) {
    console.error('Delete user error:', e);
    res.redirect('/admin/users-and-roles?error=' + encodeURIComponent(e.message));
  }
});

// ─── Case Assignment ──────────────────────────────────────────────────────────
router.post('/assign/:id', requirePermission('assign_cases'), csrfProtection, (req, res) => {
  const { officer_id } = req.body;
  const c = db.prepare('SELECT * FROM cases WHERE case_id = ?').get(req.params.id);
  if (!c) return res.redirect('/admin?error=Case+not+found');
  
  db.prepare("UPDATE cases SET assigned_officer_id = ?, updated_at = datetime('now') WHERE case_id = ?").run(officer_id, req.params.id);
  audit(req.session.uid, 'ASSIGN', 'CASE', Number(req.params.id), { assigned_officer_id: c.assigned_officer_id }, { assigned_officer_id: Number(officer_id) }, req.ip);
  res.redirect('/admin?success=Case+assigned+successfully');
});

router.post('/locker-capacity', requirePermission('manage_locker_capacity'), csrfProtection, (req, res, next) => {
  const capacity = Number(req.body.capacity);
  if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > 1000000) {
    return res.redirect('/admin?error=' + encodeURIComponent('Locker capacity must be between 1 and 1,000,000 items.'));
  }
  try {
    db.prepare(`
      INSERT INTO app_settings (setting_key, setting_value, updated_at)
      VALUES ('evidence_locker_capacity', ?, datetime('now'))
      ON CONFLICT(setting_key) DO UPDATE SET
        setting_value = excluded.setting_value, updated_at = excluded.updated_at
    `).run(String(capacity));
    audit(req.session.uid, 'UPDATE', 'APP_SETTING', 0, null, {
      setting: 'evidence_locker_capacity', capacity
    }, req.ip);
    return res.redirect('/admin?success=Evidence+locker+capacity+updated#analytics');
  } catch (error) {
    return next(error);
  }
});

router.post('/workloads', requirePermission('manage_forensic_workload'), csrfProtection, (req, res) => {
  const caseId = Number(req.body.case_id);
  const technicianId = Number(req.body.technician_id);
  const title = typeof req.body.title === 'string' ? req.body.title.trim() : '';
  if (!Number.isSafeInteger(caseId) || caseId < 1 ||
      !Number.isSafeInteger(technicianId) || technicianId < 1 ||
      title.length < 3 || title.length > 160) {
    return res.redirect('/admin?error=' + encodeURIComponent('Choose an open case and technician, and enter a work item title of 3-160 characters.'));
  }
  const task = db.transaction(() => {
    const caseData = db.prepare("SELECT case_id FROM cases WHERE case_id = ? AND status != 'CLOSED'").get(caseId);
    const technician = db.prepare('SELECT tech_id FROM lab_technicians WHERE tech_id = ?').get(technicianId);
    if (!caseData || !technician) return null;
    const inserted = db.prepare(`
      INSERT INTO forensic_work_items (case_id, technician_id, title, assigned_by)
      VALUES (?, ?, ?, ?)
    `).run(caseId, technicianId, title, req.session.uid);
    const workItemId = Number(inserted.lastInsertRowid);
    audit(req.session.uid, 'CREATE', 'FORENSIC_WORK_ITEM', workItemId, null, {
      case_id: caseId, technician_id: technicianId, title, status: 'PENDING'
    }, req.ip);
    return workItemId;
  });
  const workItemId = task();
  if (!workItemId) {
    return res.redirect('/admin?error=' + encodeURIComponent('The selected case or technician is no longer available.'));
  }
  return res.redirect('/admin?success=Forensic+work+item+assigned#workload');
});

router.post('/workloads/:id/status', requirePermission('manage_forensic_workload'), csrfProtection, (req, res) => {
  const workItemId = Number(req.params.id);
  const status = req.body.status;
  if (!Number.isSafeInteger(workItemId) || workItemId < 1 ||
      !['PENDING', 'IN_PROGRESS', 'COMPLETED'].includes(status)) {
    return res.status(400).send('Invalid forensic work item update.');
  }
  const update = db.transaction(() => {
    const item = db.prepare(
      'SELECT status FROM forensic_work_items WHERE work_item_id = ?'
    ).get(workItemId);
    if (!item) return false;
    db.prepare(`
      UPDATE forensic_work_items
      SET status = ?, completed_at = CASE WHEN ? = 'COMPLETED' THEN datetime('now') ELSE NULL END
      WHERE work_item_id = ?
    `).run(status, status, workItemId);
    audit(req.session.uid, 'UPDATE', 'FORENSIC_WORK_ITEM', workItemId,
      { status: item.status }, { status }, req.ip);
    return true;
  });
  if (!update()) return res.status(404).send('Forensic work item not found.');
  return res.redirect('/admin?success=Work+item+status+updated#workload');
});

// ─── Logs ─────────────────────────────────────────────────────────────────────
router.get('/logs', requirePermission('view_audit_logs'), (req, res) => {
  const logs = db.prepare(`SELECT al.*, u.full_name as username FROM audit_logs al LEFT JOIN users u ON u.user_id = al.user_id ORDER BY al.created_at DESC LIMIT 200`).all();
  res.render('admin/audit', { logs, activePage: 'audit' });
});

router.get('/anomalies', requirePermission('review_anomalies'), async (req, res) => {
  await runAnomalyScan();
  const anomalies = db.prepare(`
    SELECT a.*, al.action, al.entity_type, al.entity_id, al.user_id,
           al.created_at AS event_at, u.full_name AS actor, c.case_no
    FROM anomalies a
    JOIN audit_logs al ON al.audit_id = a.audit_log_id
    LEFT JOIN users u ON u.user_id = al.user_id
    LEFT JOIN cases c ON c.case_id = a.case_id
    ORDER BY CASE a.status WHEN 'UNRESOLVED' THEN 0 WHEN 'INVESTIGATING' THEN 1 ELSE 2 END,
             a.risk_score DESC, a.created_at DESC
    LIMIT 500
  `).all();
  res.render('admin/anomalies', { anomalies, activePage: 'anomalies' });
});

router.post('/anomalies/:id/status', requirePermission('review_anomalies'), csrfProtection, (req, res) => {
  const anomalyId = Number(req.params.id);
  const status = req.body.status;
  if (!Number.isSafeInteger(anomalyId) || !['INVESTIGATING', 'DISMISSED'].includes(status)) {
    return res.status(400).send('Invalid anomaly update.');
  }
  const anomaly = db.prepare('SELECT id, status FROM anomalies WHERE id = ?').get(anomalyId);
  if (!anomaly) return res.status(404).send('Anomaly not found.');
  db.prepare('UPDATE anomalies SET status = ? WHERE id = ?').run(status, anomalyId);
  audit(req.session.uid, 'UPDATE', 'ANOMALY', anomalyId, { status: anomaly.status }, { status }, req.ip);
  return res.redirect('/admin/anomalies?success=Anomaly+status+updated');
});

router.get('/integrity', requirePermission('verify_audit_integrity'), (req, res) => {
  res.render('admin/integrity', { result: null, activePage: 'integrity' });
});

router.get('/api/audit-integrity', requirePermission('verify_audit_integrity'), (req, res) => {
  const result = verifyAuditChainDetails();
  res.setHeader('Cache-Control', 'private, no-store');
  return res.status(result.valid ? 200 : 409).json(result);
});

router.post('/roles', requirePermission('manage_roles'), csrfProtection, (req, res) => {
  const name = typeof req.body.name === 'string' ? req.body.name.trim() : '';
  const baseRole = req.body.base_role;
  const selectedPermissions = Array.isArray(req.body.permissions)
    ? req.body.permissions
    : (typeof req.body.permissions === 'string' ? [req.body.permissions] : []);
  const allowed = new Set(db.permissionDefinitions.map(([key]) => key));
  if (!/^[A-Za-z0-9][A-Za-z0-9 _-]{1,39}$/.test(name)) {
    return res.redirect('/admin/users-and-roles?error=' +
      encodeURIComponent('Role name must be 2-40 characters, start with a letter or number, and contain only letters, numbers, spaces, hyphens, or underscores.') + '#roles');
  }
  if (!['ADMIN', 'FORENSIC', 'OFFICER'].includes(baseRole)) {
    return res.redirect('/admin/users-and-roles?error=' +
      encodeURIComponent('Select a valid base access profile.') + '#roles');
  }
  if (selectedPermissions.some((permission) => typeof permission !== 'string' || !allowed.has(permission))) {
    return res.redirect('/admin/users-and-roles?error=' +
      encodeURIComponent('One or more selected permissions are invalid. Refresh the page and try again.') + '#roles');
  }

  try {
    const createRole = db.transaction(() => {
      const result = db.prepare('INSERT INTO roles (name, base_role) VALUES (?, ?)').run(name, baseRole);
      const roleId = Number(result.lastInsertRowid);
      const insertPermission = db.prepare(`
        INSERT INTO role_permissions (role_id, permission_id)
        SELECT ?, permission_id FROM permissions WHERE permission_key = ?
      `);
      for (const permission of selectedPermissions) insertPermission.run(roleId, permission);
      audit(req.session.uid, 'CREATE', 'ROLE', roleId, null, { name, base_role: baseRole, permissions: selectedPermissions }, req.ip);
    });
    createRole();
    return res.redirect('/admin/users-and-roles?success=Custom+role+created#roles');
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.redirect('/admin/users-and-roles?error=Role+name+already+exists#roles');
    }
    throw error;
  }
});

router.post('/roles/:id/permissions', requirePermission('manage_roles'), csrfProtection, (req, res) => {
  const roleId = Number(req.params.id);
  const role = db.prepare('SELECT role_id, name, is_system FROM roles WHERE role_id = ?').get(roleId);
  if (!role) return res.status(404).send('Role not found.');
  if (role.is_system) return res.status(400).send('Built-in role permissions cannot be edited here.');
  const selectedPermissions = Array.isArray(req.body.permissions)
    ? req.body.permissions
    : (typeof req.body.permissions === 'string' ? [req.body.permissions] : []);
  const allowed = new Set(db.permissionDefinitions.map(([key]) => key));
  if (selectedPermissions.some((permission) => !allowed.has(permission))) {
    return res.status(400).send('Invalid permission selection.');
  }
  const updatePermissions = db.transaction(() => {
    db.prepare('DELETE FROM role_permissions WHERE role_id = ?').run(roleId);
    const addPermission = db.prepare(`
      INSERT INTO role_permissions (role_id, permission_id)
      SELECT ?, permission_id FROM permissions WHERE permission_key = ?
    `);
    for (const permission of selectedPermissions) addPermission.run(roleId, permission);
    audit(req.session.uid, 'UPDATE', 'ROLE', roleId, null, {
      name: role.name,
      permissions: selectedPermissions
    }, req.ip);
  });
  updatePermissions();
  return res.redirect('/admin/users-and-roles?success=Role+permissions+updated#roles');
});

router.post('/roles/:id/delete', requirePermission('manage_roles'), csrfProtection, (req, res) => {
  const roleId = Number(req.params.id);
  const role = db.prepare('SELECT role_id, name, is_system FROM roles WHERE role_id = ?').get(roleId);
  if (!role) return res.status(404).send('Role not found.');
  if (role.is_system) return res.status(400).send('Built-in roles cannot be deleted.');
  if (db.prepare('SELECT 1 FROM users WHERE role_id = ?').get(roleId)) {
    return res.status(409).send('Reassign users before deleting this role.');
  }
  db.prepare('DELETE FROM roles WHERE role_id = ?').run(roleId);
  audit(req.session.uid, 'DELETE', 'ROLE', roleId, { name: role.name }, null, req.ip);
  return res.redirect('/admin/users-and-roles?success=Custom+role+deleted#roles');
});

module.exports = router;
