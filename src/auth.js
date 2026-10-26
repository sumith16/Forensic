const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const db = require('./database');
const { removeUploadedFiles } = require('./services/imageUpload');

// ─── Authentication ───────────────────────────────────────────────────────────

function login(emailOrUsername, password, ip, userAgent) {
  const input = typeof emailOrUsername === 'string' ? emailOrUsername.trim() : '';
  if (typeof password !== 'string') return null;
  const user = db.prepare(`
    SELECT * FROM users 
    WHERE (email = ? OR email = ? || '@fds.com' OR email LIKE ? || '@%') 
      AND is_active = 1
    LIMIT 1
  `).get(input, input, input);

  if (!user) return null;

  // Check lockout
  if (user.locked_until && new Date(user.locked_until) > new Date()) {
    return { locked: true, until: user.locked_until };
  }

  if (!bcrypt.compareSync(password, user.password_hash)) {
    const newFails = user.failed_logins + 1;
    if (newFails >= 5) {
      const lockUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
      db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE user_id = ?')
        .run(newFails, lockUntil, user.user_id);
    } else {
      db.prepare('UPDATE users SET failed_logins = ? WHERE user_id = ?')
        .run(newFails, user.user_id);
    }
    return null;
  }

  // Reset fail count on success
  db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE user_id = ?')
    .run(user.user_id);
  clearLoginRateLimit(ip);

  // Create access log
  const accessInfo = db.prepare(
    "INSERT INTO access_logs (user_id, logged_in_at, ip_address, user_agent) VALUES (?, datetime('now'), ?, ?)"
  ).run(user.user_id, ip, (userAgent || '').substring(0, 255));

  // Audit
  db.prepare(
    'INSERT INTO audit_logs (user_id, action, entity_type, entity_id, ip_address) VALUES (?, ?, ?, ?, ?)'
  ).run(user.user_id, 'LOGIN', 'SESSION', accessInfo.lastInsertRowid, ip);

  return {
    user_id: user.user_id,
    full_name: user.full_name,
    email: user.email,
    role: user.role,
    role_id: user.role_id,
    access_id: Number(accessInfo.lastInsertRowid)
  };
}

const loginRateWindowMs = 15 * 60 * 1000;
const loginRateLimitCount = 10;

function loginIpHash(ip) {
  const key = process.env.SESSION_SECRET || 'development-session-secret';
  return crypto.createHmac('sha256', key).update(ip || 'unknown').digest('hex');
}

function loginRateLimit(req, res, next) {
  const now = Date.now();
  const ipHash = loginIpHash(req.ip);
  db.prepare('DELETE FROM login_rate_limits WHERE window_start <= ?').run(now - loginRateWindowMs);
  const existing = db.prepare('SELECT window_start, attempts FROM login_rate_limits WHERE ip_hash = ?').get(ipHash);
  if (existing && now - existing.window_start < loginRateWindowMs &&
      existing.attempts >= loginRateLimitCount) {
    return res.status(429).send(renderError(429, 'Too Many Attempts', 'Please wait before trying to sign in again.'));
  }

  const windowStart = existing && now - existing.window_start < loginRateWindowMs
    ? existing.window_start
    : now;
  const attempts = existing && windowStart === existing.window_start ? existing.attempts + 1 : 1;
  db.prepare(`
    INSERT INTO login_rate_limits (ip_hash, window_start, attempts) VALUES (?, ?, ?)
    ON CONFLICT(ip_hash) DO UPDATE SET window_start = excluded.window_start, attempts = excluded.attempts
  `).run(ipHash, windowStart, attempts);
  next();
}

function clearLoginRateLimit(ip) {
  db.prepare('DELETE FROM login_rate_limits WHERE ip_hash = ?').run(loginIpHash(ip));
}

function logout(accessId, userId, ip) {
  if (accessId) {
    db.prepare("UPDATE access_logs SET logged_out_at = datetime('now') WHERE access_id = ?")
      .run(accessId);
    db.prepare(
      'INSERT INTO audit_logs (user_id, action, entity_type, entity_id, ip_address) VALUES (?, ?, ?, ?, ?)'
    ).run(userId, 'LOGOUT', 'SESSION', accessId, ip);
  }
}

function changePassword(userId, oldPassword, newPassword) {
  const user = db.prepare('SELECT password_hash FROM users WHERE user_id = ?').get(userId);
  if (!user || !bcrypt.compareSync(oldPassword, user.password_hash)) {
    return false;
  }
  const hash = bcrypt.hashSync(newPassword, 10);
  db.prepare('UPDATE users SET password_hash = ? WHERE user_id = ?').run(hash, userId);
  db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(userId);
  return true;
}

// ─── Guard middleware ─────────────────────────────────────────────────────────

function requireAuth(req, res, next) {
  if (!req.session || !req.session.uid) {
    return res.redirect('/auth/login');
  }
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.session || !req.session.uid) {
      return res.redirect('/auth/login');
    }
    if (!roles.includes(req.session.role)) {
      return res.status(403).send(renderError(403, 'Forbidden', 'You do not have permission to access this resource.'));
    }
    next();
  };
}

function hasPermission(userId, permissionKey) {
  return Boolean(db.prepare(`
    SELECT 1
    FROM users u
    WHERE u.user_id = ? AND u.is_active = 1
      AND (
        EXISTS (
          SELECT 1
          FROM user_permissions up
          JOIN permissions overridden ON overridden.permission_id = up.permission_id
          WHERE up.user_id = u.user_id
            AND overridden.permission_key = ?
            AND up.allowed = 1
        )
        OR (
          NOT EXISTS (
            SELECT 1
            FROM user_permissions up
            JOIN permissions overridden ON overridden.permission_id = up.permission_id
            WHERE up.user_id = u.user_id
              AND overridden.permission_key = ?
          )
          AND EXISTS (
            SELECT 1
            FROM roles r
            JOIN role_permissions rp ON rp.role_id = r.role_id
            JOIN permissions p ON p.permission_id = rp.permission_id
            WHERE r.role_id = COALESCE(
              u.role_id,
              (SELECT legacy.role_id FROM roles legacy WHERE legacy.name = u.role)
            )
              AND p.permission_key = ?
          )
        )
      )
  `).get(userId, permissionKey, permissionKey, permissionKey));
}

function requirePermission(permissionKey) {
  return (req, res, next) => {
    if (!req.session || !req.session.uid) return res.redirect('/auth/login');
    if (!hasPermission(req.session.uid, permissionKey)) {
      return res.status(403).send(renderError(403, 'Forbidden', 'You do not have permission to access this resource.'));
    }
    next();
  };
}

function requireAnyPermission(...permissionKeys) {
  return (req, res, next) => {
    if (!req.session || !req.session.uid) return res.redirect('/auth/login');
    if (!permissionKeys.some((permission) => hasPermission(req.session.uid, permission))) {
      return res.status(403).send(renderError(403, 'Forbidden', 'You do not have permission to access this resource.'));
    }
    next();
  };
}

async function csrfProtection(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD') {
    return next();
  }
  const token = req.body?._csrf || req.query?._csrf || req.headers['x-csrf-token'];
  if (!token || token !== req.session.csrf) {
    await removeUploadedFiles(req);
    return res.status(419).send(renderError(419, 'Invalid Token', 'Your session has expired. Please refresh and try again.'));
  }
  next();
}

function renderError(code, title, message) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#02040a"><title>${title} | FEMIS</title>
  <style>
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background-color:#02040a;background-image:linear-gradient(rgba(0,240,255,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(0,240,255,.035) 1px,transparent 1px);background-size:40px 40px;font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#e8fbff}
    .err{width:min(100%,480px);padding:32px;border:1px solid rgba(0,240,255,.25);border-radius:14px;background:rgba(8,15,28,.92);text-align:center;box-shadow:0 0 28px rgba(0,240,255,.055);backdrop-filter:blur(14px)}
    .code{color:#00f0ff;font:650 5rem/1 "JetBrains Mono",monospace;letter-spacing:-.05em}
    h1{margin:16px 0 0;font-size:1.4rem}
    .msg{margin:12px 0 24px;color:#a8c3d2;font-size:1rem;line-height:1.6}
    a{display:inline-flex;min-height:40px;align-items:center;padding:8px 14px;border:1px solid #00f0ff;border-radius:9px;background:#00f0ff;color:#02040a;font-size:.875rem;font-weight:600;text-decoration:none}
    a:hover{box-shadow:0 0 16px rgba(0,240,255,.35)}
    a:focus-visible{outline:2px solid #00f0ff;outline-offset:3px}
  </style></head><body><main class="err"><div class="code">${code}</div><h1>${title}</h1><p class="msg">${message}</p><a href="/">Return to FEMIS</a></main></body></html>`;
}

// ─── Audit ────────────────────────────────────────────────────────────────────

function audit(firstArg, action, entityType, entityId, oldVals, newVals, ip) {
  let userId, act, entType, entId, oldV, newV, clientIp;

  if (firstArg && typeof firstArg === 'object' && firstArg.session) {
    // Called with audit(req, ...)
    userId = firstArg.session.uid || null;
    clientIp = firstArg.ip || '127.0.0.1';

    if (action === 'CREATE_CERTIFIED_HOLDER') {
      act = 'CREATE';
      entType = 'CERTIFIED_HOLDER';
      entId = entityType || 0;
      oldV = entityId || null;
      newV = oldVals || null;
    } else {
      act = action;
      entType = entityType;
      entId = entityId || 0;
      oldV = oldVals;
      newV = newVals;
    }
  } else {
    // Traditional signature: audit(userId, action, entityType, entityId, oldVals, newVals, ip)
    userId = firstArg;
    act = action;
    entType = entityType;
    entId = entityId || 0;
    oldV = oldVals;
    newV = newVals;
    clientIp = ip;
  }

  db.prepare(
    'INSERT INTO audit_logs (user_id, action, entity_type, entity_id, old_values, new_values, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(userId, act, entType, entId || 0,
    oldV !== null && oldV !== undefined ? (typeof oldV === 'string' ? oldV : JSON.stringify(oldV)) : null,
    newV !== null && newV !== undefined ? (typeof newV === 'string' ? newV : JSON.stringify(newV)) : null,
    clientIp);
}

module.exports = {
  login, logout, changePassword, requireAuth, requireRole, requirePermission,
  requireAnyPermission, hasPermission, csrfProtection, loginRateLimit, audit, renderError
};
