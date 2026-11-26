const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const bcrypt = require('bcryptjs');
const { io: connectSocket } = require('socket.io-client');

const testDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'femis-server-test-'));
process.env.NODE_ENV = 'test';
process.env.DB_PATH = path.join(testDirectory, 'femis.db');
process.env.EVIDENCE_DIR = path.join(testDirectory, 'evidence');
process.env.SESSION_SECRET = 'test-session-secret-that-is-long-enough';
process.env.HANDOFF_SECRET = 'test-handoff-secret-that-is-long-enough';
process.env.CASE_MESSAGE_ENCRYPTION_KEY = 'a'.repeat(64);

const { app, sessionStore, httpServer } = require('../server');
const db = require('../src/database');
let server;
let baseUrl;

test.before(async () => {
  server = httpServer.listen(0, '127.0.0.1');
  await new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', reject);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  if (server) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  sessionStore.close();
  db.close();
  fs.rmSync(testDirectory, { recursive: true, force: true });
});

test('login enforces CSRF, sets security headers, and establishes an authenticated session', async () => {
  const loginPage = await fetch(`${baseUrl}/auth/login`);
  const pageHtml = await loginPage.text();
  const csrfToken = pageHtml.match(/name="_csrf" value="([^"]+)"/)?.[1];
  const initialCookie = loginPage.headers.get('set-cookie')?.split(';')[0];

  assert.equal(loginPage.status, 200);
  assert.ok(csrfToken);
  assert.ok(initialCookie);
  assert.match(pageHtml, /<form method="POST" action="\/login">/);
  assert.equal(loginPage.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(loginPage.headers.get('x-frame-options'), 'DENY');
  assert.equal(loginPage.headers.get('cache-control'), 'no-store');

  const watermarkLogo = await fetch(`${baseUrl}/images/logo.png`);
  assert.equal(watermarkLogo.status, 200);
  assert.match(watermarkLogo.headers.get('content-type'), /image\/png/);

  const rejectedLogin = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { Cookie: initialCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username: 'admin@fds.com', password: 'admin123' }),
    redirect: 'manual'
  });
  assert.equal(rejectedLogin.status, 419);

  const login = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { Cookie: initialCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: csrfToken,
      username: 'admin@fds.com',
      password: 'admin123'
    }),
    redirect: 'manual'
  });
  assert.equal(login.status, 302);
  assert.equal(login.headers.get('location'), '/admin');
  const authenticatedCookie = login.headers.get('set-cookie')?.split(';')[0];
  assert.ok(authenticatedCookie);

  const dashboard = await fetch(`${baseUrl}/admin`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(dashboard.status, 200);
  const dashboardHtml = await dashboard.text();
  assert.match(dashboardHtml, /FEMIS/);
  const adminCsrf = dashboardHtml.match(/name="_csrf" value="([^"]+)"/)?.[1];
  assert.ok(adminCsrf);

  const matchingPage = await fetch(`${baseUrl}/match`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(matchingPage.status, 200);
  const matchingHtml = await matchingPage.text();
  assert.match(matchingHtml, /Evidence Match Matrix/);
  assert.match(matchingHtml, /name="csrf-token"/);
  assert.match(matchingHtml, /<a href="\/match" class="cyber-nav-item active">/);
  assert.match(matchingHtml, /id="resultsGrid"/);
  assert.doesNotMatch(matchingHtml, /id="inspectorModal"/);

  const createdCaseTitle = 'Case Creation Integration Test';
  const caseCreation = await fetch(`${baseUrl}/cases/new/create`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: adminCsrf,
      title: createdCaseTitle,
      description: 'Case creation route integration test.',
      latitude: '12.9716',
      longitude: '77.5946'
    }),
    redirect: 'manual'
  });
  assert.equal(caseCreation.status, 302);
  const createdCaseId = Number(caseCreation.headers.get('location').match(/^\/cases\/(\d+)\?/)[1]);
  const createdCaseRecord = db.prepare(
    'SELECT case_no, status, address, description, latitude, longitude FROM cases WHERE case_id = ?'
  ).get(createdCaseId);
  assert.ok(createdCaseRecord);
  assert.equal(createdCaseRecord.address, createdCaseTitle);
  assert.equal(createdCaseRecord.description, 'Case creation route integration test.');
  assert.equal(createdCaseRecord.status, 'OPENED');
  assert.equal(createdCaseRecord.latitude, 12.9716);
  assert.equal(createdCaseRecord.longitude, 77.5946);

  const invalidEvidenceForm = new FormData();
  invalidEvidenceForm.set('_csrf', adminCsrf);
  invalidEvidenceForm.set('latitude', '91');
  invalidEvidenceForm.set('longitude', '0');
  invalidEvidenceForm.append('photo', new Blob([
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1])
  ], { type: 'image/png' }), 'invalid-coordinate.png');
  const invalidEvidence = await fetch(`${baseUrl}/cases/${createdCaseId}/evidence`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie },
    body: invalidEvidenceForm,
    redirect: 'manual'
  });
  assert.equal(invalidEvidence.status, 302);
  const uploadedEvidenceFiles = fs.readdirSync(process.env.EVIDENCE_DIR, { recursive: true })
    .filter((entry) => /\.(?:png|jpe?g|gif|bmp|webp)$/i.test(entry));
  assert.deepEqual(uploadedEvidenceFiles, []);

  const unassignedOfficerPassword = 'Officer-Password-Test-1';
  const unassignedOfficerUserId = Number(db.prepare(`
    INSERT INTO users (full_name, email, password_hash, role, role_id)
    VALUES (?, ?, ?, 'OFFICER', (SELECT role_id FROM roles WHERE name = 'OFFICER'))
  `).run('Unassigned Officer', 'unassigned-officer@fds.com', bcrypt.hashSync(unassignedOfficerPassword, 4)).lastInsertRowid);
  db.prepare('INSERT INTO officers (user_id, name) VALUES (?, ?)').run(unassignedOfficerUserId, 'Unassigned Officer');
  const unassignedOfficerLoginPage = await fetch(`${baseUrl}/auth/login`);
  const unassignedOfficerCsrf = (await unassignedOfficerLoginPage.text()).match(/name="_csrf" value="([^"]+)"/)?.[1];
  const unassignedOfficerInitialCookie = unassignedOfficerLoginPage.headers.get('set-cookie')?.split(';')[0];
  const unassignedOfficerLogin = await fetch(`${baseUrl}/login`, {
    method: 'POST',
    headers: { Cookie: unassignedOfficerInitialCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: unassignedOfficerCsrf,
      username: 'unassigned-officer@fds.com',
      password: unassignedOfficerPassword
    }),
    redirect: 'manual'
  });
  assert.equal(unassignedOfficerLogin.status, 302);
  const unassignedOfficerCookie = unassignedOfficerLogin.headers.get('set-cookie')?.split(';')[0];
  const unassignedOfficerCasesPage = await fetch(`${baseUrl}/cases`, { headers: { Cookie: unassignedOfficerCookie } });
  const unassignedOfficerCaseCsrf = (await unassignedOfficerCasesPage.text()).match(/name="_csrf" value="([^"]+)"/)?.[1];
  const unauthorizedEvidenceForm = new FormData();
  unauthorizedEvidenceForm.set('_csrf', unassignedOfficerCaseCsrf);
  unauthorizedEvidenceForm.set('latitude', '12');
  unauthorizedEvidenceForm.set('longitude', '34');
  unauthorizedEvidenceForm.append('photo', new Blob([
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1])
  ], { type: 'image/png' }), 'unauthorized.png');
  const unauthorizedEvidence = await fetch(`${baseUrl}/cases/${createdCaseId}/evidence`, {
    method: 'POST',
    headers: { Cookie: unassignedOfficerCookie },
    body: unauthorizedEvidenceForm,
    redirect: 'manual'
  });
  assert.equal(unauthorizedEvidence.status, 403);
  assert.deepEqual(fs.readdirSync(process.env.EVIDENCE_DIR, { recursive: true })
    .filter((entry) => /\.(?:png|jpe?g|gif|bmp|webp)$/i.test(entry)), []);

  const scannerPage = await fetch(`${baseUrl}/cases/handover/scan`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(scannerPage.status, 200);
  assert.match(await scannerPage.text(), /Camera access is requested when you start scanning, not during installation/);

  const roleManager = await fetch(`${baseUrl}/admin/roles`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(roleManager.status, 200);
  assert.match(await roleManager.text(), /Create a role/);

  const invalidRole = await fetch(`${baseUrl}/admin/roles`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: adminCsrf,
      name: 'A',
      base_role: 'OFFICER',
      permissions: 'view_cases'
    }),
    redirect: 'manual'
  });
  assert.equal(invalidRole.status, 302);
  assert.match(new URL(invalidRole.headers.get('location'), baseUrl).searchParams.get('error'), /Role name must be 2-40 characters/);

  const createdRole = await fetch(`${baseUrl}/admin/roles`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: adminCsrf,
      name: 'Test Lab Analyst',
      base_role: 'FORENSIC',
      permissions: 'view_cases'
    }),
    redirect: 'manual'
  });
  assert.equal(createdRole.status, 302);
  assert.equal(createdRole.headers.get('location'), '/admin/users-and-roles?success=Custom+role+created#roles');
  assert.ok(db.prepare(`
    SELECT 1
    FROM roles r
    JOIN role_permissions rp ON rp.role_id = r.role_id
    JOIN permissions p ON p.permission_id = rp.permission_id
    WHERE r.name = ? AND r.base_role = ? AND p.permission_key = ?
  `).get('Test Lab Analyst', 'FORENSIC', 'view_cases'));

  const officerRoleId = db.prepare("SELECT role_id FROM roles WHERE name = 'OFFICER'").get().role_id;
  const createdUser = await fetch(`${baseUrl}/admin/users`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: adminCsrf,
      username: 'Access Control Test User',
      email: 'access-control-test@example.test',
      password: 'Access-Control-Test-Password-2026!',
      role_id: String(officerRoleId)
    }),
    redirect: 'manual'
  });
  assert.equal(createdUser.status, 302);
  assert.match(createdUser.headers.get('location'), /^\/admin\/users-and-roles\?user=\d+&success=/);
  const accessDashboard = await fetch(`${baseUrl}${createdUser.headers.get('location')}`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(accessDashboard.status, 200);
  assert.match(await accessDashboard.text(), /Access Control &amp; Users/);

  const collaborationCaseId = Number(db.prepare(`
    INSERT INTO cases (case_no, opened_on, status, address, description, created_by)
    VALUES (?, date('now'), 'OPENED', ?, ?, ?)
  `).run('FD-TEST-LIVE-001', 'Courtroom test location', 'Case collaboration test', 1).lastInsertRowid);
  const casePage = await fetch(`${baseUrl}/cases/${collaborationCaseId}`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(casePage.status, 200);
  assert.match(await casePage.text(), /Secure offline field storage/);
  const syncTokenResponse = await fetch(`${baseUrl}/cases/offline-sync-token`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(syncTokenResponse.status, 200);
  assert.ok((await syncTokenResponse.json()).csrfToken);

  const realtimeSocket = connectSocket(baseUrl, {
    extraHeaders: { Cookie: authenticatedCookie },
    transports: ['websocket']
  });
  await new Promise((resolve, reject) => {
    realtimeSocket.once('connect', resolve);
    realtimeSocket.once('connect_error', reject);
  });
  const roomJoin = await new Promise((resolve) => realtimeSocket.emit('case:join', collaborationCaseId, resolve));
  assert.deepEqual(roomJoin, { ok: true });

  const internalNote = 'Confidential collaboration note for integration test.';
  const messageEventPromise = new Promise((resolve) => realtimeSocket.once('case:updated', resolve));
  const createdMessage = await fetch(`${baseUrl}/cases/${collaborationCaseId}/messages`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ _csrf: adminCsrf, note: internalNote, record_type: 'NOTE' }),
    redirect: 'manual'
  });
  assert.equal(createdMessage.status, 302);
  const encryptedMessage = db.prepare(
    'SELECT message_id, ciphertext FROM case_messages WHERE case_id = ?'
  ).get(collaborationCaseId);
  assert.ok(encryptedMessage);
  assert.equal(encryptedMessage.ciphertext.includes(internalNote), false);
  assert.ok(db.prepare(
    "SELECT 1 FROM audit_logs WHERE entity_type = 'CASE_MESSAGE' AND entity_id = ?"
  ).get(encryptedMessage.message_id));
  const messageEvent = await messageEventPromise;
  assert.equal(messageEvent.type, 'NOTE');
  assert.equal(Object.prototype.hasOwnProperty.call(messageEvent, 'message'), false);

  const offlineClientRef = crypto.randomUUID();
  const offlineSync = await fetch(`${baseUrl}/cases/offline-sync`, {
    method: 'POST',
    headers: {
      Cookie: authenticatedCookie,
      'Content-Type': 'application/json',
      'X-CSRF-Token': adminCsrf
    },
    body: JSON.stringify({
      items: [{
        client_ref: offlineClientRef,
        case_id: collaborationCaseId,
        owner_id: 1,
        type: 'FIELD_OBSERVATION',
        payload: { note: 'Offline scene observation', latitude: 12.5, longitude: 77.6 }
      }]
    })
  });
  assert.equal(offlineSync.status, 200);
  const syncedRows = await offlineSync.json();
  assert.equal(syncedRows.results[0].synced, true);
  const duplicateSync = await fetch(`${baseUrl}/cases/offline-sync`, {
    method: 'POST',
    headers: {
      Cookie: authenticatedCookie,
      'Content-Type': 'application/json',
      'X-CSRF-Token': adminCsrf
    },
    body: JSON.stringify({
      items: [{
        client_ref: offlineClientRef,
        case_id: collaborationCaseId,
        owner_id: 1,
        type: 'FIELD_OBSERVATION',
        payload: { note: 'Offline scene observation', latitude: 12.5, longitude: 77.6 }
      }]
    })
  });
  assert.equal((await duplicateSync.json()).results[0].duplicate, true);

  const updatedEventPromise = new Promise((resolve) => realtimeSocket.once('case:updated', resolve));
  const statusUpdate = await fetch(`${baseUrl}/cases/${collaborationCaseId}/status`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ _csrf: adminCsrf, status: 'PENDING', reason: 'Realtime integration test' }),
    redirect: 'manual'
  });
  assert.equal(statusUpdate.status, 302);
  assert.equal((await updatedEventPromise).type, 'status');
  realtimeSocket.disconnect();

  const presentation = await fetch(`${baseUrl}/cases/${collaborationCaseId}/presentation`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(presentation.status, 200);
  const presentationHtml = await presentation.text();
  assert.match(presentationHtml, /SHA-256 CHAIN INTACT/);
  assert.match(presentationHtml, /Evidence exhibits/);
  assert.match(presentationHtml, /Offline scene observation/);

  const manifest = await fetch(`${baseUrl}/manifest.json`);
  assert.equal(manifest.status, 200);
  assert.equal((await manifest.json()).short_name, 'FEMIS');
  const serviceWorker = await fetch(`${baseUrl}/sw.js`);
  assert.equal(serviceWorker.status, 200);
  assert.match(await serviceWorker.text(), /femis-field-sync/);

  const capacityUpdate = await fetch(`${baseUrl}/admin/locker-capacity`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ _csrf: adminCsrf, capacity: '2500' }),
    redirect: 'manual'
  });
  assert.equal(capacityUpdate.status, 302);
  assert.equal(db.prepare(
    'SELECT setting_value FROM app_settings WHERE setting_key = ?'
  ).get('evidence_locker_capacity').setting_value, '2500');

  const technicianId = Number(db.prepare(
    'INSERT INTO lab_technicians (name, designation, department) VALUES (?, ?, ?)'
  ).run('Workload Test Technician', 'ANALYST', 'Fingerprint Lab').lastInsertRowid);
  const assignedWork = await fetch(`${baseUrl}/admin/workloads`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: adminCsrf,
      case_id: String(collaborationCaseId),
      technician_id: String(technicianId),
      title: 'Analyze test fingerprint'
    }),
    redirect: 'manual'
  });
  assert.equal(assignedWork.status, 302);
  const workItem = db.prepare(
    'SELECT work_item_id, status FROM forensic_work_items WHERE technician_id = ?'
  ).get(technicianId);
  assert.equal(workItem.status, 'PENDING');
  const workStatus = await fetch(`${baseUrl}/admin/workloads/${workItem.work_item_id}/status`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ _csrf: adminCsrf, status: 'IN_PROGRESS' }),
    redirect: 'manual'
  });
  assert.equal(workStatus.status, 302);
  assert.equal(db.prepare(
    'SELECT status FROM forensic_work_items WHERE work_item_id = ?'
  ).get(workItem.work_item_id).status, 'IN_PROGRESS');

  const analyticsDashboard = await fetch(`${baseUrl}/admin`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(analyticsDashboard.status, 200);
  const analyticsHtml = await analyticsDashboard.text();
  assert.match(analyticsHtml, /Audit anomaly heatmap/);
  assert.match(analyticsHtml, /Analyze test fingerprint/);

  const createdUserId = Number(createdUser.headers.get('location').match(/[?&]user=(\d+)/)?.[1]);
  const deletedUser = await fetch(`${baseUrl}/admin/users/${createdUserId}/delete`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ _csrf: adminCsrf }),
    redirect: 'manual'
  });
  assert.equal(deletedUser.status, 302);
  assert.match(deletedUser.headers.get('location'), /success=.*deleted/);

  const recreatedUser = await fetch(`${baseUrl}/admin/users`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: adminCsrf,
      username: 'Recreated Access Control Test User',
      email: 'access-control-test@example.test',
      password: 'Access-Control-Test-Password-2026!',
      role_id: String(officerRoleId)
    }),
    redirect: 'manual'
  });
  assert.equal(recreatedUser.status, 302);
  assert.match(recreatedUser.headers.get('location'), /^\/admin\/users-and-roles\?user=\d+&success=/);

  const auditIntegrity = await fetch(`${baseUrl}/admin/api/audit-integrity`, {
    headers: { Cookie: authenticatedCookie }
  });
  assert.equal(auditIntegrity.status, 200);
  assert.equal((await auditIntegrity.json()).valid, true);

  const officerPassword = 'Officer-Test-Password-2026!';
  const officerUserId = Number(db.prepare(`
    INSERT INTO users (full_name, email, password_hash, role)
    VALUES (?, ?, ?, 'OFFICER')
  `).run('Assigned Test Officer', 'assigned-officer@test.local', bcrypt.hashSync(officerPassword, 4)).lastInsertRowid);
  const officerId = Number(db.prepare(
    'INSERT INTO officers (user_id, name, designation) VALUES (?, ?, ?)'
  ).run(officerUserId, 'Assigned Test Officer', 'INSPECTOR').lastInsertRowid);
  const caseId = Number(db.prepare(`
    INSERT INTO cases (case_no, opened_on, status, address, created_by, assigned_officer_id)
    VALUES (?, date('now'), 'OPENED', ?, 1, ?)
  `).run('FD-TEST-001', 'Test location', officerId).lastInsertRowid);
  const relativeEvidencePath = 'test/secured.png';
  const evidenceBytes = Buffer.from('test evidence bytes');
  const evidenceFileHash = crypto.createHash('sha256').update(evidenceBytes).digest('hex');
  db.prepare(`
    INSERT INTO evidence (case_id, photo_path, photo_sha256, created_by, description)
    VALUES (?, ?, ?, 1, ?)
  `).run(caseId, relativeEvidencePath, evidenceFileHash, 'Authorization test evidence');
  fs.mkdirSync(path.join(testDirectory, 'evidence', 'test'), { recursive: true });
  fs.writeFileSync(path.join(testDirectory, 'evidence', 'test', 'secured.png'), evidenceBytes);

  const officerLoginPage = await fetch(`${baseUrl}/auth/login`);
  const officerLoginHtml = await officerLoginPage.text();
  const officerCsrf = officerLoginHtml.match(/name="_csrf" value="([^"]+)"/)?.[1];
  const officerInitialCookie = officerLoginPage.headers.get('set-cookie')?.split(';')[0];
  const officerLogin = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { Cookie: officerInitialCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: officerCsrf,
      username: 'assigned-officer@test.local',
      password: officerPassword
    }),
    redirect: 'manual'
  });
  const officerCookie = officerLogin.headers.get('set-cookie')?.split(';')[0];
  assert.equal(officerLogin.status, 302);
  assert.ok(officerCookie);

  const assignedEvidence = await fetch(`${baseUrl}/evidence-file/${relativeEvidencePath}`, {
    headers: { Cookie: officerCookie }
  });
  assert.equal(assignedEvidence.status, 200);
  const evidenceLabel = await fetch(`${baseUrl}/cases/${caseId}/evidence/1/qr`, {
    headers: { Cookie: officerCookie }
  });
  assert.equal(evidenceLabel.status, 200);
  assert.match(evidenceLabel.headers.get('content-type'), /image\/png/);
  const storedLabel = db.prepare('SELECT qr_path, qr_digest FROM evidence WHERE evidence_id = 1').get();
  assert.equal(storedLabel.qr_path, 'labels/evidence-1-' + storedLabel.qr_digest.substring(0, 16) + '.png');
  assert.equal(fs.existsSync(path.join(testDirectory, 'evidence', storedLabel.qr_path)), true);

  const caseMap = await fetch(`${baseUrl}/map`, {
    headers: { Cookie: officerCookie }
  });
  assert.equal(caseMap.status, 200);

  const assignedCasesPage = await fetch(`${baseUrl}/cases`, {
    headers: { Cookie: officerCookie }
  });
  const handoverCsrf = (await assignedCasesPage.text()).match(/name="_csrf" value="([^"]+)"/)?.[1];
  const digest = crypto.createHash('sha256').update(`${evidenceFileHash}:`).digest('hex');
  const evidenceQrMessage = `FEMIS-EVIDENCE-V1|1|${digest}`;
  const evidenceQr = JSON.stringify({
    version: 1,
    evidence_id: 1,
    digest,
    signature: crypto.createHmac('sha256', process.env.HANDOFF_SECRET).update(evidenceQrMessage).digest('hex')
  });
  const handoffStart = await fetch(`${baseUrl}/cases/handover/scan-evidence`, {
    method: 'POST',
    headers: {
      Cookie: officerCookie,
      'Content-Type': 'application/json',
      'X-CSRF-Token': handoverCsrf
    },
    body: JSON.stringify({ qr: evidenceQr })
  });
  assert.equal(handoffStart.status, 200);
  const handoffData = await handoffStart.json();
  assert.equal(handoffData.evidence_id, 1);

  const handoffVerify = await fetch(`${baseUrl}/cases/handover/verify`, {
    method: 'POST',
    headers: {
      Cookie: authenticatedCookie,
      'Content-Type': 'application/json',
      'X-CSRF-Token': adminCsrf
    },
    body: JSON.stringify({ token: handoffData.handoff_qr, latitude: 12.9, longitude: 77.5 })
  });
  assert.equal(handoffVerify.status, 200);
  assert.equal((await handoffVerify.json()).success, true);

  const unassignedUserId = Number(db.prepare(`
    INSERT INTO users (full_name, email, password_hash, role)
    VALUES (?, ?, ?, 'OFFICER')
  `).run('Unassigned Test Officer', 'unassigned-officer@test.local', bcrypt.hashSync(officerPassword, 4)).lastInsertRowid);
  assert.ok(unassignedUserId);
  const unassignedLoginPage = await fetch(`${baseUrl}/auth/login`);
  const unassignedLoginHtml = await unassignedLoginPage.text();
  const unassignedCsrf = unassignedLoginHtml.match(/name="_csrf" value="([^"]+)"/)?.[1];
  const unassignedInitialCookie = unassignedLoginPage.headers.get('set-cookie')?.split(';')[0];
  const unassignedLogin = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { Cookie: unassignedInitialCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: unassignedCsrf,
      username: 'unassigned-officer@test.local',
      password: officerPassword
    }),
    redirect: 'manual'
  });
  const unassignedCookie = unassignedLogin.headers.get('set-cookie')?.split(';')[0];
  const forbiddenEvidence = await fetch(`${baseUrl}/evidence-file/${relativeEvidencePath}`, {
    headers: { Cookie: unassignedCookie }
  });
  assert.equal(forbiddenEvidence.status, 403);
  const unassignedCasesPage = await fetch(`${baseUrl}/cases`, {
    headers: { Cookie: unassignedCookie }
  });
  const unassignedCasesHtml = await unassignedCasesPage.text();
  const rateLimitCsrf = unassignedCasesHtml.match(/name="_csrf" value="([^"]+)"/)?.[1];
  assert.ok(rateLimitCsrf);

  for (let attempt = 0; attempt < 10; attempt += 1) {
    const failedLogin = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { Cookie: unassignedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        _csrf: rateLimitCsrf,
        username: 'unknown-user@test.local',
        password: 'not-a-password'
      }),
      redirect: 'manual'
    });
    assert.equal(failedLogin.status, 302);
  }
  const throttledLogin = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { Cookie: unassignedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: rateLimitCsrf,
      username: 'unknown-user@test.local',
      password: 'not-a-password'
    }),
    redirect: 'manual'
  });
  assert.equal(throttledLogin.status, 429);

  const resetPassword = await fetch(`${baseUrl}/admin/users/${officerUserId}/reset-password`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      _csrf: adminCsrf,
      new_password: 'New-Officer-Password-2026!'
    }),
    redirect: 'manual'
  });
  assert.equal(resetPassword.status, 302);
  const revokedSession = await fetch(`${baseUrl}/cases`, {
    headers: { Cookie: officerCookie },
    redirect: 'manual'
  });
  assert.equal(revokedSession.status, 302);
  assert.equal(revokedSession.headers.get('location'), '/auth/login');

  const logout = await fetch(`${baseUrl}/auth/logout`, {
    method: 'POST',
    headers: { Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ _csrf: adminCsrf }),
    redirect: 'manual'
  });
  assert.equal(logout.status, 302);
  assert.match(logout.headers.get('set-cookie'), /femis\.sid=;/);
  const signedOut = await fetch(`${baseUrl}/admin`, {
    headers: { Cookie: authenticatedCookie },
    redirect: 'manual'
  });
  assert.equal(signedOut.status, 302);
  assert.equal(signedOut.headers.get('location'), '/auth/login');
});
