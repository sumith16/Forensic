require('dotenv').config();
const { validateRuntimeConfig, parseTrustProxy } = require('./src/runtimeConfig');
const configErrors = validateRuntimeConfig();
if (configErrors.length) {
  throw new Error(`Invalid production configuration:\n- ${configErrors.join('\n- ')}`);
}
const express = require('express');
const session = require('express-session');
const http = require('http');
const path = require('path');
const fs = require('fs');
const { Server } = require('socket.io');
const db = require('./src/database');
const { evidencePath } = require('./src/runtimePaths');
const auth = require('./src/auth');
const SQLiteSessionStore = require('./src/sessionStore');
const { startAnomalyScanner } = require('./src/services/anomalyDetector');
const {
  startImageEmbeddingWorker,
  stopImageEmbeddingWorker
} = require('./src/services/imageEmbeddingWorker');
const matchingController = require('./src/routes/matchingController');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const sessionStore = new SQLiteSessionStore(db);
const sessionMiddleware = session({
  name: 'femis.sid',
  store: sessionStore,
  secret: process.env.SESSION_SECRET || 'development-only-session-secret',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 8 * 60 * 60 * 1000
  }
});

app.disable('x-powered-by');
app.set('trust proxy', parseTrustProxy(process.env.TRUST_PROXY));
app.get('/healthz', (req, res) => res.status(200).json({ status: 'ok', service: 'femis' }));

function clearSessionCookie(res) {
  res.clearCookie('femis.sid', {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction
  });
}

function landingPath(userId) {
  if (auth.hasPermission(userId, 'view_admin_dashboard')) return '/admin';
  if (auth.hasPermission(userId, 'view_cases')) return '/cases';
  if (auth.hasPermission(userId, 'compare_images')) return '/match';
  if (auth.hasPermission(userId, 'case_search')) return '/search';
  if (auth.hasPermission(userId, 'view_certified_holders')) return '/certified-holders';
  return '/cases';
}

// ─── Middleware ────────────────────────────────────────────────────────────────
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(express.json({ limit: '1mb' }));
app.use(sessionMiddleware);

// EJS with express-ejs-layouts style rendering
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Static files
app.use('/assets', express.static(path.join(__dirname, 'public/assets')));
app.use('/images', express.static(path.join(__dirname, 'public/images')));
app.get('/manifest.json', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(__dirname, 'public', 'manifest.json'));
});
app.get('/sw.js', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Service-Worker-Allowed', '/');
  res.sendFile(path.join(__dirname, 'public', 'sw.js'));
});
app.get('/offline.html', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(__dirname, 'public', 'offline.html'));
});
app.get('/assets/js/chart.umd.min.js', (req, res) => {
  const chartBundle = path.join(path.dirname(require.resolve('chart.js')), 'chart.umd.min.js');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.sendFile(chartBundle);
});

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self), geolocation=(self), microphone=()');
  res.setHeader('Cache-Control', 'no-store');
  next();
});

// Evidence file serving (authorized)
const evidenceDir = evidencePath;
app.get('/evidence-file/{*filepath}', auth.requirePermission('view_cases'), (req, res, next) => {
  const raw = Array.isArray(req.params.filepath) ? req.params.filepath.join('/') : (req.params.filepath || '');
  const absEvidenceDir = path.resolve(evidenceDir);
  const filePath = path.resolve(absEvidenceDir, raw);
  const relativePath = path.relative(absEvidenceDir, filePath);
  if (!relativePath || relativePath === '..' || relativePath.startsWith('..' + path.sep) || path.isAbsolute(relativePath)) {
    return res.status(404).send('File not found');
  }

  const storedPath = relativePath.split(path.sep).join('/');
  const record = db.prepare(`
    SELECT c.case_id, c.assigned_officer_id
    FROM evidence e JOIN cases c ON c.case_id = e.case_id
    WHERE e.photo_path = ? OR e.fingerprint_path = ?
    UNION
    SELECT c.case_id, c.assigned_officer_id
    FROM suspects s JOIN cases c ON c.case_id = s.case_id
    WHERE s.fingerprint_path = ?
    LIMIT 1
  `).get(storedPath, storedPath, storedPath);
  if (!record) return res.status(404).send('File not found');

  if (req.session.role === 'OFFICER') {
    const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
    if (!officer || record.assigned_officer_id !== officer.officer_id) {
      return res.status(403).send('Forbidden');
    }
  }

  let realPath;
  try {
    realPath = fs.realpathSync(filePath);
  } catch (error) {
    if (error.code === 'ENOENT') return res.status(404).send('File not found');
    return next(error);
  }
  const realRelativePath = path.relative(absEvidenceDir, realPath);
  if (realRelativePath === '..' || realRelativePath.startsWith('..' + path.sep) ||
      path.isAbsolute(realRelativePath) || !fs.statSync(realPath).isFile()) {
    return res.status(404).send('File not found');
  }
  res.sendFile(realPath, { headers: { 'Cache-Control': 'private, no-store' } });
});

// Make session & query available to all views + layout rendering helper
app.use((req, res, next) => {
  if (req.session && !req.session.csrf) {
    req.session.csrf = require('crypto').randomBytes(32).toString('hex');
  }
  res.locals.session = req.session || {};
  res.locals.query = req.query || {};
  res.locals.path = req.path;
  res.locals.csrfToken = req.session ? req.session.csrf : '';
  res.locals.activePage = '';
  res.locals.can = (permission) => Boolean(
    req.session?.uid && auth.hasPermission(req.session.uid, permission)
  );

  // Custom render that wraps pages in layout
  const originalRender = res.render.bind(res);
  res.render = function (view, options = {}) {
    // Merge locals
    const opts = { ...res.locals, ...options };
    // First render the page content
    app.render(view, opts, (err, pageHtml) => {
      if (err) return next(err);
      // Then render the layout with the page content as `body`
      opts.body = pageHtml;
      originalRender('layout', opts);
    });
  };
  next();
});

// ─── Auth Routes ──────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
  if (req.session?.uid) {
    return res.redirect(landingPath(req.session.uid));
  }
  res.redirect('/auth/login');
});

app.get('/auth/login', (req, res) => {
  if (req.session?.uid) return res.redirect('/');
  // Login page renders without the layout wrapper
  const originalRender = Object.getPrototypeOf(res).render.bind(res);
  const opts = { ...res.locals, session: {}, csrfToken: res.locals.csrfToken };
  
  app.render('auth/login', opts, (err, pageHtml) => {
    if (err) return res.status(500).send(auth.renderError(500, 'Server Error', 'The login page could not be loaded.'));
    opts.body = pageHtml;
    originalRender('layout', opts);
  });
});

const handleLogin = (req, res) => {
  const { username, password } = req.body;
  const result = auth.login(username, password, req.ip, req.headers['user-agent']);
  
  if (!result) {
    return res.redirect('/auth/login?error=Invalid+credentials');
  }
  if (result.locked) {
    return res.redirect('/auth/login?error=Account+locked.+Try+again+later.');
  }

  req.session.regenerate((err) => {
    if (err) return res.redirect('/auth/login?error=Session+error');
    req.session.uid = result.user_id;
    req.session.role = result.role;
    req.session.username = result.full_name;
    req.session.email = result.email;
    req.session.access_id = result.access_id;
    req.session.csrf = require('crypto').randomBytes(32).toString('hex');
    
    res.redirect(landingPath(result.user_id));
  });
};

app.post('/auth/login', auth.csrfProtection, auth.loginRateLimit, handleLogin);
app.post('/login', auth.csrfProtection, auth.loginRateLimit, handleLogin);

app.post('/auth/logout', auth.requireAuth, auth.csrfProtection, (req, res) => {
  auth.logout(req.session?.access_id, req.session?.uid, req.ip);
  req.session.destroy((error) => {
    if (error) return res.status(500).send(auth.renderError(500, 'Sign Out Failed', 'Your session could not be closed. Please try again.'));
    clearSessionCookie(res);
    res.redirect('/auth/login?success=Logged+out+successfully');
  });
});

app.get('/login', (req, res) => res.redirect('/auth/login'));

app.post('/auth/change-password', auth.requireAuth, auth.csrfProtection, (req, res) => {
  const { current_password, new_password, confirm_password } = req.body;
  if (typeof current_password !== 'string' || typeof new_password !== 'string') {
    return res.redirect((req.header('Referer') || '/') + '?error=All+fields+are+required');
  }
  if (typeof confirm_password !== 'string' || new_password !== confirm_password) {
    return res.redirect((req.header('Referer') || '/') + '?error=Passwords+do+not+match');
  }
  if (new_password.length < 12) {
    return res.redirect((req.header('Referer') || '/') + '?error=Password+must+be+at+least+12+characters');
  }

  const success = auth.changePassword(req.session.uid, current_password, new_password);
  if (!success) {
    return res.redirect((req.header('Referer') || '/') + '?error=Incorrect+current+password');
  }

  const userId = req.session.uid;
  auth.audit(userId, 'UPDATE', 'USER', userId, null, { action: 'change_password' }, req.ip);
  req.session.destroy((error) => {
    if (error) return res.status(500).send(auth.renderError(500, 'Password Updated', 'Your password changed, but the session could not be closed. Please sign in again.'));
    clearSessionCookie(res);
    res.redirect('/auth/login?success=Password+changed+successfully.+Sign+in+with+your+new+password.');
  });
});

// ─── Mount Routes ─────────────────────────────────────────────────────────────
app.use('/admin', require('./src/routes/admin'));
app.use('/cases', require('./src/routes/cases'));
app.use('/departments', require('./src/routes/departments'));
app.use('/match', matchingController.router);
app.use('/api', matchingController.apiRouter);
app.use('/certified-holders', require('./src/routes/certifiedHolders'));
app.use('/search', require('./src/routes/search'));
app.get('/map', auth.requirePermission('view_map'), (req, res) => {
  res.render('cases/map', { activePage: 'map' });
});

const httpServer = http.createServer(app);
const io = new Server(httpServer, {
  maxHttpBufferSize: 100 * 1024,
  serveClient: true
});
app.set('io', io);
io.engine.use(sessionMiddleware);
io.use((socket, next) => {
  const userId = socket.request.session?.uid;
  if (!userId || !auth.hasPermission(userId, 'view_cases')) {
    return next(new Error('Authentication required.'));
  }
  next();
});

function canJoinCaseRoom(socket, caseId) {
  const userId = socket.request.session?.uid;
  if (!userId || !auth.hasPermission(userId, 'view_cases')) return false;
  const caseData = db.prepare('SELECT case_id, assigned_officer_id FROM cases WHERE case_id = ?').get(caseId);
  if (!caseData) return false;
  if (socket.request.session.role !== 'OFFICER') return true;
  const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(userId);
  return Boolean(officer && officer.officer_id === caseData.assigned_officer_id);
}

io.on('connection', (socket) => {
  const joinedCases = new Set();
  socket.on('case:join', (value, acknowledge = () => {}) => {
    if (typeof acknowledge !== 'function') return;
    const caseId = Number(value);
    if (!Number.isSafeInteger(caseId) || caseId < 1 || !canJoinCaseRoom(socket, caseId)) {
      acknowledge({ ok: false });
      return;
    }
    const room = `case:${caseId}`;
    socket.join(room);
    joinedCases.add(caseId);
    acknowledge({ ok: true });
  });
  socket.on('case:leave', (value) => {
    const caseId = Number(value);
    if (!Number.isSafeInteger(caseId)) return;
    socket.leave(`case:${caseId}`);
    joinedCases.delete(caseId);
  });

  const authorizationCheck = setInterval(() => {
    const sessionId = socket.request.sessionID;
    sessionStore.get(sessionId, (error, storedSession) => {
      if (error) {
        console.error('Realtime session revalidation failed:', error);
        socket.disconnect(true);
        return;
      }
      if (!storedSession || storedSession.uid !== socket.request.session?.uid ||
          !auth.hasPermission(storedSession.uid, 'view_cases')) {
        socket.disconnect(true);
        return;
      }
      for (const caseId of joinedCases) {
        if (!canJoinCaseRoom(socket, caseId)) {
          socket.leave(`case:${caseId}`);
          joinedCases.delete(caseId);
        }
      }
    });
  }, 15000);
  authorizationCheck.unref();
  socket.on('disconnect', () => clearInterval(authorizationCheck));
});
sessionStore.on('destroy', (sessionId) => {
  for (const socket of io.sockets.sockets.values()) {
    if (socket.request.sessionID === sessionId) socket.disconnect(true);
  }
});

// ─── 404 ──────────────────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).send(auth.renderError(404, 'Page Not Found', 'The page you are looking for does not exist.'));
});

// ─── Error handler ────────────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).send(auth.renderError(413, 'Upload Too Large', 'The uploaded image exceeds the configured size limit.'));
  }
  if (err.message === 'Unsupported image format.') {
    return res.status(400).send(auth.renderError(400, 'Unsupported Image', 'Upload an image in a supported format.'));
  }
  if (typeof err.code === 'string' && err.code.startsWith('LIMIT_')) {
    return res.status(400).send(auth.renderError(400, 'Upload Limit Exceeded', 'The upload exceeded a configured limit.'));
  }
  if (err.status === 413 || err.type === 'entity.too.large') {
    return res.status(413).send(auth.renderError(413, 'Request Too Large', 'The submitted request exceeds the configured size limit.'));
  }
  res.status(500).send(auth.renderError(500, 'Server Error', 'Something went wrong. Please try again.'));
});

// ─── Start ────────────────────────────────────────────────────────────────────
function startServer() {
  startAnomalyScanner();
  startImageEmbeddingWorker();
  httpServer.listen(PORT, process.env.HOST || '0.0.0.0', () => {
    console.log(`FEMIS listening on port ${PORT}.`);
  });

  process.once('SIGINT', handleShutdownSignal);
  process.once('SIGTERM', handleShutdownSignal);
  return httpServer;
}

let stopPromise;
function stopServer() {
  if (stopPromise) return stopPromise;
  stopPromise = new Promise((resolve, reject) => {
    const closeResources = async () => {
      try {
        await Promise.all([
          stopImageEmbeddingWorker(),
          matchingController.closeMatchingPool()
        ]);
      } finally {
        sessionStore.close();
        db.close();
      }
    };

    if (!httpServer.listening) {
      closeResources().then(resolve, reject);
      return;
    }
    httpServer.close((error) => {
      if (error) {
        reject(error);
      } else {
        closeResources().then(resolve, reject);
      }
    });
  });
  return stopPromise;
}

function handleShutdownSignal() {
  stopServer().catch((error) => {
    console.error('Graceful shutdown failed:', error);
    process.exitCode = 1;
  });
}

if (require.main === module) startServer();

module.exports = { app, startServer, stopServer, sessionStore, httpServer, io };