'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const multer = require('multer');

const {
  normalizeUsername,
  validateUsername,
  validatePassword,
  sanitizeFilename,
  timingSafeTokenEqual,
  VaultSessionManager,
  LoginRateLimiter,
} = require('./auth');
const {
  InvalidPasswordError,
  TamperDetectedError,
  generateUserKeyBundle,
  unlockUserKeys,
  rewrapPrivateKeys,
  encryptFileRecord,
  verifyRecordSignature,
  verifyAndDecryptMetadata,
  verifyAndDecryptFile,
} = require('./cryptoCore');

function formatBytes(numBytes) {
  const n = Number(numBytes) || 0;
  if (n < 1024) return `${n} B`;
  let val = n;
  for (const unit of ['KB', 'MB', 'GB']) {
    val /= 1024;
    if (val < 1024 || unit === 'GB') return `${val.toFixed(1)} ${unit}`;
  }
  return `${n} B`;
}

function formatDate(value) {
  if (!value) return 'Never';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function formatMMSS(totalSeconds) {
  const s = Math.max(0, Math.floor(Number(totalSeconds) || 0));
  const mins = Math.floor(s / 60);
  const secs = s % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function hexPreview(buf, head = 12, tail = 8) {
  const raw = buf.toString('hex');
  if (buf.length <= head + tail) return raw;
  return `${raw.slice(0, head * 2)}…${raw.slice(-tail * 2)}`;
}

function getClientIp(req) {
  return req.ip || req.socket?.remoteAddress || 'local';
}

function createApp({ config, db }) {
  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }
  app.set('view engine', 'ejs');
  app.set('views', path.join(config.baseDir, 'views'));

  const sessions = new VaultSessionManager(config.sessionTimeoutSeconds);
  const rateLimiter = new LoginRateLimiter(db, config);
  const flashStore = new Map(); // token -> { messages, expiresAt }
  const anonCsrfStore = new Map(); // token -> expiresAt

  app.locals.formatBytes = formatBytes;
  app.locals.formatDate = formatDate;
  app.locals.formatMMSS = formatMMSS;
  app.locals.sessions = sessions;

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: config.maxFileSizeBytes,
      files: 1,
      fields: 5,
    },
  });

  app.use(express.urlencoded({ extended: false, limit: '256kb' }));
  app.use(cookieParser());

  // Strict offline-ready security headers
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    );
    next();
  });

  app.use('/static', express.static(path.join(config.baseDir, 'public'), { maxAge: 0 }));

  // Flash message helpers (stored server-side, never in URL or client cookie)
  function pushFlash(req, res, type, message) {
    let fid = req.cookies.sfv_flash;
    if (!fid || !flashStore.has(fid)) {
      fid = crypto.randomBytes(16).toString('base64url');
      res.cookie('sfv_flash', fid, {
        httpOnly: true,
        sameSite: 'Lax',
        secure: config.cookieSecure,
        path: '/',
      });
    }
    const existing = flashStore.get(fid)?.messages || [];
    existing.push({ type, message });
    flashStore.set(fid, { messages: existing, expiresAt: Date.now() + 60_000 });
  }

  function consumeFlashes(req, res) {
    const now = Date.now();
    for (const [k, v] of flashStore.entries()) {
      if (v.expiresAt < now) flashStore.delete(k);
    }
    const fid = req.cookies.sfv_flash;
    if (!fid) return [];
    const entry = flashStore.get(fid);
    flashStore.delete(fid);
    res.clearCookie('sfv_flash', { path: '/' });
    return entry ? entry.messages : [];
  }

  // Anonymous CSRF token (for login / register / admin login)
  function getAnonCsrf(req, res) {
    const now = Date.now();
    for (const [k, exp] of anonCsrfStore.entries()) {
      if (exp < now) anonCsrfStore.delete(k);
    }
    let token = req.cookies[config.anonCsrfCookieName];
    if (!token || !anonCsrfStore.has(token)) {
      token = crypto.randomBytes(32).toString('base64url');
      res.cookie(config.anonCsrfCookieName, token, {
        httpOnly: true,
        sameSite: 'Lax',
        secure: config.cookieSecure,
        path: '/',
      });
    }
    anonCsrfStore.set(token, now + 30 * 60_000);
    return token;
  }

  function verifyAnonCsrf(req) {
    const cookieToken = req.cookies[config.anonCsrfCookieName];
    const supplied = req.body?.csrf_token || req.get('X-CSRF-Token') || '';
    if (!cookieToken || !anonCsrfStore.has(cookieToken)) return false;
    return timingSafeTokenEqual(supplied, cookieToken);
  }

  function clearAnonCsrf(req, res) {
    const token = req.cookies[config.anonCsrfCookieName];
    if (token) anonCsrfStore.delete(token);
    res.clearCookie(config.anonCsrfCookieName, { path: '/' });
  }

  function verifySessionCsrf(req, session) {
    const supplied = req.body?.csrf_token || req.get('X-CSRF-Token') || '';
    return timingSafeTokenEqual(supplied, session.csrfToken);
  }

  function currentSession(req, { touch = true } = {}) {
    const sid = req.cookies[config.sessionCookieName];
    return sessions.get(sid, { touch });
  }

  function setSessionCookie(res, sessionId) {
    res.cookie(config.sessionCookieName, sessionId, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: config.cookieSecure,
      path: '/',
    });
  }

  function clearSessionCookie(res) {
    res.clearCookie(config.sessionCookieName, { path: '/' });
  }

  function requireAuth(req, res, next) {
    const hadCookie = Boolean(req.cookies[config.sessionCookieName]);
    const session = currentSession(req, { touch: true });
    if (!session) {
      clearSessionCookie(res);
      pushFlash(
        req,
        res,
        hadCookie ? 'warning' : 'info',
        hadCookie
          ? 'Your vault locked automatically after 10 minutes without activity to keep your files private.'
          : 'Please sign in to open your private vault.'
      );
      return res.redirect('/login');
    }
    req.vaultSession = session;
    res.locals.sessionUser = session.displayUsername;
    res.locals.sessionRole = session.role;
    res.locals.csrfToken = session.csrfToken;
    res.locals.remainingSeconds = sessions.remainingSeconds(session);
    next();
  }

  function requireAdmin(req, res, next) {
    const hadCookie = Boolean(req.cookies[config.sessionCookieName]);
    const session = currentSession(req, { touch: true });
    if (!session) {
      clearSessionCookie(res);
      pushFlash(
        req,
        res,
        hadCookie ? 'warning' : 'info',
        hadCookie
          ? 'Your admin session locked automatically after 10 minutes of inactivity.'
          : 'Please sign in with an administrator account.'
      );
      return res.redirect('/admin/login');
    }
    if (session.role !== 'admin') {
      return res.status(403).render('error', {
        title: 'Admin Access Only',
        code: 403,
        message: 'This area is reserved for vault administrators. Your private files remain safe in your vault.',
        flashes: consumeFlashes(req, res),
        isSignedIn: true,
        sessionUser: session.displayUsername,
        sessionRole: session.role,
        csrfToken: session.csrfToken,
        remainingSeconds: sessions.remainingSeconds(session),
        activeNav: '',
      });
    }
    req.vaultSession = session;
    res.locals.sessionUser = session.displayUsername;
    res.locals.sessionRole = session.role;
    res.locals.csrfToken = session.csrfToken;
    res.locals.remainingSeconds = sessions.remainingSeconds(session);
    next();
  }

  function renderError(res, req, code, title, message) {
    const session = currentSession(req, { touch: false });
    return res.status(code).render('error', {
      code,
      title,
      message,
      flashes: consumeFlashes(req, res),
      isSignedIn: Boolean(session),
      sessionUser: session?.displayUsername || null,
      sessionRole: session?.role || null,
      csrfToken: session?.csrfToken || null,
      remainingSeconds: session ? sessions.remainingSeconds(session) : 0,
      activeNav: '',
    });
  }

  async function inspectFileRow(row, session) {
    const rec = row.record;
    const entry = {
      fileId: rec.fileId,
      createdAt: rec.createdAt,
      cipherSize: rec.cipherSize,
      originalSize: null,
      filename: 'Hidden — file check failed',
      status: 'verified',
      statusLabel: 'Safe & Intact',
      statusDetail: 'This file matches its original encrypted seal and has not been altered.',
    };

    try {
      const hashed = await db.hashEncryptedBlob(row);
      if (!hashed) {
        entry.status = 'tampered';
        entry.statusLabel = 'Missing File';
        entry.statusDetail = 'The locked file is missing from storage.';
        return entry;
      }
      const metadata = verifyAndDecryptMetadata(rec, hashed.size, hashed.sha256, session.keys);
      entry.filename = metadata.filename;
      entry.originalSize = metadata.originalSize;
    } catch (err) {
      entry.status = 'tampered';
      entry.statusLabel = 'Changed / Blocked';
      entry.statusDetail = err.message || 'This file could not pass its safety check.';
    }
    return entry;
  }

  // -- Shared Sign-In Handler -------------------------------------------------

  async function handleSignIn(req, res, { adminOnly = false } = {}) {
    const loginView = adminOnly ? 'admin_login' : 'login';
    const failRedirect = adminOnly ? '/admin/login' : '/login';

    if (!verifyAnonCsrf(req)) {
      return renderError(
        res,
        req,
        403,
        'Session Expired',
        'Please refresh the page and try signing in again.'
      );
    }

    const rawUsername = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const usernameNorm = normalizeUsername(rawUsername);
    const clientIp = getClientIp(req);

    if (!usernameNorm || !password) {
      pushFlash(req, res, 'error', 'Please enter both your username and password.');
      return res.status(400).render(loginView, {
        csrfToken: getAnonCsrf(req, res),
        username: rawUsername,
        maxFailedLogins: config.maxFailedLogins,
        adminExists: (await db.countAdmins()) > 0,
        flashes: consumeFlashes(req, res),
      });
    }

    const lockedSeconds = await rateLimiter.checkLocked(usernameNorm, clientIp);
    if (lockedSeconds > 0) {
      const mins = Math.max(1, Math.ceil(lockedSeconds / 60));
      pushFlash(
        req,
        res,
        'error',
        `Too many wrong attempts. Sign-in is paused for about ${mins} minute(s) (${lockedSeconds}s left) to protect this account.`
      );
      return res.status(429).render(loginView, {
        csrfToken: getAnonCsrf(req, res),
        username: rawUsername,
        maxFailedLogins: config.maxFailedLogins,
        adminExists: (await db.countAdmins()) > 0,
        flashes: consumeFlashes(req, res),
      });
    }

    const user = await db.getUserByUsername(usernameNorm);
    if (!user) {
      const lockedFor = await rateLimiter.recordFailure(usernameNorm, clientIp);
      await db.logEvent({
        actorUsername: usernameNorm,
        eventType: lockedFor > 0 ? 'account_locked' : 'sign_in_failed',
        category: 'security',
        severity: lockedFor > 0 ? 'danger' : 'warning',
        summary:
          lockedFor > 0
            ? `Repeated failed sign-ins temporarily locked "${usernameNorm}".`
            : `Failed sign-in attempt for unknown username "${usernameNorm}".`,
        clientIp,
      });
      pushFlash(
        req,
        res,
        'error',
        lockedFor > 0
          ? `Too many wrong attempts. Sign-in is paused for ${Math.ceil(lockedFor / 60)} minute(s).`
          : 'That username or password did not match.'
      );
      return res.status(lockedFor > 0 ? 429 : 401).render(loginView, {
        csrfToken: getAnonCsrf(req, res),
        username: rawUsername,
        maxFailedLogins: config.maxFailedLogins,
        adminExists: (await db.countAdmins()) > 0,
        flashes: consumeFlashes(req, res),
      });
    }

    if (user.status !== 'active') {
      pushFlash(
        req,
        res,
        'error',
        'This account is currently paused by an administrator. Please contact your admin.'
      );
      return res.status(403).render(loginView, {
        csrfToken: getAnonCsrf(req, res),
        username: rawUsername,
        maxFailedLogins: config.maxFailedLogins,
        adminExists: (await db.countAdmins()) > 0,
        flashes: consumeFlashes(req, res),
      });
    }

    if (adminOnly && user.role !== 'admin') {
      await db.logEvent({
        actorUserId: user.id,
        actorUsername: user.displayUsername,
        eventType: 'admin_access_denied',
        category: 'security',
        severity: 'warning',
        summary: `Non-admin account "${user.displayUsername}" tried to sign into the Admin Console.`,
        clientIp,
      });
      pushFlash(req, res, 'error', 'This account does not have administrator access.');
      return res.status(403).render(loginView, {
        csrfToken: getAnonCsrf(req, res),
        username: rawUsername,
        maxFailedLogins: config.maxFailedLogins,
        adminExists: (await db.countAdmins()) > 0,
        flashes: consumeFlashes(req, res),
      });
    }

    let unlockedKeys;
    try {
      unlockedKeys = await unlockUserKeys(user.username, password, user.keys, config.scryptMaxMem);
    } catch (err) {
      if (err instanceof InvalidPasswordError) {
        const lockedFor = await rateLimiter.recordFailure(usernameNorm, clientIp);
        await db.logEvent({
          actorUserId: user.id,
          actorUsername: user.displayUsername,
          eventType: lockedFor > 0 ? 'account_locked' : 'sign_in_failed',
          category: 'security',
          severity: lockedFor > 0 ? 'danger' : 'warning',
          summary:
            lockedFor > 0
              ? `Account "${user.displayUsername}" temporarily locked after ${config.maxFailedLogins} wrong passwords.`
              : `Wrong password entered for "${user.displayUsername}".`,
          clientIp,
        });
        pushFlash(
          req,
          res,
          'error',
          lockedFor > 0
            ? `Too many wrong attempts. Sign-in is paused for ${Math.ceil(lockedFor / 60)} minute(s).`
            : 'That username or password did not match.'
        );
        return res.status(lockedFor > 0 ? 429 : 401).render(loginView, {
          csrfToken: getAnonCsrf(req, res),
          username: rawUsername,
          maxFailedLogins: config.maxFailedLogins,
          adminExists: (await db.countAdmins()) > 0,
          flashes: consumeFlashes(req, res),
        });
      }
      throw err;
    }

    await rateLimiter.clear(usernameNorm, clientIp);
    await db.touchLastLogin(user.id);

    const oldSid = req.cookies[config.sessionCookieName];
    if (oldSid) sessions.destroy(oldSid);

    const session = sessions.create({
      userId: user.id,
      usernameNorm: user.username,
      displayUsername: user.displayUsername,
      role: user.role,
      keys: unlockedKeys,
    });
    clearAnonCsrf(req, res);
    setSessionCookie(res, session.sessionId);

    await db.logEvent({
      actorUserId: user.id,
      actorUsername: user.displayUsername,
      eventType: adminOnly ? 'admin_sign_in' : 'sign_in',
      category: adminOnly ? 'admin' : 'account',
      severity: 'success',
      summary: adminOnly
        ? `Admin "${user.displayUsername}" opened the Admin Console.`
        : `"${user.displayUsername}" unlocked their private vault.`,
      clientIp,
    });

    pushFlash(
      req,
      res,
      'success',
      adminOnly
        ? `Welcome back, ${user.displayUsername}. Admin view is privacy-safe — user files stay unreadable.`
        : 'Welcome back! Your vault is unlocked and protected.'
    );
    return res.redirect(adminOnly ? '/admin' : failRedirect === '/admin/login' ? '/admin' : '/vault');
  }

  // -- Public Routes ----------------------------------------------------------

  app.get('/', (req, res) => {
    const session = currentSession(req, { touch: false });
    if (session) return res.redirect('/vault');
    return res.redirect('/login');
  });

  app.get('/login', (req, res) => {
    if (currentSession(req, { touch: false })) return res.redirect('/vault');
    if (req.query.locked === 'timeout') {
      pushFlash(
        req,
        res,
        'warning',
        'Your vault locked automatically after 10 minutes without activity to keep your files private.'
      );
    }
    return res.render('login', {
      csrfToken: getAnonCsrf(req, res),
      username: '',
      maxFailedLogins: config.maxFailedLogins,
      flashes: consumeFlashes(req, res),
    });
  });

  app.post('/login', (req, res) => handleSignIn(req, res, { adminOnly: false }));

  app.get('/register', (req, res) => {
    if (currentSession(req, { touch: false })) return res.redirect('/vault');
    return res.render('register', {
      csrfToken: getAnonCsrf(req, res),
      username: '',
      minPasswordLength: config.minPasswordLength,
      flashes: consumeFlashes(req, res),
    });
  });

  app.post('/register', async (req, res) => {
    if (currentSession(req, { touch: false })) return res.redirect('/vault');
    if (!verifyAnonCsrf(req)) {
      return renderError(
        res,
        req,
        403,
        'Session Expired',
        'Please refresh the page and try creating your account again.'
      );
    }

    const rawUsername = String(req.body.username || '');
    const password = String(req.body.password || '');
    const confirmPassword = String(req.body.confirm_password || '');

    const userCheck = validateUsername(rawUsername);
    if (!userCheck.ok) {
      pushFlash(req, res, 'error', userCheck.message);
      return res.status(400).render('register', {
        csrfToken: getAnonCsrf(req, res),
        username: rawUsername.trim(),
        minPasswordLength: config.minPasswordLength,
        flashes: consumeFlashes(req, res),
      });
    }

    const displayUsername = userCheck.value;
    const usernameNorm = normalizeUsername(displayUsername);

    const pwCheck = validatePassword(password, config.minPasswordLength, config.maxPasswordLength);
    if (!pwCheck.ok) {
      pushFlash(req, res, 'error', pwCheck.message);
      return res.status(400).render('register', {
        csrfToken: getAnonCsrf(req, res),
        username: displayUsername,
        minPasswordLength: config.minPasswordLength,
        flashes: consumeFlashes(req, res),
      });
    }

    if (password !== confirmPassword) {
      pushFlash(req, res, 'error', 'Both password fields need to match.');
      return res.status(400).render('register', {
        csrfToken: getAnonCsrf(req, res),
        username: displayUsername,
        minPasswordLength: config.minPasswordLength,
        flashes: consumeFlashes(req, res),
      });
    }

    if (await db.getUserByUsername(usernameNorm)) {
      pushFlash(req, res, 'error', 'That username is already taken. Please try another.');
      return res.status(409).render('register', {
        csrfToken: getAnonCsrf(req, res),
        username: displayUsername,
        minPasswordLength: config.minPasswordLength,
        flashes: consumeFlashes(req, res),
      });
    }

    const bundle = await generateUserKeyBundle(usernameNorm, password, config);
    const userId = await db.createUser({
      usernameNorm,
      displayUsername,
      role: 'user',
      bundle,
    });
    const unlockedKeys = await unlockUserKeys(usernameNorm, password, bundle, config.scryptMaxMem);

    const session = sessions.create({
      userId,
      usernameNorm,
      displayUsername,
      role: 'user',
      keys: unlockedKeys,
    });
    clearAnonCsrf(req, res);
    setSessionCookie(res, session.sessionId);

    await db.logEvent({
      actorUserId: userId,
      actorUsername: displayUsername,
      eventType: 'account_created',
      category: 'account',
      severity: 'success',
      summary: `New private vault created for "${displayUsername}".`,
      clientIp: getClientIp(req),
    });

    pushFlash(
      req,
      res,
      'success',
      'Your private vault is ready! Personal digital locks were created just for you.'
    );
    return res.redirect('/vault');
  });

  app.get('/healthz', (_req, res) => {
    res.json({ ok: true, app: 'kavach', storage: config.storageBackend });
  });

  app.get('/api/session/status', (req, res) => {
    const session = currentSession(req, { touch: false });
    if (!session) {
      return res.json({ authenticated: false, remaining_seconds: 0 });
    }
    return res.json({
      authenticated: true,
      remaining_seconds: sessions.remainingSeconds(session),
    });
  });

  app.post('/lock', requireAuth, async (req, res) => {
    const session = req.vaultSession;
    if (!verifySessionCsrf(req, session)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }
    sessions.destroy(session.sessionId);
    clearSessionCookie(res);
    await db.logEvent({
      actorUserId: session.userId,
      actorUsername: session.displayUsername,
      eventType: 'vault_locked',
      category: 'account',
      severity: 'info',
      summary: `"${session.displayUsername}" locked their vault.`,
      clientIp: getClientIp(req),
    });
    pushFlash(req, res, 'info', 'Your vault is now locked. All unlocked keys were cleared from memory.');
    return res.redirect('/login');
  });

  // -- User Vault Routes ------------------------------------------------------

  app.get('/vault', requireAuth, async (req, res) => {
    const session = req.vaultSession;
    const rows = await db.listFilesForUser(session.userId);
    const files = [];
    for (const row of rows) {
      files.push(await inspectFileRow(row, session));
    }

    const totalCipherBytes = files.reduce((acc, f) => acc + f.cipherSize, 0);
    const verifiedCount = files.filter((f) => f.status === 'verified').length;
    const tamperedCount = files.length - verifiedCount;

    return res.render('vault', {
      files,
      totalFiles: files.length,
      totalCipherBytes,
      verifiedCount,
      tamperedCount,
      maxFileMb: Math.round(config.maxFileSizeBytes / (1024 * 1024)),
      flashes: consumeFlashes(req, res),
      activeNav: 'vault',
    });
  });

  app.post('/upload', requireAuth, (req, res, next) => {
    upload.single('file')(req, res, (err) => {
      if (err) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          const maxMb = Math.round(config.maxFileSizeBytes / (1024 * 1024));
          pushFlash(req, res, 'error', `Please pick a file that is ${maxMb} MB or smaller.`);
          return res.redirect('/vault');
        }
        pushFlash(req, res, 'error', 'Could not read the uploaded file. Please try again.');
        return res.redirect('/vault');
      }
      next();
    });
  }, async (req, res) => {
    const session = req.vaultSession;
    if (!verifySessionCsrf(req, session)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }

    if (!req.file) {
      pushFlash(req, res, 'error', 'Please choose a file to lock and save.');
      return res.redirect('/vault');
    }

    const safeName = sanitizeFilename(req.file.originalname);
    const plaintext = req.file.buffer;
    const fileId = crypto.randomBytes(16).toString('hex');

    const { record, ciphertextBlob } = encryptFileRecord({
      fileId,
      userId: session.userId,
      filename: safeName,
      contentType: req.file.mimetype || 'application/octet-stream',
      plaintext,
      keys: session.keys,
      config,
    });

    await db.saveEncryptedFile(record, ciphertextBlob);
    await db.logEvent({
      actorUserId: session.userId,
      actorUsername: session.displayUsername,
      eventType: 'file_added',
      category: 'file',
      severity: 'success',
      summary: `"${session.displayUsername}" added a locked file (${formatBytes(record.cipherSize)} encrypted).`,
      clientIp: getClientIp(req),
    });

    pushFlash(
      req,
      res,
      'success',
      `"${safeName}" is safely locked! Both its contents and name are hidden on disk.`
    );
    return res.redirect('/vault');
  });

  app.get('/files/:fileId/download', requireAuth, async (req, res) => {
    const session = req.vaultSession;
    const row = await db.getFileForUser(req.params.fileId, session.userId);
    if (!row) {
      return renderError(res, req, 404, 'File Not Found', 'We could not find that file in your vault.');
    }

    const ciphertextBlob = await db.readEncryptedBlob(row);
    if (!ciphertextBlob) {
      await db.logEvent({
        actorUserId: session.userId,
        actorUsername: session.displayUsername,
        eventType: 'tamper_blocked',
        category: 'security',
        severity: 'danger',
        summary: `Blocked download for missing blob (${row.record.fileId.slice(0, 8)}…).`,
        clientIp: getClientIp(req),
      });
      return renderError(
        res,
        req,
        409,
        'Download Blocked for Your Safety',
        'This file is missing from encrypted storage, so nothing was downloaded.'
      );
    }

    try {
      const { plaintext, metadata } = verifyAndDecryptFile(row.record, ciphertextBlob, session.keys);
      const downloadName = sanitizeFilename(metadata.filename);
      await db.logEvent({
        actorUserId: session.userId,
        actorUsername: session.displayUsername,
        eventType: 'file_downloaded',
        category: 'file',
        severity: 'info',
        summary: `"${session.displayUsername}" verified and downloaded a file.`,
        clientIp: getClientIp(req),
      });
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="${downloadName.replace(/["\\\r\n]/g, '_')}"; filename*=UTF-8''${encodeURIComponent(downloadName)}`
      );
      return res.send(plaintext);
    } catch (err) {
      if (err instanceof TamperDetectedError) {
        await db.logEvent({
          actorUserId: session.userId,
          actorUsername: session.displayUsername,
          eventType: 'tamper_blocked',
          category: 'security',
          severity: 'danger',
          summary: `Blocked tampered download for "${session.displayUsername}" (${row.record.fileId.slice(0, 8)}…).`,
          clientIp: getClientIp(req),
        });
        return renderError(
          res,
          req,
          409,
          'Download Blocked — File Was Changed',
          `${err.message} No data was released.`
        );
      }
      throw err;
    }
  });

  app.get('/files/:fileId/inspect', requireAuth, async (req, res) => {
    const session = req.vaultSession;
    const row = await db.getFileForUser(req.params.fileId, session.userId);
    if (!row) return res.status(404).json({ error: 'File not found.' });

    const rec = row.record;
    let status = 'verified';
    let detail = 'Digital seal matches — this file has not been altered since upload.';

    try {
      const hashed = await db.hashEncryptedBlob(row);
      if (!hashed) {
        status = 'tampered';
        detail = 'Locked file is missing from storage.';
      } else {
        verifyRecordSignature(rec, hashed.size, hashed.sha256, session.keys.edPublicKey);
      }
    } catch (err) {
      status = 'tampered';
      detail = err.message;
    }

    return res.json({
      file_id: rec.fileId,
      version: `SFV-REC-V${rec.version}`,
      created_at: rec.createdAt,
      cipher_size: rec.cipherSize,
      cipher_size_human: formatBytes(rec.cipherSize),
      cipher_sha256: rec.cipherSha256.toString('hex'),
      content_nonce: rec.contentNonce.toString('hex'),
      meta_nonce: rec.metaNonce.toString('hex'),
      wrapped_key_bytes: rec.wrappedKey.length,
      wrapped_key_preview: hexPreview(rec.wrappedKey, 16, 12),
      signature_bytes: rec.signature.length,
      signature_preview: hexPreview(rec.signature, 16, 12),
      status,
      status_detail: detail,
      algorithms: {
        kdf: 'scrypt (RFC 7914) — protects your account keys',
        content: 'AES-256-GCM (NIST SP 800-38D) — locks file & filename',
        key_wrap: 'RSA-3072-OAEP-SHA256 (RFC 8017) — locks each file key',
        signature: 'Ed25519 (RFC 8032) — tamper-evident digital seal',
      },
    });
  });

  app.post('/files/:fileId/delete', requireAuth, async (req, res) => {
    const session = req.vaultSession;
    if (!verifySessionCsrf(req, session)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }

    const deleted = await db.deleteFileForUser(req.params.fileId, session.userId);
    if (!deleted) {
      return renderError(res, req, 404, 'File Not Found', 'That file is no longer in your vault.');
    }

    await db.logEvent({
      actorUserId: session.userId,
      actorUsername: session.displayUsername,
      eventType: 'file_deleted',
      category: 'file',
      severity: 'info',
      summary: `"${session.displayUsername}" permanently deleted a locked file.`,
      clientIp: getClientIp(req),
    });

    pushFlash(req, res, 'info', 'The file and its encrypted backup were permanently removed.');
    return res.redirect('/vault');
  });

  app.get('/change-password', requireAuth, async (req, res) => {
    const user = await db.getUserById(req.vaultSession.userId);
    if (!user) {
      sessions.destroy(req.vaultSession.sessionId);
      clearSessionCookie(res);
      return res.redirect('/login');
    }
    return res.render('change_password', {
      minPasswordLength: config.minPasswordLength,
      passwordChangedAt: user.passwordChangedAt,
      flashes: consumeFlashes(req, res),
      activeNav: 'password',
    });
  });

  app.post('/change-password', requireAuth, async (req, res) => {
    const session = req.vaultSession;
    if (!verifySessionCsrf(req, session)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }

    const user = await db.getUserById(session.userId);
    if (!user) {
      sessions.destroy(session.sessionId);
      clearSessionCookie(res);
      return res.redirect('/login');
    }

    const currentPassword = String(req.body.current_password || '');
    const newPassword = String(req.body.new_password || '');
    const confirmPassword = String(req.body.confirm_password || '');

    let unlockedKeys;
    try {
      unlockedKeys = await unlockUserKeys(user.username, currentPassword, user.keys, config.scryptMaxMem);
    } catch {
      pushFlash(req, res, 'error', 'Your current password did not match.');
      return res.status(401).render('change_password', {
        minPasswordLength: config.minPasswordLength,
        passwordChangedAt: user.passwordChangedAt,
        flashes: consumeFlashes(req, res),
        activeNav: 'password',
      });
    }

    const pwCheck = validatePassword(newPassword, config.minPasswordLength, config.maxPasswordLength);
    if (!pwCheck.ok) {
      pushFlash(req, res, 'error', pwCheck.message);
      return res.status(400).render('change_password', {
        minPasswordLength: config.minPasswordLength,
        passwordChangedAt: user.passwordChangedAt,
        flashes: consumeFlashes(req, res),
        activeNav: 'password',
      });
    }

    if (newPassword !== confirmPassword) {
      pushFlash(req, res, 'error', 'Both new password fields need to match.');
      return res.status(400).render('change_password', {
        minPasswordLength: config.minPasswordLength,
        passwordChangedAt: user.passwordChangedAt,
        flashes: consumeFlashes(req, res),
        activeNav: 'password',
      });
    }

    if (newPassword === currentPassword) {
      pushFlash(req, res, 'error', 'Please choose a new password different from your current one.');
      return res.status(400).render('change_password', {
        minPasswordLength: config.minPasswordLength,
        passwordChangedAt: user.passwordChangedAt,
        flashes: consumeFlashes(req, res),
        activeNav: 'password',
      });
    }

    const updatedBundle = await rewrapPrivateKeys(user.username, unlockedKeys, newPassword, config);
    await db.updateUserWrappedKeys(user.id, updatedBundle);
    sessions.destroyUserSessions(user.id, { keepSessionId: session.sessionId });

    await db.logEvent({
      actorUserId: user.id,
      actorUsername: user.displayUsername,
      eventType: 'password_changed',
      category: 'account',
      severity: 'success',
      summary: `"${user.displayUsername}" updated their password (stored files untouched).`,
      clientIp: getClientIp(req),
    });

    pushFlash(
      req,
      res,
      'success',
      'Password updated! All your saved files stay safely locked without needing re-encryption.'
    );
    return res.redirect('/vault');
  });

  // -- Admin Routes (Privacy-Safe: NO filenames, NO contents, NO keys!) -------

  app.get('/admin/login', async (req, res) => {
    const session = currentSession(req, { touch: false });
    if (session && session.role === 'admin') return res.redirect('/admin');

    return res.render('admin_login', {
      csrfToken: getAnonCsrf(req, res),
      username: '',
      maxFailedLogins: config.maxFailedLogins,
      adminExists: (await db.countAdmins()) > 0,
      flashes: consumeFlashes(req, res),
    });
  });

  app.post('/admin/login', (req, res) => handleSignIn(req, res, { adminOnly: true }));

  app.get('/admin', requireAdmin, async (req, res) => {
    const category = String(req.query.category || 'all');
    const [overview, users, encryptedFiles, lockouts, auditLogs] = await Promise.all([
      db.getAdminOverview(),
      db.listAdminUsers(),
      db.listAdminFiles(50),
      db.listActiveLockouts(),
      db.listAuditLogs({ category, limit: 60 }),
    ]);

    return res.render('admin', {
      overview: {
        ...overview,
        activeSessionsNow: sessions.countActiveUsers(),
      },
      users,
      encryptedFiles,
      lockouts,
      auditLogs,
      selectedCategory: category,
      currentAdminId: req.vaultSession.userId,
      flashes: consumeFlashes(req, res),
      activeNav: 'admin',
    });
  });

  app.post('/admin/users/:userId/toggle-status', requireAdmin, async (req, res) => {
    const admin = req.vaultSession;
    if (!verifySessionCsrf(req, admin)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }

    const targetId = Number(req.params.userId);
    if (!Number.isInteger(targetId) || targetId <= 0) {
      pushFlash(req, res, 'error', 'Invalid account selected.');
      return res.redirect('/admin');
    }
    if (targetId === admin.userId) {
      pushFlash(req, res, 'warning', 'You cannot pause your own admin account.');
      return res.redirect('/admin');
    }

    const target = await db.getUserById(targetId);
    if (!target) {
      pushFlash(req, res, 'error', 'Account not found.');
      return res.redirect('/admin');
    }

    const nextStatus = target.status === 'active' ? 'suspended' : 'active';
    await db.setUserStatus(target.id, nextStatus);
    if (nextStatus === 'suspended') {
      sessions.destroyUserSessions(target.id);
    }

    await db.logEvent({
      actorUserId: admin.userId,
      actorUsername: admin.displayUsername,
      eventType: nextStatus === 'suspended' ? 'admin_suspended_user' : 'admin_reactivated_user',
      category: 'admin',
      severity: nextStatus === 'suspended' ? 'warning' : 'success',
      summary: `Admin "${admin.displayUsername}" ${nextStatus === 'suspended' ? 'paused' : 'reactivated'} account "${target.displayUsername}".`,
      clientIp: getClientIp(req),
    });

    pushFlash(
      req,
      res,
      nextStatus === 'suspended' ? 'warning' : 'success',
      `Account "${target.displayUsername}" is now ${nextStatus === 'suspended' ? 'paused and signed out' : 'active again'}.`
    );
    return res.redirect('/admin');
  });

  app.post('/admin/users/:userId/unlock', requireAdmin, async (req, res) => {
    const admin = req.vaultSession;
    if (!verifySessionCsrf(req, admin)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }

    const target = await db.getUserById(Number(req.params.userId));
    if (!target) {
      pushFlash(req, res, 'error', 'Account not found.');
      return res.redirect('/admin');
    }

    const cleared = await db.clearLockoutsForUsername(target.username);
    await db.logEvent({
      actorUserId: admin.userId,
      actorUsername: admin.displayUsername,
      eventType: 'admin_unlocked_login',
      category: 'admin',
      severity: 'info',
      summary: `Admin "${admin.displayUsername}" cleared sign-in lock for "${target.displayUsername}".`,
      clientIp: getClientIp(req),
    });

    pushFlash(
      req,
      res,
      'success',
      cleared > 0
        ? `Sign-in pause cleared for "${target.displayUsername}".`
        : `"${target.displayUsername}" had no active sign-in lock.`
    );
    return res.redirect('/admin');
  });

  app.post('/admin/lockouts/clear', requireAdmin, async (req, res) => {
    const admin = req.vaultSession;
    if (!verifySessionCsrf(req, admin)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }
    const usernameNorm = normalizeUsername(req.body.username || '');
    if (!usernameNorm) {
      pushFlash(req, res, 'error', 'Missing username.');
      return res.redirect('/admin');
    }
    await db.clearLockoutsForUsername(usernameNorm);
    await db.logEvent({
      actorUserId: admin.userId,
      actorUsername: admin.displayUsername,
      eventType: 'admin_unlocked_login',
      category: 'admin',
      severity: 'info',
      summary: `Admin "${admin.displayUsername}" cleared failed sign-in pause for "${usernameNorm}".`,
      clientIp: getClientIp(req),
    });
    pushFlash(req, res, 'success', `Cleared sign-in pause for "${usernameNorm}".`);
    return res.redirect('/admin');
  });

  app.post('/admin/users/:userId/delete', requireAdmin, async (req, res) => {
    const admin = req.vaultSession;
    if (!verifySessionCsrf(req, admin)) {
      return renderError(res, req, 403, 'Blocked for Safety', 'Invalid security token.');
    }

    const targetId = Number(req.params.userId);
    if (targetId === admin.userId) {
      pushFlash(req, res, 'warning', 'You cannot delete your own admin account while signed in.');
      return res.redirect('/admin');
    }

    const target = await db.getUserById(targetId);
    if (!target) {
      pushFlash(req, res, 'error', 'Account not found.');
      return res.redirect('/admin');
    }

    sessions.destroyUserSessions(target.id);
    await db.deleteUserAndBlobs(target.id);

    await db.logEvent({
      actorUserId: admin.userId,
      actorUsername: admin.displayUsername,
      eventType: 'admin_deleted_user',
      category: 'admin',
      severity: 'danger',
      summary: `Admin "${admin.displayUsername}" permanently deleted account "${target.displayUsername}" and its encrypted files.`,
      clientIp: getClientIp(req),
    });

    pushFlash(req, res, 'info', `Account "${target.displayUsername}" and its encrypted files were permanently removed.`);
    return res.redirect('/admin');
  });

  // 404 & Error Handlers
  app.use((req, res) => {
    renderError(res, req, 404, 'Page Not Found', 'We could not find the page you were looking for.');
  });

  app.use((err, req, res, _next) => {
    console.error('Unhandled error:', err.message);
    renderError(
      res,
      req,
      500,
      'Something Went Wrong',
      'An unexpected error happened. No unverified file data was released.'
    );
  });

  return app;
}

module.exports = { createApp, formatBytes };
