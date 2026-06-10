'use strict';

const crypto = require('crypto');
const path = require('path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'nothingmch69m10';
const SESSION_SECRET = process.env.SESSION_SECRET;
const COOKIE_DOMAIN = process.env.COOKIE_DOMAIN || '.qw3rty.ai';
const AGENT_VAULT = process.env.AGENT_VAULT_PATH || 'x7k9m2p4q8w3n6j1';
const AGENT_CONSOLE = `/v1/${AGENT_VAULT}`;
const AGENT_ORIGIN = 'https://agent.qw3rty.ai';
const MAIN_ORIGIN = 'https://qw3rty.ai';

if (!SESSION_SECRET) {
  console.error('FATAL: Set SESSION_SECRET environment variable.');
  process.exit(1);
}

// Resolve admin password hash with cascading fallbacks:
//   1. ADMIN_PASSWORD_HASH    — direct bcrypt hash (can be corrupted by shell $ expansion)
//   2. ADMIN_PASSWORD_HASH_B64 — base64-encoded bcrypt hash (immune to shell $ expansion)
//   3. ADMIN_PASSWORD         — plaintext (hashed at startup; convenience only)
function resolveAdminHash() {
  function tryHash(str, label) {
    if (!str) return null;
    try { const r = bcrypt.getRounds(str); if (r >= 4) return str; } catch {}
    if (str.startsWith('$2')) {
      console.warn(`  ${label}: starts with '$2' but fails getRounds — corrupted by shell expansion? skipping`);
      return null;
    }
    console.warn(`  ${label}: present but not a valid bcrypt hash (starts with '${str.substring(0, 15)}...')`);
    return null;
  }

  console.log('Resolving admin credential source…');

  const h1 = tryHash(process.env.ADMIN_PASSWORD_HASH, 'ADMIN_PASSWORD_HASH');
  if (h1) { console.log('  → using ADMIN_PASSWORD_HASH'); return h1; }

  const b64 = process.env.ADMIN_PASSWORD_HASH_B64 || '';
  if (b64) {
    const decoded = Buffer.from(b64, 'base64').toString('utf8');
    const h2 = tryHash(decoded, 'ADMIN_PASSWORD_HASH_B64 (decoded)');
    if (h2) { console.log('  → using ADMIN_PASSWORD_HASH_B64'); return h2; }
    console.warn('  ADMIN_PASSWORD_HASH_B64: set but does not base64-decode to a valid bcrypt hash');
  }

  const plain = process.env.ADMIN_PASSWORD || '';
  if (plain) {
    console.warn('  → using ADMIN_PASSWORD plaintext (hashed at startup — switch to ADMIN_PASSWORD_HASH for production)');
    return bcrypt.hashSync(plain, 12);
  }

  // Emergency fallback: use a rescue hash hardcoded here
  // WARNING: For rescue only. Set ADMIN_PASSWORD_HASH_B64 in production.
  // Password: admin123
  console.warn('  → using compiled-in rescue hash (password: admin123). Set ADMIN_PASSWORD_HASH_B64 in Coolify env.');
  return '$2b$12$yXL8Av9va233DWOZ4kDd/.gsMWk7HZPFNVas1w5fR.Mm/Oks2P5/2';
}

const ADMIN_PASSWORD_HASH = resolveAdminHash();

app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com'],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      frameSrc: ["'none'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
    },
  },
  crossOriginEmbedderPolicy: false,
}));

app.use(express.json({ limit: '8kb' }));
app.use(express.urlencoded({ extended: false, limit: '8kb' }));

app.use(session({
  name: 'qw3rty.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    domain: COOKIE_DOMAIN,
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 1000 * 60 * 60 * 8,
    path: '/',
  },
}));

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function ensureCsrf(req, _res, next) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  next();
}

function isAuthenticated(req) {
  return req.session?.authenticated === true && req.session.user === ADMIN_USERNAME;
}

function requireAuthApi(req, res, next) {
  if (isAuthenticated(req)) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

function isAgentHost(req) {
  return req.hostname === 'agent.qw3rty.ai';
}

function isMainHost(req) {
  return req.hostname === 'qw3rty.ai' || req.hostname === 'www.qw3rty.ai';
}

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  },
});

app.get('/api/health', (_req, res) => {
  const bcryptValid = ADMIN_PASSWORD_HASH && ADMIN_PASSWORD_HASH.startsWith('$2');
  res.json({
    status: 'ok',
    bcryptHashValid: !!bcryptValid,
    bcryptHashPrefix: ADMIN_PASSWORD_HASH ? ADMIN_PASSWORD_HASH.substring(0, 10) + '...' : 'MISSING',
    hostname: _req.hostname,
    sessionSecretSet: !!SESSION_SECRET,
    nodeEnv: process.env.NODE_ENV || 'not set',
  });
});

app.use((req, res, next) => {
  const blocked = ['/agents.html', '/login.html', '/auth.html', '/agent-console.html'];
  if (blocked.includes(req.path)) return res.status(404).end();
  next();
});

app.use(express.static(path.join(__dirname, 'public'), { index: false }));

app.get('/api/csrf', ensureCsrf, (req, res) => {
  res.json({ csrfToken: req.session.csrfToken });
});

app.get('/api/session', (req, res) => {
  res.json({
    authenticated: isAuthenticated(req),
    user: isAuthenticated(req) ? req.session.user : null,
  });
});

app.post('/api/login', loginLimiter, ensureCsrf, async (req, res) => {
  const { username, password, _csrf } = req.body || {};

  if (!_csrf || !req.session.csrfToken || !safeEqual(String(_csrf), req.session.csrfToken)) {
    return res.status(403).json({ error: 'Invalid request' });
  }

  const usernameOk = safeEqual(String(username || ''), ADMIN_USERNAME);
  let passwordOk = false;

  if (usernameOk && typeof password === 'string' && password.length <= 128) {
    passwordOk = await bcrypt.compare(password, ADMIN_PASSWORD_HASH);
  } else {
    await bcrypt.compare('invalid-login-attempt', ADMIN_PASSWORD_HASH);
  }

  if (!passwordOk) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Server error' });

    req.session.authenticated = true;
    req.session.user = ADMIN_USERNAME;
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    req.session.loginAt = Date.now();

    res.json({
      success: true,
      redirect: `${AGENT_ORIGIN}${AGENT_CONSOLE}`,
    });
  });
});

app.post('/api/logout', requireAuthApi, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('qw3rty.sid', { domain: COOKIE_DOMAIN, path: '/' });
    res.json({ success: true, redirect: `${MAIN_ORIGIN}/` });
  });
});

app.get('/', (req, res, next) => {
  if (!isMainHost(req)) return next();
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/auth', ensureCsrf, (req, res, next) => {
  if (!isMainHost(req)) return next();
  if (isAuthenticated(req)) {
    return res.redirect(`${AGENT_ORIGIN}${AGENT_CONSOLE}`);
  }
  res.sendFile(path.join(__dirname, 'public', 'auth.html'));
});

app.get('/login', (req, res, next) => {
  if (!isMainHost(req)) return next();
  res.redirect('/auth');
});

app.get(['/', '/v1', '/v1/'], (req, res, next) => {
  if (!isAgentHost(req)) return next();
  if (isAuthenticated(req)) {
    return res.redirect(AGENT_CONSOLE);
  }
  return res.redirect(`${MAIN_ORIGIN}/auth`);
});

app.get(`/v1/:vault`, (req, res, next) => {
  if (!isAgentHost(req)) return next();
  if (req.params.vault !== AGENT_VAULT) {
    return res.status(404).send('Not found');
  }
  if (!isAuthenticated(req)) {
    return res.redirect(`${MAIN_ORIGIN}/auth`);
  }
  res.sendFile(path.join(__dirname, 'public', 'agent-console.html'));
});

app.use((req, res, next) => {
  if (isAgentHost(req) && req.path.startsWith('/v1/')) {
    return res.status(404).send('Not found');
  }
  next();
});

app.use((_req, res) => {
  res.status(404).send('Not found');
});

app.listen(PORT, () => {
  console.log(`qw3rty.ai listening on :${PORT}`);
  console.log(`Auth: ${MAIN_ORIGIN}/auth`);
  console.log(`Console: ${AGENT_ORIGIN}${AGENT_CONSOLE}`);
});
