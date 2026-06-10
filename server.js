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
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_PASSWORD_HASH || !SESSION_SECRET) {
  console.error('FATAL: Set ADMIN_PASSWORD_HASH and SESSION_SECRET environment variables.');
  process.exit(1);
}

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
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 1000 * 60 * 60 * 8,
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

function requireAuth(req, res, next) {
  if (req.session?.authenticated === true && req.session.user === ADMIN_USERNAME) {
    return next();
  }
  return res.redirect('/login');
}

function requireAuthApi(req, res, next) {
  if (req.session?.authenticated === true && req.session.user === ADMIN_USERNAME) {
    return next();
  }
  return res.status(401).json({ error: 'Unauthorized' });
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

app.use((req, res, next) => {
  if (req.path === '/agents.html') return res.status(404).end();
  next();
});

app.use(express.static(path.join(__dirname, 'public'), { index: false }));

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/login', ensureCsrf, (req, res) => {
  if (req.session.authenticated) return res.redirect('/agents');
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/agents', requireAuth, (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agents.html'));
});

app.get('/api/csrf', ensureCsrf, (req, res) => {
  res.json({ csrfToken: req.session.csrfToken });
});

app.get('/api/session', (req, res) => {
  res.json({
    authenticated: req.session?.authenticated === true,
    user: req.session?.authenticated ? req.session.user : null,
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

  const oldCsrf = req.session.csrfToken;
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Server error' });

    req.session.authenticated = true;
    req.session.user = ADMIN_USERNAME;
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    req.session.loginAt = Date.now();

    res.json({ success: true, redirect: '/agents' });
  });
});

app.post('/api/logout', requireAuthApi, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('qw3rty.sid');
    res.json({ success: true, redirect: '/' });
  });
});

app.use((_req, res) => {
  res.status(404).send('Not found');
});

app.listen(PORT, () => {
  console.log(`qw3rty.ai listening on port ${PORT}`);
});
