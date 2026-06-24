'use strict';

require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const nodemailer = require('nodemailer');
const twilio = require('twilio');
const statusStore = require('./status_store');

const app = express();
statusStore.init().catch(err => console.error('[Status Engine] Init failed:', err));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'super_jwt_secret_key_2026';

// ─── RATE LIMITER & PASSWORD SECURITY HELPERS ───
class SimpleRateLimiter {
  constructor(limit, windowMs) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.hits = new Map();
  }

  middleware() {
    return (req, res, next) => {
      const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
      const now = Date.now();
      
      if (!this.hits.has(ip)) {
        this.hits.set(ip, []);
      }
      
      // Filter out hits outside the window
      let userHits = this.hits.get(ip).filter(timestamp => now - timestamp < this.windowMs);
      
      if (userHits.length >= this.limit) {
        return res.status(429).json({ error: 'Too many requests. Please try again later.' });
      }
      
      userHits.push(now);
      this.hits.set(ip, userHits);
      next();
    };
  }
}

// Instantiate rate limiters:
// - Auth limiter: max 30 requests per 15 minutes per IP for login/register/recovery
const authLimiter = new SimpleRateLimiter(30, 15 * 60 * 1000).middleware();
// - Password check limiter: max 60 requests per 15 minutes per IP
const pwdCheckLimiter = new SimpleRateLimiter(60, 15 * 60 * 1000).middleware();

// Password complexity rules
function validatePasswordStrength(password) {
  if (!password || password.length < 10) {
    return 'Password must be at least 10 characters long.';
  }
  if (!/[A-Z]/.test(password)) {
    return 'Password must contain at least one uppercase letter.';
  }
  if (!/[a-z]/.test(password)) {
    return 'Password must contain at least one lowercase letter.';
  }
  if (!/[0-9]/.test(password)) {
    return 'Password must contain at least one number.';
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    return 'Password must contain at least one special character.';
  }
  return null;
}

// HaveIBeenPwned API check using k-Anonymity
async function isPasswordBreached(password) {
  if (!password) return { breached: false, count: 0 };
  try {
    const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
    const prefix = sha1.substring(0, 5);
    const suffix = sha1.substring(5);
    
    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
    if (!response.ok) {
      console.warn(`[HIBP WARN] Failed to check breach status: ${response.statusText}`);
      return { breached: false, count: 0 };
    }
    
    const text = await response.text();
    const lines = text.split('\n');
    for (const line of lines) {
      const [lineSuffix, countStr] = line.split(':');
      if (lineSuffix.trim() === suffix) {
        return { breached: true, count: parseInt(countStr.trim() || '0', 10) };
      }
    }
  } catch (err) {
    console.error('[HIBP ERROR] Error fetching pwned passwords range:', err);
  }
  return { breached: false, count: 0 };
}

// ─── SMTP CONFIGURATION & MAIL HELPERS ───
const smtpPort = parseInt(process.env.SMTP_PORT || '587');
const smtpConfig = {
  host: process.env.SMTP_HOST,
  port: smtpPort,
  secure: smtpPort === 465, // True for port 465, false for other ports (like 587)
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASSWORD
  }
};

const hasSmtpConfig = !!(smtpConfig.host && smtpConfig.auth.user && smtpConfig.auth.pass);
let transporter = null;
if (hasSmtpConfig) {
  transporter = nodemailer.createTransport(smtpConfig);
  console.log(`[SMTP] Transporter initialized for ${smtpConfig.host}:${smtpConfig.port} (secure: ${smtpConfig.secure})`);
} else if (process.env.SMTP_HOST || process.env.SMTP_USER || process.env.SMTP_PORT || process.env.SMTP_PASSWORD) {
  console.warn(`[SMTP WARN] SMTP environment variables are present but configuration is incomplete.
  Host: ${process.env.SMTP_HOST ? 'SET' : 'MISSING'}
  Port: ${process.env.SMTP_PORT ? 'SET' : 'MISSING'}
  User: ${process.env.SMTP_USER ? 'SET' : 'MISSING'}
  Pass: ${process.env.SMTP_PASSWORD ? 'SET' : 'MISSING'}
  Falling back to Mock email carrier.`);
}

async function sendEmail({ to, subject, html, text }) {
  // Use SMTP_USER as the sender if available, since Titan/many providers reject external addresses as not owned by authenticated user
  const from = process.env.SMTP_USER || process.env.SMTP_FROM || 'no-reply@qw3rty.ai';
  if (transporter) {
    try {
      const info = await transporter.sendMail({
        from,
        to,
        subject,
        text,
        html
      });
      console.log(`[SMTP] Email sent to ${to}: ${info.messageId}`);
      return true;
    } catch (err) {
      console.error(`[SMTP ERROR] Failed to send email to ${to}:`, err);
    }
  }

  // Dry-run / Local log fallback
  console.log(`
┌────────────────────────────────────────────────────────┐
│  [MOCK EMAIL CARRIER - DRY-RUN/FALLBACK]              │
├────────────────────────────────────────────────────────┤
│  From:    ${from}
│  To:      ${to}
│  Subject: ${subject}
├────────────────────────────────────────────────────────┤
│  TEXT CONTENT:
│  ${text || 'No text content provided'}
│
│  HTML CONTENT:
│  ${html ? html.replace(/\s+/g, ' ').substring(0, 150) + '...' : 'No HTML content'}
└────────────────────────────────────────────────────────┘
  `);
  return false;
}

function generateAlphanumericCode(length = 8) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let code = '';
  const bytes = crypto.randomBytes(length);
  for (let i = 0; i < length; i++) {
    code += chars[bytes[i] % chars.length];
  }
  return code;
}

async function sendVerificationCodeEmail(email, code) {
  const subject = '[qw3rty.ai] Operator Verification Code';
  const text = `Greetings Operator,\n\nYour security verification code is: ${code}\n\nPlease enter this code on the verification grid to complete your account registration.\n\nThis code will expire in 1 hour.\n\n---\nqw3rty.ai Security Grid`;
  
  const html = `
    <div style="background-color: #0d0e12; color: #e2e8f0; font-family: 'Courier New', Courier, monospace; padding: 2rem; border: 1px solid #00ff66; max-width: 600px; margin: 0 auto; box-shadow: 0 0 20px rgba(0, 255, 102, 0.15);">
      <h2 style="color: #00ff66; border-bottom: 2px solid #00ff66; padding-bottom: 0.5rem; text-transform: uppercase; letter-spacing: 2px; margin-top: 0;">[operator_verification]</h2>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">Greetings Operator,</p>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">Your profile is pending activation. Input the following unique alphanumeric verification code into the security grid:</p>
      <div style="background-color: rgba(0, 255, 102, 0.1); border: 1px dashed #00ff66; padding: 1.5rem; text-align: center; margin: 2rem 0; font-size: 2rem; font-weight: bold; color: #00ff66; letter-spacing: 5px; text-shadow: 0 0 10px rgba(0, 255, 102, 0.5);">
        ${code}
      </div>
      <p style="font-size: 0.85rem; color: #718096; margin-top: 2rem;">This credentials sequence expires in 60 minutes. If you did not request this, secure your node.</p>
      <hr style="border: 0; border-top: 1px solid rgba(0, 255, 102, 0.2); margin: 2rem 0;" />
      <p style="font-size: 0.75rem; color: #4a5568; text-align: center; margin-bottom: 0;">qw3rty.ai // Automated Security Dispatch</p>
    </div>
  `;

  await sendEmail({ to: email, subject, text, html });
}

async function sendWelcomeVerifiedEmail(email, baseUrl) {
  const subject = '[qw3rty.ai] Operator Verification Complete';
  const text = `Greetings Operator,\n\nYour profile email has been verified. Your account is now fully active.\n\nYou can access the operators panel at: ${baseUrl}\n\n---\nqw3rty.ai Security Grid`;
  
  const html = `
    <div style="background-color: #0d0e12; color: #e2e8f0; font-family: 'Courier New', Courier, monospace; padding: 2rem; border: 1px solid #ff007f; max-width: 600px; margin: 0 auto; box-shadow: 0 0 20px rgba(255, 0, 127, 0.15);">
      <h2 style="color: #ff007f; border-bottom: 2px solid #ff007f; padding-bottom: 0.5rem; text-transform: uppercase; letter-spacing: 2px; margin-top: 0;">[verification_complete]</h2>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">Greetings Operator,</p>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">Your email address has been successfully verified on the core database grid. Your profile status is now active.</p>
      
      <div style="text-align: center; margin: 2.5rem 0;">
        <a href="${baseUrl}" style="background-color: transparent; color: #ff007f; border: 2px solid #ff007f; padding: 0.8rem 2rem; font-size: 1rem; font-weight: bold; text-decoration: none; text-transform: uppercase; letter-spacing: 2px; display: inline-block; box-shadow: 0 0 10px rgba(255, 0, 127, 0.3); transition: all 0.3s ease;">
          LOGIN TO PANEL
        </a>
      </div>
      
      <p style="font-size: 0.85rem; color: #718096; margin-top: 2rem;">If the button above does not work, copy and paste this link in your browser:<br/><a href="${baseUrl}" style="color: #00ffff; text-decoration: underline;">${baseUrl}</a></p>
      <hr style="border: 0; border-top: 1px solid rgba(255, 0, 127, 0.2); margin: 2rem 0;" />
      <p style="font-size: 0.75rem; color: #4a5568; text-align: center; margin-bottom: 0;">qw3rty.ai // Automated Security Dispatch</p>
    </div>
  `;

  await sendEmail({ to: email, subject, text, html });
}

function generateNumericCode(length = 6) {
  const chars = '0123456789';
  let code = '';
  const bytes = crypto.randomBytes(length);
  for (let i = 0; i < length; i++) {
    code += chars[bytes[i] % chars.length];
  }
  return code;
}

function generateSecureBackupCodes() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // Base32 excluding 0, 1, I, O
  return Array.from({ length: 6 }, () => {
    let code = '';
    const bytes = crypto.randomBytes(12);
    for (let i = 0; i < 12; i++) {
      code += chars[bytes[i] % chars.length];
    }
    return code.match(/.{1,4}/g).join('-');
  });
}

async function sendSMS(phoneNumber, code, emailBackup = null) {
  console.log(`\n========================================\n[SMS GATEWAY] Sending SMS OTP code to ${phoneNumber}\nCode: ${code}\n========================================\n`);
  
  let twilioSuccess = false;
  if (process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN && process.env.TWILIO_PHONE_NUMBER) {
    try {
      const client = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
      await client.messages.create({
        body: `[qw3rty.ai] Your security MFA verification code is: ${code}. Valid for 5 minutes.`,
        from: process.env.TWILIO_PHONE_NUMBER,
        to: phoneNumber
      });
      console.log(`[SMS GATEWAY] SMS successfully sent via Twilio to ${phoneNumber}`);
      twilioSuccess = true;
    } catch (err) {
      console.error('[SMS GATEWAY] Twilio dispatch failed:', err);
    }
  }

  // If Twilio failed or was not configured, and we have an email backup, send the fallback email
  if (!twilioSuccess && emailBackup) {
    const subject = `qw3rty.ai // SMS Verification Code Fallback`;
    const html = `
      <div style="background-color: #050608; color: #ffffff; font-family: monospace; padding: 2rem; border: 1px solid #7b2fff; border-radius: 4px; max-width: 600px; margin: 0 auto; box-shadow: 0 0 20px rgba(123, 47, 255, 0.15);">
        <h2 style="color: #7b2fff; border-bottom: 1px dashed rgba(123, 47, 255, 0.2); padding-bottom: 0.5rem;">[SMS GATEWAY FALLBACK]</h2>
        <p style="color: #a0aec0;">We attempted to send a verification code to your mobile number <strong>${phoneNumber}</strong>.</p>
        <p style="color: #a0aec0;">Because no Twilio credentials are configured on this server console, the code has been routed to your registered email:</p>
        <div style="background: rgba(0, 255, 209, 0.05); border: 1px solid #00ffd1; padding: 1.5rem; text-align: center; font-size: 2rem; font-weight: bold; color: #00ffd1; letter-spacing: 5px; margin: 2rem 0;">
          ${code}
        </div>
        <p style="color: #64748b; font-size: 0.8rem;">---\nqw3rty.ai Security Grid</p>
      </div>
    `;
    const text = `SMS verification code fallback for ${phoneNumber}: ${code}`;
    await sendEmail({ to: emailBackup, subject, text, html });
  }
}

async function sendMfaCodeEmail(email, code) {
  const subject = '[qw3rty.ai] Multi-Factor Authentication Verification Code';
  const text = `Greetings Operator,\n\nYour security MFA verification code is: ${code}\n\nPlease enter this code on the verification grid to complete your login sequence.\n\nThis code will expire in 5 minutes.\n\n---\nqw3rty.ai Security Grid`;
  
  const html = `
    <div style="background-color: #0d0e12; color: #e2e8f0; font-family: 'Courier New', Courier, monospace; padding: 2rem; border: 1px solid #7b2fff; max-width: 600px; margin: 0 auto; box-shadow: 0 0 20px rgba(123, 47, 255, 0.15);">
      <h2 style="color: #7b2fff; border-bottom: 2px solid #7b2fff; padding-bottom: 0.5rem; text-transform: uppercase; letter-spacing: 2px; margin-top: 0;">[MFA CHALLENGE SEQUENCE]</h2>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">Greetings Operator,</p>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">A Multi-Factor Authentication challenge has been initiated. Please enter the following OTP code to finalize login authorization:</p>
      
      <div style="background-color: rgba(123, 47, 255, 0.05); border: 1px solid #7b2fff; color: #ffffff; padding: 1.5rem; font-size: 2rem; font-weight: bold; text-align: center; letter-spacing: 5px; margin: 2rem 0; box-shadow: 0 0 10px rgba(123, 47, 255, 0.2);">
        ${code}
      </div>
      
      <p style="font-size: 0.85rem; color: #a0aec0;">This code is valid for 5 minutes. If you did not initiate this sequence, please change your credentials immediately.</p>
      <hr style="border: 0; border-top: 1px solid rgba(123, 47, 255, 0.2); margin: 2rem 0;" />
      <p style="font-size: 0.75rem; color: #4a5568; text-align: center; margin-bottom: 0;">qw3rty.ai // Automated Security Dispatch</p>
    </div>
  `;
  await sendEmail({ to: email, subject, text, html });
}

// ─── POSTGRESQL POOL CONFIG ───
const pool = new Pool({
  host: process.env.DB_HOST || '127.0.0.1',
  port: parseInt(process.env.DB_PORT || '6432'),
  database: process.env.DB_NAME || 'qw3rty_prod',
  user: process.env.DB_USER || 'qw3rty_admin',
  password: process.env.DB_PASSWORD || 'super_secure_pass_2026',
  ssl: false // pgBouncer connects locally within Docker network
});

// ─── RLS CONTEXT WRAPPER ───
async function runInUserContext(userId, callback) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (userId) {
      await client.query(`SELECT set_config('app.current_user_id', $1, true)`, [userId]);
    } else {
      // Set to a null UUID representation to ensure RLS policies deny access by default
      await client.query(`SELECT set_config('app.current_user_id', '00000000-0000-0000-0000-000000000000', true)`);
    }
    const result = await callback(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

// ─── LOGIN DETECTION & SESSION HELPERS ───
function parseUserAgent(ua) {
  if (!ua) return { device: 'Unknown Device', os: 'Unknown OS', browser: 'Unknown Browser' };
  
  let browser = 'Unknown Browser';
  let os = 'Unknown OS';
  let device = 'Desktop';

  // Browser detection
  if (ua.includes('Firefox')) browser = 'Firefox';
  else if (ua.includes('SamsungBrowser')) browser = 'Samsung Internet';
  else if (ua.includes('Opera') || ua.includes('OPR')) browser = 'Opera';
  else if (ua.includes('Edge') || ua.includes('Edg')) browser = 'Microsoft Edge';
  else if (ua.includes('Chrome')) browser = 'Google Chrome';
  else if (ua.includes('Safari')) browser = 'Apple Safari';

  // OS detection
  if (ua.includes('Windows NT')) os = 'Windows';
  else if (ua.includes('Macintosh') || ua.includes('Mac OS X')) os = 'macOS';
  else if (ua.includes('Linux')) os = 'Linux';
  else if (ua.includes('iPhone') || ua.includes('iPad')) {
    os = 'iOS';
    device = ua.includes('iPad') ? 'iPad' : 'iPhone';
  }
  else if (ua.includes('Android')) {
    os = 'Android';
    device = 'Mobile Device';
  }

  return { device, os, browser };
}

async function getIpLocation(ip) {
  // Handle local development IPs
  if (!ip || ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1' || ip.startsWith('10.') || ip.startsWith('192.168.')) {
    return { country: 'Local Network', city: 'Development Environment', region: 'Local' };
  }
  
  try {
    const res = await fetch(`http://ip-api.com/json/${ip}`);
    if (res.ok) {
      const data = await res.json();
      if (data && data.status === 'success') {
        return {
          country: data.country || 'Unknown Country',
          city: data.city || 'Unknown City',
          region: data.regionName || 'Unknown Region'
        };
      }
    }
  } catch (err) {
    console.error('IP Geolocation error:', err);
  }
  return { country: 'Unknown Country', city: 'Unknown Location', region: 'Unknown' };
}

async function sendLoginNotificationEmail(email, { ip, device, location, secureLink }) {
  const subject = '[qw3rty.ai] Alert: New Login Detected';
  const text = `Greetings Operator,\n\nA new login was detected on your account:\n\nDevice: ${device}\nLocation: ${location}\nIP Address: ${ip}\nTime: ${new Date().toUTCString()}\n\nIf this was not you, click the link below immediately to revoke all active sessions and reset your password:\n${secureLink}\n\n---\nqw3rty.ai Security Grid`;

  const html = `
    <div style="background-color: #0d0e12; color: #e2e8f0; font-family: 'Courier New', Courier, monospace; padding: 2rem; border: 1px solid #ff2d78; max-width: 600px; margin: 0 auto; box-shadow: 0 0 20px rgba(255, 45, 120, 0.15);">
      <h2 style="color: #ff2d78; border-bottom: 2px solid #ff2d78; padding-bottom: 0.5rem; text-transform: uppercase; letter-spacing: 2px; margin-top: 0;">[login_detected]</h2>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">Greetings Operator,</p>
      <p style="font-size: 1rem; line-height: 1.5; color: #a0aec0;">A new credentials login sequence has been authorized on the qw3rty.ai security grid:</p>
      
      <div style="background-color: rgba(255, 45, 120, 0.05); border: 1px dashed rgba(255, 45, 120, 0.3); padding: 1.5rem; margin: 2rem 0; color: #e2e8f0;">
        <table style="width: 100%; border-collapse: collapse; font-size: 0.95rem;">
          <tr>
            <td style="padding: 0.4rem 0; color: #718096; font-weight: bold; width: 30%;">[DEVICE]:</td>
            <td style="padding: 0.4rem 0; color: #00ffd1;">${device}</td>
          </tr>
          <tr>
            <td style="padding: 0.4rem 0; color: #718096; font-weight: bold;">[LOCATION]:</td>
            <td style="padding: 0.4rem 0; color: #00ffd1;">${location}</td>
          </tr>
          <tr>
            <td style="padding: 0.4rem 0; color: #718096; font-weight: bold;">[IP_ADDR]:</td>
            <td style="padding: 0.4rem 0; color: #00ffd1;">${ip}</td>
          </tr>
          <tr>
            <td style="padding: 0.4rem 0; color: #718096; font-weight: bold;">[TIMESTAMP]:</td>
            <td style="padding: 0.4rem 0; color: #00ffd1;">${new Date().toUTCString()}</td>
          </tr>
        </table>
      </div>

      <div style="background-color: rgba(255, 45, 120, 0.1); border: 1px solid #ff2d78; padding: 1.5rem; margin: 2rem 0; color: #ff2d78; font-size: 0.9rem; line-height: 1.5;">
        <strong>[!] WARNING:</strong> If this access was NOT authorized by you, click the secure link below immediately. This will automatically lock your account, terminate all active browser sessions, and initialize key recovery to reset your password.
      </div>
      
      <div style="text-align: center; margin: 2.5rem 0;">
        <a href="${secureLink}" style="background-color: transparent; color: #ff2d78; border: 2px solid #ff2d78; padding: 0.8rem 2rem; font-size: 1rem; font-weight: bold; text-decoration: none; text-transform: uppercase; letter-spacing: 2px; display: inline-block; box-shadow: 0 0 10px rgba(255, 45, 120, 0.3); transition: all 0.3s ease;">
          SECURE ACCOUNT & SIGN OUT
        </a>
      </div>
      
      <p style="font-size: 0.85rem; color: #718096; margin-top: 2rem;">Alternative recovery link:<br/><a href="${secureLink}" style="color: #00ffff; text-decoration: underline;">${secureLink}</a></p>
      <hr style="border: 0; border-top: 1px solid rgba(255, 45, 120, 0.2); margin: 2rem 0;" />
      <p style="font-size: 0.75rem; color: #4a5568; text-align: center; margin-bottom: 0;">qw3rty.ai // Automated Security Dispatch</p>
    </div>
  `;

  await sendEmail({ to: email, subject, text, html });
}

async function handleUserLogin(req, res, userId, isOauth = false) {
  const ip = req.headers['x-forwarded-for'] || req.ip || req.socket.remoteAddress;
  const userAgent = req.headers['user-agent'] || 'Unknown';
  const { device, os, browser } = parseUserAgent(userAgent);
  const location = await getIpLocation(ip);
  const locationStr = `${location.city}, ${location.region}, ${location.country}`;

  const sessionId = await runInUserContext(userId, async (client) => {
    const tokenHash = crypto.randomBytes(32).toString('hex');
    const r = await client.query(
      "INSERT INTO user_sessions (user_id, session_token_hash, ip_address, user_agent, expires_at) VALUES ($1, $2, $3, $4, now() + INTERVAL '1 day') RETURNING id",
      [userId, tokenHash, ip, userAgent]
    );
    await client.query(
      "INSERT INTO audit_logs (user_id, action, target_resource, details) VALUES ($1, 'user.login_detected', 'users', $2::jsonb)",
      [userId, JSON.stringify({ ip, device, os, browser, location: locationStr })]
    );
    return r.rows[0].id;
  });

  const token = jwt.sign({ userId, sessionId }, JWT_SECRET, { expiresIn: '1d' });
  setSessionCookie(res, token);

  const userEmail = await runInUserContext(userId, async (client) => {
    const r = await client.query("SELECT email FROM users WHERE id = $1", [userId]);
    return r.rows[0].email;
  });

  const recoveryToken = await runInUserContext(null, async (client) => {
    const r = await client.query(
      "SELECT create_recovery_token($1, 'password_reset', 30) AS token",
      [userId]
    );
    return r.rows[0].token;
  });

  const protocol = req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
  const host = req.headers.host;
  const secureLink = `${protocol}://${host}/?recover=true&token=${recoveryToken}`;

  await sendLoginNotificationEmail(userEmail, {
    ip,
    device: `${device} (${os}; ${browser})`,
    location: locationStr,
    secureLink
  });

  if (isOauth) {
    res.redirect('/?login=success');
  } else {
    res.json({ status: 'success' });
  }
}

// ─── HELMET SECURITY WITH CUSTOM CSP ───
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com'],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:', 'https://lh3.googleusercontent.com', 'https://avatars.githubusercontent.com', 'https://api.qrserver.com'],
      connectSrc: ["'self'"],
      frameSrc: ["'none'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
    },
  },
  crossOriginEmbedderPolicy: false,
}));

app.use(express.json());

// ─── CUSTOM COOKIE PARSER ───
app.use((req, res, next) => {
  req.cookies = {};
  const cookieHeader = req.headers.cookie;
  if (cookieHeader) {
    cookieHeader.split(';').forEach(cookie => {
      const parts = cookie.split('=');
      req.cookies[parts[0].trim()] = parts.slice(1).join('=').trim();
    });
  }
  next();
});

// ─── TELEMETRY MONITORING MIDDLEWARE ───
app.use((req, res, next) => {
  const start = process.hrtime();
  
  res.on('finish', () => {
    // Avoid self-monitoring traffic logs
    if (req.path.startsWith('/api/status')) {
      return;
    }
    
    const diff = process.hrtime(start);
    const durationMs = parseFloat(((diff[0] * 1e9 + diff[1]) / 1e6).toFixed(2));
    const isError = res.statusCode >= 400;
    
    const isApi = req.path.startsWith('/api/');
    const type = isApi ? 'api' : 'web';
    
    statusStore.addRequestMetric(type, durationMs, isError);
  });
  
  next();
});


// Cookie helper
const setSessionCookie = (res, token) => {
  let cookieStr = `token=${token}; Path=/; HttpOnly; SameSite=Lax`;
  if (process.env.NODE_ENV === 'production') {
    cookieStr += '; Secure; Domain=.qw3rty.ai';
  }
  const expires = new Date(Date.now() + 24 * 60 * 60 * 1000);
  cookieStr += `; Expires=${expires.toUTCString()}`;
  res.setHeader('Set-Cookie', cookieStr);
};

const clearSessionCookie = (res) => {
  let cookieStr = 'token=; Path=/; HttpOnly; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:00 GMT';
  if (process.env.NODE_ENV === 'production') {
    cookieStr += '; Domain=.qw3rty.ai';
  }
  res.setHeader('Set-Cookie', cookieStr);
};

// ─── AUTH MIDDLEWARE ───
async function requireAuth(req, res, next) {
  const token = req.cookies.token;
  if (!token) {
    return res.status(401).json({ error: 'unauthorized_session' });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    req.sessionId = decoded.sessionId;

    if (req.sessionId) {
      const isRevoked = await runInUserContext(req.userId, async (client) => {
        const r = await client.query(
          "SELECT is_revoked FROM user_sessions WHERE id = $1",
          [req.sessionId]
        );
        return r.rows[0]?.is_revoked;
      });

      if (isRevoked) {
        return res.status(401).json({ error: 'revoked_session' });
      }
    }

    next();
  } catch (err) {
    return res.status(401).json({ error: 'invalid_or_expired_session' });
  }
}

// ─── TOTP/BASE32 CRYPTO HELPERS ───
function generateBase32Secret(length = 16) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let secret = '';
  const randomBytes = crypto.randomBytes(length);
  for (let i = 0; i < length; i++) {
    secret += alphabet[randomBytes[i] % 32];
  }
  return secret;
}

function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  str = str.replace(/=+$/, '').toUpperCase();
  const length = str.length;
  let bits = 0;
  let value = 0;
  let index = 0;
  const buffer = Buffer.alloc(Math.floor((length * 5) / 8));
  for (let i = 0; i < length; i++) {
    const val = alphabet.indexOf(str[i]);
    if (val === -1) continue;
    value = (value << 5) | val;
    bits += 5;
    if (bits >= 8) {
      buffer[index++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  return buffer;
}

function generateTOTP(secret, counter) {
  const key = base32Decode(secret);
  const buffer = Buffer.alloc(8);
  buffer.writeBigInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac('sha1', key);
  hmac.update(buffer);
  const h = hmac.digest();
  const offset = h[h.length - 1] & 0x0f;
  const code = ((h[offset] & 0x7f) << 24) |
               ((h[offset + 1] & 0xff) << 16) |
               ((h[offset + 2] & 0xff) << 8) |
               (h[offset + 3] & 0xff);
  return (code % 1000000).toString().padStart(6, '0');
}

function verifyTOTP(secret, code, window = 1) {
  const currentCounter = Math.floor(Date.now() / 1000 / 30);
  for (let i = -window; i <= window; i++) {
    if (generateTOTP(secret, currentCounter + i) === code) {
      return true;
    }
  }
  return false;
}

// ─── STATIC ROUTING ───
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

app.get('/', (req, res) => {
  const host = req.headers.host || '';
  const token = req.cookies.token;
  let isAuthenticated = false;
  if (token) {
    try {
      jwt.verify(token, JWT_SECRET);
      isAuthenticated = true;
    } catch (err) {
      // Token is invalid/expired
    }
  }

  const isProduction = host.includes('qw3rty.ai');
  const isAgentSubdomain = host.startsWith('agent.');
  const isDocsSubdomain = host.startsWith('docs.');
  const isStatusSubdomain = host.startsWith('status.');

  if (isDocsSubdomain) {
    return res.sendFile(path.join(__dirname, 'public', 'docs.html'));
  }

  if (isStatusSubdomain) {
    return res.sendFile(path.join(__dirname, 'public', 'status.html'));
  }

  if (isProduction) {
    if (isAgentSubdomain) {
      if (!isAuthenticated) {
        const protocol = req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
        const apexHost = host.replace(/^agent\./, '');
        return res.redirect(`${protocol}://${apexHost}/`);
      } else {
        return res.sendFile(path.join(__dirname, 'public', 'agent.html'));
      }
    } else {
      // On apex domain (qw3rty.ai) or other subdomains
      if (isAuthenticated) {
        const protocol = req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
        const apexHost = host.replace(/^(agent|docs|status)\./, '');
        return res.redirect(`${protocol}://agent.${apexHost}/`);
      }
    }
  }

  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// GET /docs route
app.get('/docs', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'docs.html'));
});

// GET /agent (Local test route)
app.get('/agent', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'agent.html'));
});

// ─── STATUS ENGINE ROUTES ───

// GET /status (Local/Public status page route)
app.get('/status', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'status.html'));
});

// GET /status/history (Incident History Page)
app.get('/status/history', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'history.html'));
});

// GET /history (subdomain status.qw3rty.ai/history)
app.get('/history', (req, res, next) => {
  const host = req.headers.host || '';
  console.log(`[Diagnostic] /history hit. Host: "${host}". startsWith('status.'): ${host.startsWith('status.')}`);
  if (host.startsWith('status.')) {
    return res.sendFile(path.join(__dirname, 'public', 'history.html'));
  }
  next();
});

// GET /api/status/health (Real-time telemetry and health diagnostics)
app.get('/api/status/health', async (req, res) => {
  const os = require('os');
  const checks = {};

  // 1. PostgreSQL DB Connectivity check
  const dbStart = Date.now();
  let dbStatus = 'operational';
  let dbLatency = 0;
  try {
    await pool.query('SELECT 1');
    dbLatency = Date.now() - dbStart;
  } catch (err) {
    dbStatus = 'outage';
    console.error('[Health Check] Postgres query failed:', err.message);
  }
  checks.service_db = { status: dbStatus, latencyMs: dbLatency };

  // 2. PgBouncer pooler status (inferred from DB status or fast latency)
  checks.service_pooler = { status: dbStatus, latencyMs: parseFloat((dbLatency * 0.1).toFixed(2)) };

  // 3. Qdrant Vector DB Connectivity check
  const qdrantStart = Date.now();
  let qdrantStatus = 'operational';
  let qdrantLatency = 0;
  try {
    let qdrantHost = process.env.QDRANT_HOST;
    if (!qdrantHost) {
      if (process.env.DB_HOST && process.env.DB_HOST !== 'localhost' && process.env.DB_HOST !== '127.0.0.1') {
        qdrantHost = process.env.DB_HOST;
      } else {
        qdrantHost = 'localhost';
      }
    }
    const qdrantPort = process.env.QDRANT_PORT || '6333';
    const controller = new AbortController();
    const id = setTimeout(() => controller.abort(), 1200);
    const qRes = await fetch(`http://${qdrantHost}:${qdrantPort}/`, { signal: controller.signal });
    clearTimeout(id);
    qdrantLatency = Date.now() - qdrantStart;
    if (!qRes.ok) qdrantStatus = 'degraded';
  } catch (err) {
    qdrantStatus = 'outage';
  }
  checks.service_qdrant = { status: qdrantStatus, latencyMs: qdrantLatency };

  // 4. SMTP mailer check
  const smtpStart = Date.now();
  let smtpStatus = 'operational';
  let smtpLatency = 0;
  if (transporter) {
    try {
      await transporter.verify();
      smtpLatency = Date.now() - smtpStart;
    } catch (err) {
      smtpStatus = 'degraded';
    }
  } else {
    smtpStatus = 'operational';
    smtpLatency = 2; // Simulated fast dummy response for fallback
  }
  checks.service_smtp = { status: smtpStatus, latencyMs: smtpLatency };

  // 5. Twilio gateway configuration status
  let twilioStatus = 'operational';
  if (!process.env.TWILIO_ACCOUNT_SID || !process.env.TWILIO_AUTH_TOKEN) {
    twilioStatus = 'degraded';
  }
  checks.service_twilio = { status: twilioStatus, latencyMs: 50 }; // Twilio standard estimated latency

  // 6. Live API success metrics
  const liveStats = statusStore.getLiveMetricsSummary();

  // 7. System resource info
  const systemInfo = {
    uptimeSeconds: Math.floor(process.uptime()),
    nodeMemoryHeapUsedMb: parseFloat((process.memoryUsage().heapUsed / 1024 / 1024).toFixed(2)),
    nodeMemoryHeapTotalMb: parseFloat((process.memoryUsage().heapTotal / 1024 / 1024).toFixed(2)),
    osFreeMemoryMb: parseFloat((os.freemem() / 1024 / 1024).toFixed(2)),
    osTotalMemoryMb: parseFloat((os.totalmem() / 1024 / 1024).toFixed(2)),
    cpuLoadAverage: os.loadavg()
  };

  // Compile active system metrics and summary
  res.json({
    timestamp: new Date().toISOString(),
    services: checks,
    apiMetrics: liveStats,
    system: systemInfo
  });
});

// GET /api/status/history (90 days status logs)
app.get('/api/status/history', async (req, res) => {
  try {
    const history = await statusStore.getHistory();
    res.json(history);
  } catch (err) {
    res.status(500).json({ error: 'Failed to retrieve status history' });
  }
});

// GET /api/status/incidents (Chronological incident logs)
app.get('/api/status/incidents', async (req, res) => {
  try {
    const incidents = await statusStore.getIncidents();
    res.json(incidents);
  } catch (err) {
    res.status(500).json({ error: 'Failed to retrieve incidents list' });
  }
});

// POST /api/status/subscribe (Register subscription email)
app.post('/api/status/subscribe', async (req, res) => {
  const { email } = req.body;
  if (!email || !email.includes('@')) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }
  try {
    const success = await statusStore.addSubscriber(email);
    if (success) {
      // Send a confirmation email if configured
      if (hasSmtpConfig && transporter) {
        const from = process.env.SMTP_USER || 'no-reply@qw3rty.ai';
        transporter.sendMail({
          from,
          to: email,
          subject: 'Subscribed to qw3rty.ai Status Updates',
          text: `Hi there,\n\nYou have successfully subscribed to real-time status updates for qw3rty.ai.\n\nWe will notify you of any system incidents, service degradations, or scheduled maintenance.\n\nBest regards,\nThe qw3rty.ai Operations Team`,
          html: `<p>Hi there,</p>
                 <p>You have successfully subscribed to real-time status updates for <strong>qw3rty.ai</strong>.</p>
                 <p>We will notify you of any system incidents, service degradations, or scheduled maintenance.</p>
                 <br>
                 <p>Best regards,<br>The qw3rty.ai Operations Team</p>`
        }).catch(err => console.error('[SMTP] Failed to send subscription email:', err.message));
      }
      res.json({ success: true, message: 'Successfully subscribed to status updates!' });
    } else {
      res.status(500).json({ error: 'Failed to subscribe. Please try again later.' });
    }
  } catch (err) {
    res.status(500).json({ error: 'Internal server error.' });
  }
});

// Periodic flusher to sync daily logs and reset live buffers
// Run once every 24 hours
setInterval(async () => {
  try {
    await statusStore.flushTodayStatus();
    statusStore.resetLiveMetrics();
  } catch (err) {
    console.error('[Status Engine] Daily metrics flush failed:', err.message);
  }
}, 24 * 60 * 60 * 1000);

// Run initial flush on startup to populate today's data block
setTimeout(async () => {
  try {
    await statusStore.flushTodayStatus();
  } catch (err) {
    console.error('[Status Engine] Startup metrics flush failed:', err.message);
  }
}, 5000);


// ─── API AUTH ROUTES ───

// POST /api/auth/password-check
app.post('/api/auth/password-check', pwdCheckLimiter, async (req, res) => {
  const { password } = req.body;
  if (!password) {
    return res.status(400).json({ error: 'Missing password' });
  }
  const strengthError = validatePasswordStrength(password);
  const breachResult = await isPasswordBreached(password);
  res.json({
    strengthError,
    breached: breachResult.breached,
    breachCount: breachResult.count
  });
});

// POST /api/auth/register
app.post('/api/auth/register', authLimiter, async (req, res) => {
  return res.status(403).json({ error: 'Registration is temporarily suspended on this console.' });
  const { email, username, password, name } = req.body;
  if (!email || !username || !password) {
    return res.status(400).json({ error: 'Missing credentials fields' });
  }

  const strengthError = validatePasswordStrength(password);
  if (strengthError) {
    return res.status(400).json({ error: strengthError });
  }

  const breachCheck = await isPasswordBreached(password);
  if (breachCheck.breached) {
    return res.status(400).json({ 
      error: `Security Warning: This password was found in a public data breach (seen ${breachCheck.count.toLocaleString()} times). Please choose a more secure password.` 
    });
  }

  try {
    const userId = await runInUserContext(null, async (client) => {
      const r = await client.query(
        'SELECT register_user($1, $2, $3, $4) AS user_id',
        [email, username, password, name || null]
      );
      return r.rows[0].user_id;
    });

    // Generate unique alphanumeric verification code
    const code = generateAlphanumericCode(8);
    const codeHash = crypto.createHash('sha256').update(code).digest('hex');

    await runInUserContext(userId, async (client) => {
      await client.query(
        "UPDATE verification_codes SET is_used = TRUE WHERE user_id = $1 AND purpose = 'email_verification' AND is_used = FALSE",
        [userId]
      );
      await client.query(
        "INSERT INTO verification_codes (user_id, code_hash, purpose, expires_at) VALUES ($1, $2, 'email_verification', now() + INTERVAL '1 hour')",
        [userId, codeHash]
      );
      await client.query(
        "INSERT INTO audit_logs (user_id, action, target_resource, details) VALUES ($1, 'verification_code.created', 'verification_codes', '{\"purpose\": \"email_verification\"}'::jsonb)",
        [userId]
      );
    });

    // Send code email
    await sendVerificationCodeEmail(email, code);

    // Issue 1-hour temp token for verifying email
    const tempToken = jwt.sign({ tempUserId: userId }, JWT_SECRET, { expiresIn: '1h' });

    res.json({ 
      success: true, 
      status: 'email_unverified', 
      email, 
      tempToken 
    });
  } catch (err) {
    console.error('Registration error:', err);
    res.status(500).json({ error: err.message || 'Database error during registration' });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', authLimiter, async (req, res) => {
  const { identifier, password } = req.body;
  if (!identifier || !password) {
    return res.status(400).json({ error: 'Missing login credentials' });
  }
  try {
    const result = await runInUserContext(null, async (client) => {
      const r = await client.query(
        'SELECT * FROM authenticate_user_credentials($1, $2)',
        [identifier, password]
      );
      return r.rows[0];
    });

    if (!result || result.status === 'invalid_credentials') {
      return res.status(400).json({ 
        status: 'invalid_credentials', 
        error: 'Invalid credentials provided.',
        lockedUntil: result ? result.locked_until_time : null 
      });
    }

    if (result.status === 'locked') {
      return res.status(403).json({ 
        status: 'locked', 
        error: 'Account is temporarily locked. Please try again later.',
        lockedUntil: result.locked_until_time 
      });
    }

    if (result.status === 'inactive') {
      // Soft deleted user restoration handler path
      return res.status(202).json({
        status: 'inactive',
        userId: result.user_id,
        message: 'Account is soft-deleted. Do you want to restore it?'
      });
    }

    if (result.status === 'email_unverified') {
      const userId = result.user_id;
      const email = result.email;

      // Generate unique alphanumeric verification code
      const code = generateAlphanumericCode(8);
      const codeHash = crypto.createHash('sha256').update(code).digest('hex');

      await runInUserContext(userId, async (client) => {
        await client.query(
          "UPDATE verification_codes SET is_used = TRUE WHERE user_id = $1 AND purpose = 'email_verification' AND is_used = FALSE",
          [userId]
        );
        await client.query(
          "INSERT INTO verification_codes (user_id, code_hash, purpose, expires_at) VALUES ($1, $2, 'email_verification', now() + INTERVAL '1 hour')",
          [userId, codeHash]
        );
        await client.query(
          "INSERT INTO audit_logs (user_id, action, target_resource, details) VALUES ($1, 'verification_code.created', 'verification_codes', '{\"purpose\": \"email_verification\"}'::jsonb)",
          [userId]
        );
      });

      // Send verification code email
      await sendVerificationCodeEmail(email, code);

      // Issue 1-hour temp token for email verification
      const tempToken = jwt.sign({ tempUserId: userId }, JWT_SECRET, { expiresIn: '1h' });

      return res.json({
        status: 'email_unverified',
        tempToken,
        email
      });
    }

    if (result.status === 'success') {
      if (result.is_mfa_enabled) {
        // Fetch active MFA details
        const mfaDetailsList = await runInUserContext(result.user_id, async (client) => {
          const r = await client.query(
            "SELECT mfa_type, get_user_mfa_secret($1, mfa_type, 'system_master_secret_2026') AS secret FROM user_mfa WHERE user_id = $1 AND is_enabled = TRUE",
            [result.user_id]
          );
          return r.rows;
        });

        const tempToken = jwt.sign({ tempUserId: result.user_id }, JWT_SECRET, { expiresIn: '5m' });

        if (mfaDetailsList.length > 1) {
          // Multiple methods active, return list of available methods
          return res.json({
            status: 'mfa_required',
            tempToken,
            mfaType: 'multiple',
            availableMethods: mfaDetailsList.map(m => m.mfa_type)
          });
        } else if (mfaDetailsList.length === 1) {
          const mfaDetails = mfaDetailsList[0];
          const mfaType = mfaDetails.mfa_type;

          if (mfaType === 'sms' || mfaType === 'email') {
            const otp = generateNumericCode(6);
            const otpHash = crypto.createHash('sha256').update(otp).digest('hex');

            await runInUserContext(result.user_id, async (client) => {
              await client.query(
                "UPDATE verification_codes SET is_used = TRUE WHERE user_id = $1 AND purpose = 'mfa_verification' AND is_used = FALSE",
                [result.user_id]
              );
              await client.query(
                "INSERT INTO verification_codes (user_id, code_hash, purpose, expires_at) VALUES ($1, $2, 'mfa_verification', now() + INTERVAL '5 minutes')",
                [result.user_id, otpHash]
              );
              await client.query(
                "INSERT INTO audit_logs (user_id, action, target_resource, details) VALUES ($1, 'verification_code.created', 'verification_codes', '{\"purpose\": \"mfa_verification\"}'::jsonb)",
                [result.user_id]
              );
            });

            if (mfaType === 'sms') {
              const phoneNumber = mfaDetails.secret;
              await sendSMS(phoneNumber, otp, result.email);
            } else {
              await sendMfaCodeEmail(result.email, otp);
            }
          }

          return res.json({ 
            status: 'mfa_required', 
            tempToken,
            mfaType
          });
        } else {
          // Safety fallback: log user in if MFA is enabled but no active records exist
          return await handleUserLogin(req, res, result.user_id);
        }
      } else {
        // Sign final session and send login detection email
        return await handleUserLogin(req, res, result.user_id);
      }
    }
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: err.message || 'Database error during login' });
  }
});

// POST /api/auth/email/verify
app.post('/api/auth/email/verify', async (req, res) => {
  const { code, tempToken } = req.body;
  if (!code || !tempToken) {
    return res.status(400).json({ error: 'Missing code or temp token' });
  }
  try {
    const decoded = jwt.verify(tempToken, JWT_SECRET);
    const userId = decoded.tempUserId;
    if (!userId) {
      return res.status(400).json({ error: 'Invalid temp token context' });
    }

    const isValid = await runInUserContext(userId, async (client) => {
      // 1. Verify code
      const verifyRes = await client.query(
        "SELECT verify_verification_code($1, 'email_verification', $2) AS is_valid",
        [userId, code]
      );
      const ok = verifyRes.rows[0].is_valid;
      if (!ok) return false;

      // 2. Mark email as verified
      await client.query(
        "UPDATE users SET is_email_verified = TRUE WHERE id = $1",
        [userId]
      );

      // 3. Fetch user email to send welcome mail
      const emailRes = await client.query(
        "SELECT email FROM users WHERE id = $1",
        [userId]
      );
      return emailRes.rows[0].email;
    });

    if (isValid) {
      // Send welcome/verified email
      const protocol = req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
      const baseUrl = `${protocol}://${req.headers.host}`;
      await sendWelcomeVerifiedEmail(isValid, baseUrl);

      // Verification is complete, return success (user must sign in manually with credentials)
      res.json({ success: true });
    } else {
      res.status(400).json({ error: 'Invalid or expired verification code' });
    }
  } catch (err) {
    console.error('Email verify error:', err);
    res.status(400).json({ error: 'Invalid or expired verification session' });
  }
});

// POST /api/auth/mfa/verify
app.post('/api/auth/mfa/verify', async (req, res) => {
  const { code, tempToken } = req.body;
  if (!code || !tempToken) {
    return res.status(400).json({ error: 'Missing code or temp token' });
  }
  try {
    const decoded = jwt.verify(tempToken, JWT_SECRET);
    const userId = decoded.tempUserId;
    if (!userId) {
      return res.status(400).json({ error: 'Invalid temp token' });
    }

    const isValid = await runInUserContext(null, async (client) => {
      // 1. Check if backup code first
      const backupRes = await client.query(
        'SELECT use_mfa_backup_code($1, $2) AS is_backup',
        [userId, code]
      );
      if (backupRes.rows[0].is_backup) {
        return true;
      }

      // 2. Otherwise verify against all active mfa types
      const activeRes = await client.query(
        "SELECT mfa_type, get_user_mfa_secret(user_id, mfa_type, 'system_master_secret_2026') AS secret FROM user_mfa WHERE user_id = $1 AND is_enabled = TRUE",
        [userId]
      );
      if (activeRes.rows.length === 0) return false;

      for (const row of activeRes.rows) {
        if (row.mfa_type === 'totp') {
          if (verifyTOTP(row.secret, code)) return true;
        } else if (row.mfa_type === 'sms' || row.mfa_type === 'email') {
          // Verify code via verification_codes DB table
          const verifyRes = await client.query(
            "SELECT verify_verification_code($1, 'mfa_verification', $2) AS is_valid",
            [userId, code]
          );
          if (verifyRes.rows[0].is_valid) return true;
        }
      }
      return false;
    });

    if (isValid) {
      return await handleUserLogin(req, res, userId);
    } else {
      res.status(400).json({ error: 'Invalid MFA or backup code' });
    }
  } catch (err) {
    console.error('MFA verify error:', err);
    res.status(400).json({ error: 'Invalid or expired MFA session' });
  }
});

// POST /api/auth/mfa/setup (Requires Auth)
app.post('/api/auth/mfa/setup', requireAuth, async (req, res) => {
  const { mfaType, phoneNumber } = req.body;
  const type = mfaType || 'totp';
  
  try {
    if (type === 'totp') {
      const secret = generateBase32Secret();
      const backupCodes = generateSecureBackupCodes();
      return res.json({ secret, backupCodes });
    } else if (type === 'sms') {
      if (!phoneNumber) {
        return res.status(400).json({ error: 'Missing phone number for SMS setup' });
      }
      // Generate 6-digit verification code
      const otp = generateNumericCode(6);
      const otpHash = crypto.createHash('sha256').update(otp).digest('hex');

      await runInUserContext(req.userId, async (client) => {
        // Invalidate existing setup codes
        await client.query(
          "UPDATE verification_codes SET is_used = TRUE WHERE user_id = $1 AND purpose = 'mfa_setup_sms' AND is_used = FALSE",
          [req.userId]
        );
        // Insert new code
        await client.query(
          "INSERT INTO verification_codes (user_id, code_hash, purpose, expires_at) VALUES ($1, $2, 'mfa_setup_sms', now() + INTERVAL '10 minutes')",
          [req.userId, otpHash]
        );
      });

      // Get user email to send fallback email
      const userEmail = await runInUserContext(req.userId, async (client) => {
        const r = await client.query("SELECT email FROM users WHERE id = $1", [req.userId]);
        return r.rows[0].email;
      });

      // Send SMS (printed to console & emailed to the user as backup)
      await sendSMS(phoneNumber, otp, userEmail);
      return res.json({ success: true });
    } else if (type === 'email') {
      // Get user email
      const userEmail = await runInUserContext(req.userId, async (client) => {
        const r = await client.query("SELECT email FROM users WHERE id = $1", [req.userId]);
        return r.rows[0].email;
      });

      // Generate 6-digit code
      const otp = generateNumericCode(6);
      const otpHash = crypto.createHash('sha256').update(otp).digest('hex');

      await runInUserContext(req.userId, async (client) => {
        await client.query(
          "UPDATE verification_codes SET is_used = TRUE WHERE user_id = $1 AND purpose = 'mfa_setup_email' AND is_used = FALSE",
          [req.userId]
        );
        await client.query(
          "INSERT INTO verification_codes (user_id, code_hash, purpose, expires_at) VALUES ($1, $2, 'mfa_setup_email', now() + INTERVAL '10 minutes')",
          [req.userId, otpHash]
        );
      });

      // Send OTP to email
      await sendMfaCodeEmail(userEmail, otp);
      return res.json({ success: true });
    } else {
      return res.status(400).json({ error: 'Unsupported MFA setup type' });
    }
  } catch (err) {
    console.error('MFA setup error:', err);
    res.status(500).json({ error: 'Failed to initiate MFA setup' });
  }
});

// POST /api/auth/mfa/confirm (Requires Auth)
app.post('/api/auth/mfa/confirm', requireAuth, async (req, res) => {
  const { mfaType, secret, code, phoneNumber } = req.body;
  const type = mfaType || 'totp';

  if (!code) {
    return res.status(400).json({ error: 'Missing verification code' });
  }

  try {
    let isValid = false;
    let secretKeyToSave = secret;

    if (type === 'totp') {
      if (!secret) {
        return res.status(400).json({ error: 'Missing TOTP secret key' });
      }
      isValid = verifyTOTP(secret, code);
      secretKeyToSave = secret;
    } else if (type === 'sms') {
      if (!phoneNumber) {
        return res.status(400).json({ error: 'Missing phone number' });
      }
      // Check code
      isValid = await runInUserContext(req.userId, async (client) => {
        const r = await client.query(
          "SELECT verify_verification_code($1, 'mfa_setup_sms', $2) AS is_valid",
          [req.userId, code]
        );
        return r.rows[0].is_valid;
      });
      secretKeyToSave = phoneNumber;
    } else if (type === 'email') {
      // Get user email
      const userEmail = await runInUserContext(req.userId, async (client) => {
        const r = await client.query("SELECT email FROM users WHERE id = $1", [req.userId]);
        return r.rows[0].email;
      });
      // Check code
      isValid = await runInUserContext(req.userId, async (client) => {
        const r = await client.query(
          "SELECT verify_verification_code($1, 'mfa_setup_email', $2) AS is_valid",
          [req.userId, code]
        );
        return r.rows[0].is_valid;
      });
      secretKeyToSave = userEmail;
    }

    if (!isValid) {
      return res.status(400).json({ error: 'Invalid or expired verification code' });
    }

    const backupCodes = generateSecureBackupCodes();

    // Save MFA in DB
    await runInUserContext(req.userId, async (client) => {
      // Register new configuration (do not disable others to allow multiple active methods)
      await client.query(
        'SELECT register_user_mfa($1, $2, $3, $4, $5)',
        [req.userId, type, secretKeyToSave, backupCodes, 'system_master_secret_2026']
      );
    });

    res.json({ success: true, backupCodes });
  } catch (err) {
    console.error('Confirm mfa error:', err);
    res.status(500).json({ error: err.message || 'Failed to link MFA configuration' });
  }
});

// POST /api/auth/mfa/disable (Requires Auth)
app.post('/api/auth/mfa/disable', requireAuth, async (req, res) => {
  const { mfaType } = req.body;
  try {
    await runInUserContext(req.userId, async (client) => {
      if (mfaType) {
        await client.query(
          "UPDATE user_mfa SET is_enabled = FALSE, updated_at = now() WHERE user_id = $1 AND mfa_type = $2",
          [req.userId, mfaType]
        );
      } else {
        await client.query(
          "UPDATE user_mfa SET is_enabled = FALSE, updated_at = now() WHERE user_id = $1",
          [req.userId]
        );
      }
      // Log audit
      await client.query(
        "INSERT INTO audit_logs (user_id, action, target_resource, details) VALUES ($1, 'user.mfa_disabled', 'user_mfa', $2::jsonb)",
        [req.userId, JSON.stringify({ mfa_type: mfaType || 'all' })]
      );
    });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to disable MFA' });
  }
});

// POST /api/auth/mfa/trigger
app.post('/api/auth/mfa/trigger', async (req, res) => {
  const { tempToken, mfaType } = req.body;
  if (!tempToken || !mfaType) {
    return res.status(400).json({ error: 'Missing temp token or MFA type' });
  }
  try {
    const decoded = jwt.verify(tempToken, JWT_SECRET);
    const userId = decoded.tempUserId;
    if (!userId) {
      return res.status(400).json({ error: 'Invalid temp token' });
    }

    const mfaRow = await runInUserContext(userId, async (client) => {
      const r = await client.query(
        "SELECT get_user_mfa_secret($1, $2, 'system_master_secret_2026') AS secret FROM user_mfa WHERE user_id = $1 AND mfa_type = $2 AND is_enabled = TRUE",
        [userId, mfaType]
      );
      return r.rows[0];
    });

    if (!mfaRow) {
      return res.status(400).json({ error: 'Selected MFA method is not active' });
    }

    if (mfaType === 'sms' || mfaType === 'email') {
      const otp = generateNumericCode(6);
      const otpHash = crypto.createHash('sha256').update(otp).digest('hex');

      const user = await runInUserContext(userId, async (client) => {
        const r = await client.query("SELECT email FROM users WHERE id = $1", [userId]);
        return r.rows[0];
      });

      await runInUserContext(userId, async (client) => {
        // Invalidate existing MFA verification codes
        await client.query(
          "UPDATE verification_codes SET is_used = TRUE WHERE user_id = $1 AND purpose = 'mfa_verification' AND is_used = FALSE",
          [userId]
        );
        // Insert new code
        await client.query(
          "INSERT INTO verification_codes (user_id, code_hash, purpose, expires_at) VALUES ($1, $2, 'mfa_verification', now() + INTERVAL '5 minutes')",
          [userId, otpHash]
        );
        // Log audit
        await client.query(
          "INSERT INTO audit_logs (user_id, action, target_resource, details) VALUES ($1, 'verification_code.created', 'verification_codes', '{\"purpose\": \"mfa_verification\"}'::jsonb)",
          [userId]
        );
      });

      if (mfaType === 'sms') {
        const phoneNumber = mfaRow.secret;
        await sendSMS(phoneNumber, otp, user.email);
      } else {
        await sendMfaCodeEmail(user.email, otp);
      }
    }

    res.json({ success: true });
  } catch (err) {
    console.error('MFA trigger error:', err);
    res.status(400).json({ error: 'Invalid or expired session' });
  }
});

// POST /api/auth/recovery/request (Generate reset token)
app.post('/api/auth/recovery/request', authLimiter, async (req, res) => {
  const { identifier } = req.body;
  if (!identifier) {
    return res.status(400).json({ error: 'Missing email or username' });
  }
  try {
    const rawToken = await runInUserContext(null, async (client) => {
      // Find user
      const userRes = await client.query(
        'SELECT id FROM users WHERE email = LOWER(TRIM($1)) OR username = TRIM($1)',
        [identifier]
      );
      const user = userRes.rows[0];
      if (!user) return null;

      const tokenRes = await client.query(
        "SELECT create_recovery_token($1, 'password_reset', 30) AS token",
        [user.id]
      );
      return tokenRes.rows[0].token;
    });

    // In a production app, we would send this via email.
    // In this administrative dashboard environment, we return it to the UI for testing ease.
    res.json({ success: true, token: rawToken });
  } catch (err) {
    console.error('Recovery request error:', err);
    res.status(500).json({ error: 'Failed to generate recovery token' });
  }
});

// POST /api/auth/recovery/reset (Reset password with token)
app.post('/api/auth/recovery/reset', async (req, res) => {
  const { token, newPassword } = req.body;
  if (!token || !newPassword) {
    return res.status(400).json({ error: 'Missing token or new password' });
  }
  try {
    const success = await runInUserContext(null, async (client) => {
      const verifyRes = await client.query(
        "SELECT * FROM verify_recovery_token($1, 'password_reset')",
        [token]
      );
      const resRow = verifyRes.rows[0];
      if (!resRow || !resRow.success) return false;

      const userId = resRow.user_id;
      // Standardize hashing using blowfish crypt in postgres
      await client.query(
        "UPDATE users SET password_hash = crypt($1, gen_salt('bf', 10)), failed_login_attempts = 0, locked_until = NULL, updated_at = now() WHERE id = $2",
        [newPassword, userId]
      );
      // Revoke all active sessions for the user
      await client.query(
        "UPDATE user_sessions SET is_revoked = TRUE WHERE user_id = $1",
        [userId]
      );
      return true;
    });

    if (success) {
      res.json({ success: true });
    } else {
      res.status(400).json({ error: 'Invalid or expired recovery token' });
    }
  } catch (err) {
    console.error('Password reset error:', err);
    res.status(500).json({ error: 'Failed to reset password' });
  }
});

// POST /api/auth/password/change (Requires Auth)
app.post('/api/auth/password/change', requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!currentPassword || !newPassword) {
    return res.status(400).json({ error: 'Missing current or new password' });
  }

  try {
    const success = await runInUserContext(req.userId, async (client) => {
      // Fetch user's current password hash
      const userRes = await client.query('SELECT password_hash FROM users WHERE id = $1', [req.userId]);
      const user = userRes.rows[0];
      if (!user) return { success: false, error: 'User not found' };

      // Verify current password
      const verifyRes = await client.query(
        'SELECT (password_hash = crypt($1, password_hash)) AS matches FROM users WHERE id = $2',
        [currentPassword, req.userId]
      );
      if (!verifyRes.rows[0] || !verifyRes.rows[0].matches) {
        return { success: false, error: 'Incorrect current password' };
      }

      // Validate new password strength
      const strengthError = validatePasswordStrength(newPassword);
      if (strengthError) {
        return { success: false, error: strengthError };
      }

      // Check if new password is breached
      const breachCheck = await isPasswordBreached(newPassword);
      if (breachCheck.breached) {
        return {
          success: false,
          error: `Security Warning: This password was found in a public data breach (seen ${breachCheck.count.toLocaleString()} times). Please choose a more secure password.`
        };
      }

      // Update password hash
      await client.query(
        "UPDATE users SET password_hash = crypt($1, gen_salt('bf', 10)), failed_login_attempts = 0, locked_until = NULL, updated_at = now() WHERE id = $2",
        [newPassword, req.userId]
      );

      // Log security action in audit logs
      await client.query(
        "INSERT INTO audit_logs (user_id, action, target_resource, details) VALUES ($1, 'user.password_changed', 'users', '{\"message\": \"Password changed successfully via settings console\"}'::jsonb)",
        [req.userId]
      );

      return { success: true };
    });

    if (success.success) {
      res.json({ success: true });
    } else {
      res.status(400).json({ error: success.error });
    }
  } catch (err) {
    console.error('Password change error:', err);
    res.status(500).json({ error: 'Failed to update password' });
  }
});

// POST /api/auth/email/change (Requires Auth)
app.post('/api/auth/email/change', requireAuth, async (req, res) => {
  const { newEmail } = req.body;
  if (!newEmail) {
    return res.status(400).json({ error: 'Missing new email address' });
  }
  try {
    const rawToken = await runInUserContext(req.userId, async (client) => {
      const r = await client.query(
        'SELECT initiate_email_change($1, $2) AS token',
        [req.userId, newEmail]
      );
      return r.rows[0].token;
    });
    res.json({ success: true, revertToken: rawToken });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to change email' });
  }
});

// POST /api/auth/email/revert
app.post('/api/auth/email/revert', async (req, res) => {
  const { revertToken } = req.body;
  if (!revertToken) {
    return res.status(400).json({ error: 'Missing reversion token' });
  }
  try {
    const result = await runInUserContext(null, async (client) => {
      const r = await client.query(
        'SELECT * FROM revert_email_change($1)',
        [revertToken]
      );
      return r.rows[0];
    });

    if (result && result.success) {
      res.json({ success: true, email: result.restored_email });
    } else {
      res.status(400).json({ error: 'Invalid or expired reversion token' });
    }
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to revert email change' });
  }
});

// POST /api/auth/account/delete (Hard Delete - Requires Auth)
app.post('/api/auth/account/delete', requireAuth, async (req, res) => {
  const { password, oauthConfirm } = req.body;
  try {
    const result = await runInUserContext(req.userId, async (client) => {
      // Check if user has a password
      const userRes = await client.query('SELECT password_hash FROM users WHERE id = $1', [req.userId]);
      const user = userRes.rows[0];
      if (!user) {
        return { success: false, error: 'User not found' };
      }

      const hasPassword = user.password_hash !== null;

      if (hasPassword) {
        if (!password) {
          return { success: false, error: 'Missing verification password' };
        }
        // Verify current password
        const verifyRes = await client.query(
          'SELECT (password_hash = crypt($1, password_hash)) AS matches FROM users WHERE id = $2',
          [password, req.userId]
        );
        if (!verifyRes.rows[0] || !verifyRes.rows[0].matches) {
          return { success: false, error: 'Incorrect password' };
        }
      } else {
        // OAuth-only user confirmation validation
        if (!oauthConfirm || oauthConfirm.trim().toUpperCase() !== 'DELETE') {
          return { success: false, error: "Verification failed. Please type 'DELETE' to confirm." };
        }
      }

      // 2. Perform hard delete of all user-associated data that does not cascade automatically
      await client.query('DELETE FROM audit_logs WHERE user_id = $1', [req.userId]);
      await client.query('DELETE FROM remediation_comments WHERE user_id = $1', [req.userId]);
      await client.query('DELETE FROM agent_interaction_history WHERE user_id = $1', [req.userId]);
      
      // 3. Delete the user (this cascades to user_sessions, user_mfa, verification_codes, etc.)
      await client.query('DELETE FROM users WHERE id = $1', [req.userId]);
      return { success: true };
    });

    if (result.success) {
      clearSessionCookie(res);
      res.json({ success: true });
    } else {
      res.status(400).json({ error: result.error || 'Failed to delete account' });
    }
  } catch (err) {
    console.error('Account hard delete error:', err);
    res.status(500).json({ error: 'Failed to delete account' });
  }
});

// POST /api/auth/account/restore
app.post('/api/auth/account/restore', async (req, res) => {
  const { identifier, password } = req.body;
  if (!identifier || !password) {
    return res.status(400).json({ error: 'Missing identifier or password' });
  }
  try {
    const success = await runInUserContext(null, async (client) => {
      // Find soft deleted user ID
      const userRes = await client.query(
        'SELECT id, password_hash FROM users WHERE (email = LOWER(TRIM($1)) OR username = TRIM($1)) AND deleted_at IS NOT NULL',
        [identifier]
      );
      const user = userRes.rows[0];
      if (!user) return false;

      // Verify password
      const pwRes = await client.query(
        'SELECT (password_hash = crypt($1, password_hash)) AS matches FROM users WHERE id = $2',
        [password, user.id]
      );
      if (!pwRes.rows[0].matches) return false;

      // Restore
      const restoreRes = await client.query(
        'SELECT restore_user($1) AS success',
        [user.id]
      );
      return restoreRes.rows[0].success;
    });

    if (success) {
      res.json({ success: true });
    } else {
      res.status(400).json({ error: 'Authentication failed or account cannot be restored.' });
    }
  } catch (err) {
    console.error('Restore error:', err);
    res.status(500).json({ error: 'Failed to restore account' });
  }
});

// GET /api/auth/profile (Requires Auth)
app.get('/api/auth/profile', requireAuth, async (req, res) => {
  try {
    const result = await runInUserContext(req.userId, async (client) => {
      // Fetch user profile info
      const profileRes = await client.query(
        'SELECT id, email, username, name, role, is_active, created_at, (password_hash IS NOT NULL) AS "hasPassword" FROM users WHERE id = $1',
        [req.userId]
      );
      const user = profileRes.rows[0];
      if (!user) return null;

      // Fetch MFA status
      const mfaRes = await client.query(
        "SELECT mfa_type, is_enabled FROM user_mfa WHERE user_id = $1 AND is_enabled = TRUE",
        [req.userId]
      );
      user.mfa = mfaRes.rows.map(m => ({ type: m.mfa_type, enabled: m.is_enabled }));

      // Fetch recent email history
      const emailHistRes = await client.query(
        "SELECT old_email, new_email, created_at FROM user_email_history WHERE user_id = $1 ORDER BY created_at DESC LIMIT 5",
        [req.userId]
      );
      user.emailHistory = emailHistRes.rows;

      // Fetch audit logs
      const auditRes = await client.query(
        "SELECT action, target_resource, details, created_at FROM audit_logs WHERE user_id = $1 ORDER BY created_at DESC LIMIT 15",
        [req.userId]
      );
      user.auditLogs = auditRes.rows;

      return user;
    });

    if (result) {
      res.json(result);
    } else {
      res.status(404).json({ error: 'Profile not found' });
    }
  } catch (err) {
    console.error('Fetch profile error:', err);
    res.status(500).json({ error: 'Failed to load profile' });
  }
});

// POST /api/auth/logout
app.post('/api/auth/logout', (req, res) => {
  clearSessionCookie(res);
  res.json({ success: true });
});


// ─── GOOGLE OAUTH FLOW ───
app.get('/api/auth/oauth/google', (req, res) => {
  const googleClientId = process.env.GOOGLE_CLIENT_ID;
  const protocol = req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
  const redirectUri = `${protocol}://${req.headers.host}/api/auth/oauth/google/callback`;
  
  const googleUrl = `https://accounts.google.com/o/oauth2/v2/auth?client_id=${googleClientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=openid%20email%20profile`;
  res.redirect(googleUrl);
});

app.get('/api/auth/oauth/google/callback', async (req, res) => {
  const { code } = req.query;
  if (!code) {
    return res.redirect('/?error=google_oauth_failed');
  }
  
  try {
    const googleClientId = process.env.GOOGLE_CLIENT_ID;
    const googleClientSecret = process.env.GOOGLE_CLIENT_SECRET;
    const protocol = req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
    const redirectUri = `${protocol}://${req.headers.host}/api/auth/oauth/google/callback`;

    // 1. Exchange authorization code for tokens
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: googleClientId,
        client_secret: googleClientSecret,
        redirect_uri: redirectUri,
        grant_type: 'authorization_code'
      })
    });
    
    if (!tokenRes.ok) {
      throw new Error('Google token exchange failed');
    }
    
    const tokenData = await tokenRes.json();
    const accessToken = tokenData.access_token;

    // 2. Fetch user profile from google userinfo endpoint
    const profileRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    
    if (!profileRes.ok) {
      throw new Error('Failed to fetch user profile from Google');
    }
    
    const profile = await profileRes.json();
    const email = profile.email;
    const name = profile.name || profile.given_name || 'Google User';
    const providerUserId = profile.sub;
    const avatarUrl = profile.picture;
    const username = email.split('@')[0] + '_google';

    // Check if user already exists
    const userExists = await runInUserContext(null, async (client) => {
      const r = await client.query('SELECT id FROM users WHERE email = LOWER(TRIM($1))', [email]);
      return r.rows.length > 0;
    });

    if (!userExists) {
      return res.redirect('/?error=registration_suspended');
    }

    // 3. Register or Link user in PostgreSQL DB
    const userId = await runInUserContext(null, async (client) => {
      const r = await client.query(
        'SELECT register_oauth_user($1, $2, $3, $4, $5, $6) AS user_id',
        [email, username, name, 'google', providerUserId, avatarUrl]
      );
      return r.rows[0].user_id;
    });

    // 4. Check if account is active or soft-deleted
    const userStatus = await runInUserContext(null, async (client) => {
      const r = await client.query('SELECT is_active, deleted_at FROM users WHERE id = $1', [userId]);
      return r.rows[0];
    });

    if (userStatus && !userStatus.is_active && userStatus.deleted_at) {
      // Auto-restore soft deleted account on successful OAuth login
      await runInUserContext(null, async (client) => {
        await client.query('SELECT restore_user($1)', [userId]);
      });
    }

    // 5. Check if TOTP MFA is enabled
    const mfaEnabled = await runInUserContext(null, async (client) => {
      const r = await client.query(
        "SELECT EXISTS(SELECT 1 FROM user_mfa WHERE user_id = $1 AND is_enabled = TRUE) AS has_mfa",
        [userId]
      );
      return r.rows[0].has_mfa;
    });

    if (mfaEnabled) {
      const tempToken = jwt.sign({ tempUserId: userId }, JWT_SECRET, { expiresIn: '5m' });
      res.redirect(`/?mfa_challenge=1&temp_token=${tempToken}`);
    } else {
      return await handleUserLogin(req, res, userId, true);
    }
  } catch (err) {
    console.error('Google OAuth callback error:', err);
    res.redirect('/?error=google_oauth_error');
  }
});


// ─── GITHUB OAUTH FLOW ───
app.get('/api/auth/oauth/github', (req, res) => {
  const githubClientId = process.env.GITHUB_CLIENT_ID;
  const githubUrl = `https://github.com/login/oauth/authorize?client_id=${githubClientId}&scope=user:email`;
  res.redirect(githubUrl);
});

app.get('/api/auth/oauth/github/callback', async (req, res) => {
  const { code } = req.query;
  if (!code) {
    return res.redirect('/?error=github_oauth_failed');
  }

  try {
    const githubClientId = process.env.GITHUB_CLIENT_ID;
    const githubClientSecret = process.env.GITHUB_CLIENT_SECRET;

    // 1. Exchange authorization code for token
    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json'
      },
      body: JSON.stringify({
        client_id: githubClientId,
        client_secret: githubClientSecret,
        code
      })
    });

    if (!tokenRes.ok) {
      throw new Error('GitHub token exchange failed');
    }

    const tokenData = await tokenRes.json();
    const accessToken = tokenData.access_token;

    if (!accessToken) {
      throw new Error('Access token not found in response');
    }

    // 2. Fetch profile info
    const profileRes = await fetch('https://api.github.com/user', {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': 'qw3rty-ai'
      }
    });

    if (!profileRes.ok) {
      throw new Error('Failed to fetch user profile from GitHub');
    }

    const profile = await profileRes.json();
    const providerUserId = String(profile.id);
    const name = profile.name || profile.login || 'GitHub User';
    const username = profile.login;
    const avatarUrl = profile.avatar_url;

    // 3. Fetch primary email
    const emailsRes = await fetch('https://api.github.com/user/emails', {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': 'qw3rty-ai'
      }
    });

    let email = null;
    if (emailsRes.ok) {
      const emailsData = await emailsRes.json();
      const primaryEmailRec = emailsData.find(e => e.primary) || emailsData[0];
      if (primaryEmailRec) {
        email = primaryEmailRec.email;
      }
    }

    if (!email) {
      email = profile.email || `${username}@github.placeholder`;
    }

    // Check if user already exists
    const userExists = await runInUserContext(null, async (client) => {
      const r = await client.query('SELECT id FROM users WHERE email = LOWER(TRIM($1))', [email]);
      return r.rows.length > 0;
    });

    if (!userExists) {
      return res.redirect('/?error=registration_suspended');
    }

    // 4. Register or Link user in PostgreSQL DB
    const userId = await runInUserContext(null, async (client) => {
      const r = await client.query(
        'SELECT register_oauth_user($1, $2, $3, $4, $5, $6) AS user_id',
        [email, username, name, 'github', providerUserId, avatarUrl]
      );
      return r.rows[0].user_id;
    });

    // 5. Check if account is active or soft-deleted
    const userStatus = await runInUserContext(null, async (client) => {
      const r = await client.query('SELECT is_active, deleted_at FROM users WHERE id = $1', [userId]);
      return r.rows[0];
    });

    if (userStatus && !userStatus.is_active && userStatus.deleted_at) {
      // Auto-restore soft deleted account on successful OAuth login
      await runInUserContext(null, async (client) => {
        await client.query('SELECT restore_user($1)', [userId]);
      });
    }

    // 6. Check if TOTP MFA is enabled
    const mfaEnabled = await runInUserContext(null, async (client) => {
      const r = await client.query(
        "SELECT EXISTS(SELECT 1 FROM user_mfa WHERE user_id = $1 AND is_enabled = TRUE) AS has_mfa",
        [userId]
      );
      return r.rows[0].has_mfa;
    });

    if (mfaEnabled) {
      const tempToken = jwt.sign({ tempUserId: userId }, JWT_SECRET, { expiresIn: '5m' });
      res.redirect(`/?mfa_challenge=1&temp_token=${tempToken}`);
    } else {
      return await handleUserLogin(req, res, userId, true);
    }
  } catch (err) {
    console.error('GitHub OAuth callback error:', err);
    res.redirect('/?error=github_oauth_error');
  }
});


// ─── ERROR HANDLER ───
app.use((_req, res) => {
  res.status(404).send('Not found');
});

app.listen(PORT, () => {
  console.log(`qw3rty.ai listening on :${PORT}`);
});
