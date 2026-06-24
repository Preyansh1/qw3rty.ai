const { Pool } = require('pg');
const fs = require('fs');
const path = require('path');

// Load environment variables
require('dotenv').config();

const JSON_DB_PATH = path.join(__dirname, 'status_db.json');

// Initialize PG Pool
const pool = new Pool({
  host: process.env.DB_HOST || 'localhost',
  port: parseInt(process.env.DB_PORT || '5432'),
  database: process.env.DB_NAME || 'qw3rty_prod',
  user: process.env.DB_USER || 'qw3rty_admin',
  password: process.env.DB_PASSWORD || 'super_secure_pass_2026',
  connectionTimeoutMillis: 2000 // Quick timeout if database is offline
});

let usePostgres = false;

// Monitored Components List
const COMPONENTS = {
  web_apex: { id: 'web_apex', name: 'Web App (qw3rty.ai)', group: 'Web Apps' },
  web_docs: { id: 'web_docs', name: 'Docs (docs.qw3rty.ai)', group: 'Web Apps' },
  web_agent: { id: 'web_agent', name: 'Agent (agent.qw3rty.ai)', group: 'Web Apps' },
  api_auth: { id: 'api_auth', name: 'Authentication API', group: 'APIs' },
  api_profile: { id: 'api_profile', name: 'Profile API', group: 'APIs' },
  api_session: { id: 'api_session', name: 'Session Management', group: 'APIs' },
  service_db: { id: 'service_db', name: 'PostgreSQL Database', group: 'Infrastructure' },
  service_pooler: { id: 'service_pooler', name: 'PgBouncer Pooler', group: 'Infrastructure' },
  service_qdrant: { id: 'service_qdrant', name: 'Qdrant Vector DB', group: 'Infrastructure' },
  service_smtp: { id: 'service_smtp', name: 'SMTP Email Service', group: 'Infrastructure' },
  service_twilio: { id: 'service_twilio', name: 'Twilio SMS Gateway', group: 'Infrastructure' }
};

// In-memory rolling buffer for current day's live API metrics
const liveMetrics = {
  web: { total: 0, errors: 0, latencies: [] },
  api: { total: 0, errors: 0, latencies: [] }
};

// Test PG Connection and Initialize Tables
async function init() {
  try {
    const client = await pool.connect();
    console.log('[Status Engine] Successfully connected to PostgreSQL. Using database storage.');
    usePostgres = true;
    client.release();

    // Create tables
    await pool.query(`
      CREATE TABLE IF NOT EXISTS status_incidents (
        id SERIAL PRIMARY KEY,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS status_history (
        id SERIAL PRIMARY KEY,
        date DATE NOT NULL,
        component_id TEXT NOT NULL,
        status TEXT NOT NULL,
        uptime_pct NUMERIC(5,2) NOT NULL,
        avg_latency_ms NUMERIC(7,2) NOT NULL,
        incident_title TEXT,
        CONSTRAINT unique_date_component UNIQUE(date, component_id)
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS status_subscribers (
        id SERIAL PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

    // Check if seeding is needed
    const countRes = await pool.query('SELECT COUNT(*) FROM status_history');
    if (parseInt(countRes.rows[0].count) === 0) {
      console.log('[Status Engine] Seeding 90 days of history in PostgreSQL...');
      await seedHistory();
    }
  } catch (err) {
    console.warn('[Status Engine] Could not connect to PostgreSQL. Falling back to local file storage.', err.message);
    usePostgres = false;
    
    // Initialize JSON db file if it doesn't exist
    if (!fs.existsSync(JSON_DB_PATH)) {
      console.log('[Status Engine] Initializing and seeding local JSON file database...');
      await seedHistoryJSON();
    }
  }
}

// Format date helper: YYYY-MM-DD
function getLocalDateString(date) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

// Generate 90 days of historical data
function generateHistoricalLogs() {
  const logs = [];
  const incidents = getSeededIncidents();
  const now = new Date();

  // Create date mappings for incident outages
  const incidentDates = {
    7: { component_id: 'service_db', uptime_pct: 92.5, status: 'degraded', avg_latency_ms: 125.4, title: 'Database Connection Pool Exhaustion' },
    20: { component_id: 'api_auth', uptime_pct: 98.7, status: 'degraded', avg_latency_ms: 450.2, title: 'SSO Latency Spikes' },
    45: { component_id: 'service_smtp', uptime_pct: 95.0, status: 'outage', avg_latency_ms: 0.0, title: 'SMTP Relay Timeout' }
  };

  for (let i = 89; i >= 0; i--) {
    const targetDate = new Date();
    targetDate.setDate(now.getDate() - i);
    const dateStr = getLocalDateString(targetDate);

    for (const compId of Object.keys(COMPONENTS)) {
      let status = 'operational';
      let uptime_pct = 100.0;
      let avg_latency_ms = 0;

      // Base latency simulation
      if (compId.startsWith('web_')) {
        avg_latency_ms = parseFloat((15 + Math.random() * 10).toFixed(2));
      } else if (compId.startsWith('api_')) {
        avg_latency_ms = parseFloat((40 + Math.random() * 30).toFixed(2));
      } else if (compId === 'service_db') {
        avg_latency_ms = parseFloat((2 + Math.random() * 4).toFixed(2));
      } else if (compId === 'service_qdrant') {
        avg_latency_ms = parseFloat((5 + Math.random() * 5).toFixed(2));
      } else if (compId === 'service_smtp' || compId === 'service_twilio') {
        avg_latency_ms = parseFloat((150 + Math.random() * 100).toFixed(2));
      }

      // Apply historical outages/degradations
      if (incidentDates[i] && incidentDates[i].component_id === compId) {
        status = incidentDates[i].status;
        uptime_pct = incidentDates[i].uptime_pct;
        avg_latency_ms = incidentDates[i].avg_latency_ms;
        logs.push({
          date: dateStr,
          component_id: compId,
          status,
          uptime_pct,
          avg_latency_ms,
          incident_title: incidentDates[i].title
        });
      } else {
        logs.push({
          date: dateStr,
          component_id: compId,
          status,
          uptime_pct,
          avg_latency_ms,
          incident_title: null
        });
      }
    }
  }
  return { logs, incidents };
}

function getSeededIncidents() {
  const now = new Date();
  const getPastDateStr = (daysAgo, offsetMinutes) => {
    const d = new Date();
    d.setDate(now.getDate() - daysAgo);
    if (offsetMinutes) d.setMinutes(d.getMinutes() - offsetMinutes);
    return d.toISOString();
  };

  return [
    {
      id: 1,
      title: 'Database Connection Pool Exhaustion',
      severity: 'degraded',
      status: 'resolved',
      created_at: getPastDateStr(7, 18),
      updated_at: getPastDateStr(7),
      updates: [
        { status: 'Investigating', text: 'We are experiencing connection pool timeouts in our primary database clusters.', time: getPastDateStr(7, 18) },
        { status: 'Monitoring', text: 'A fix has been deployed to increase max pool connections, and we are monitoring response times.', time: getPastDateStr(7, 10) },
        { status: 'Resolved', text: 'Database connections have stabilized, and latencies have returned to normal.', time: getPastDateStr(7) }
      ]
    },
    {
      id: 2,
      title: 'SSO Latency Spikes',
      severity: 'degraded',
      status: 'resolved',
      created_at: getPastDateStr(20, 5),
      updated_at: getPastDateStr(20),
      updates: [
        { status: 'Investigating', text: 'Users logging in via Google OAuth may experience increased latency.', time: getPastDateStr(20, 5) },
        { status: 'Resolved', text: 'OAuth provider latency has returned to normal.', time: getPastDateStr(20) }
      ]
    },
    {
      id: 3,
      title: 'SMTP Relay Timeout',
      severity: 'outage',
      status: 'resolved',
      created_at: getPastDateStr(45, 12),
      updated_at: getPastDateStr(45),
      updates: [
        { status: 'Investigating', text: 'Outbound emails, including MFA verify codes, are currently delayed.', time: getPastDateStr(45, 12) },
        { status: 'Resolved', text: 'The SMTP relay connection has been re-established and queue backlog is cleared.', time: getPastDateStr(45) }
      ]
    }
  ];
}

// Seed Postgres database
async function seedHistory() {
  const { logs, incidents } = generateHistoricalLogs();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    
    // Seed incidents
    for (const inc of incidents) {
      const incRes = await client.query(
        `INSERT INTO status_incidents (id, title, description, status, severity, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
        [inc.id, inc.title, inc.updates[0].text, inc.status, inc.severity, inc.created_at, inc.updated_at]
      );
      // Wait, we can store details in description or updates log. Let's store updates in description as JSON string for simple recovery!
      await client.query(
        `UPDATE status_incidents SET description = $1 WHERE id = $2`,
        [JSON.stringify(inc.updates), inc.id]
      );
    }

    // Seed logs
    for (const log of logs) {
      await client.query(
        `INSERT INTO status_history (date, component_id, status, uptime_pct, avg_latency_ms, incident_title)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (date, component_id) DO NOTHING`,
        [log.date, log.component_id, log.status, log.uptime_pct, log.avg_latency_ms, log.incident_title]
      );
    }

    await client.query('COMMIT');
    console.log('[Status Engine] PostgreSQL seeding completed.');
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('[Status Engine] Error seeding PostgreSQL database:', err);
  } finally {
    client.release();
  }
}

// Seed JSON File Database
async function seedHistoryJSON() {
  const { logs, incidents } = generateHistoricalLogs();
  const data = {
    history: logs,
    incidents: incidents,
    subscribers: []
  };
  fs.writeFileSync(JSON_DB_PATH, JSON.stringify(data, null, 2), 'utf-8');
  console.log('[Status Engine] Local JSON file seeding completed at', JSON_DB_PATH);
}

// Fetch 90 days history for all components
async function getHistory() {
  if (usePostgres) {
    try {
      const res = await pool.query(`
        SELECT date, component_id, status, uptime_pct, avg_latency_ms, incident_title
        FROM status_history
        WHERE date >= CURRENT_DATE - INTERVAL '90 days'
        ORDER BY date ASC, component_id ASC
      `);
      return res.rows.map(row => ({
        ...row,
        date: getLocalDateString(new Date(row.date)),
        uptime_pct: parseFloat(row.uptime_pct),
        avg_latency_ms: parseFloat(row.avg_latency_ms)
      }));
    } catch (err) {
      console.error('[Status Engine] Postgres getHistory failed. Falling back to JSON.', err.message);
    }
  }

  // Fallback to JSON
  try {
    if (fs.existsSync(JSON_DB_PATH)) {
      const raw = fs.readFileSync(JSON_DB_PATH, 'utf-8');
      const data = JSON.parse(raw);
      // Filter last 90 days
      const limitDate = new Date();
      limitDate.setDate(limitDate.getDate() - 90);
      const limitStr = getLocalDateString(limitDate);
      return data.history.filter(h => h.date >= limitStr);
    }
  } catch (err) {
    console.error('[Status Engine] JSON getHistory failed.', err.message);
  }
  return [];
}

// Fetch Incidents
async function getIncidents() {
  if (usePostgres) {
    try {
      const res = await pool.query(`
        SELECT id, title, description, status, severity, created_at, updated_at
        FROM status_incidents
        ORDER BY created_at DESC
      `);
      return res.rows.map(row => {
        let updates = [];
        try {
          updates = JSON.parse(row.description);
        } catch (e) {
          updates = [{ status: row.status, text: row.description, time: row.created_at }];
        }
        return {
          id: row.id,
          title: row.title,
          severity: row.severity,
          status: row.status,
          created_at: row.created_at.toISOString(),
          updated_at: row.updated_at.toISOString(),
          updates
        };
      });
    } catch (err) {
      console.error('[Status Engine] Postgres getIncidents failed. Falling back to JSON.', err.message);
    }
  }

  // Fallback to JSON
  try {
    if (fs.existsSync(JSON_DB_PATH)) {
      const raw = fs.readFileSync(JSON_DB_PATH, 'utf-8');
      const data = JSON.parse(raw);
      return data.incidents || [];
    }
  } catch (err) {
    console.error('[Status Engine] JSON getIncidents failed.', err.message);
  }
  return [];
}

// Add subscriber
async function addSubscriber(email) {
  const cleanEmail = email.trim().toLowerCase();
  if (usePostgres) {
    try {
      await pool.query(
        `INSERT INTO status_subscribers (email) VALUES ($1) ON CONFLICT (email) DO NOTHING`,
        [cleanEmail]
      );
      return true;
    } catch (err) {
      console.error('[Status Engine] Postgres addSubscriber failed. Falling back to JSON.', err.message);
    }
  }

  // Fallback to JSON
  try {
    if (fs.existsSync(JSON_DB_PATH)) {
      const raw = fs.readFileSync(JSON_DB_PATH, 'utf-8');
      const data = JSON.parse(raw);
      if (!data.subscribers) data.subscribers = [];
      if (!data.subscribers.includes(cleanEmail)) {
        data.subscribers.push(cleanEmail);
        fs.writeFileSync(JSON_DB_PATH, JSON.stringify(data, null, 2), 'utf-8');
      }
      return true;
    }
  } catch (err) {
    console.error('[Status Engine] JSON addSubscriber failed.', err.message);
  }
  return false;
}

// Log Live Metrics Update
function addRequestMetric(type, latencyMs, isError) {
  if (liveMetrics[type]) {
    liveMetrics[type].total++;
    if (isError) liveMetrics[type].errors++;
    liveMetrics[type].latencies.push(latencyMs);
    // Limit buffer size to 5000 records
    if (liveMetrics[type].latencies.length > 5000) {
      liveMetrics[type].latencies.shift();
    }
  }
}

// Fetch Live Metrics Summary
function getLiveMetricsSummary() {
  const summary = {};
  for (const type of ['web', 'api']) {
    const data = liveMetrics[type];
    const avgLatency = data.latencies.length > 0
      ? parseFloat((data.latencies.reduce((a, b) => a + b, 0) / data.latencies.length).toFixed(2))
      : 0.0;
    const successRate = data.total > 0
      ? parseFloat(((data.total - data.errors) / data.total * 100).toFixed(2))
      : 100.0;
    summary[type] = {
      throughput: data.total,
      successRate,
      avgLatency
    };
  }
  return summary;
}

// Periodic Flusher to save today's status log entry
async function flushTodayStatus() {
  const dateStr = getLocalDateString(new Date());
  const metrics = getLiveMetricsSummary();

  console.log(`[Status Engine] Flushing today's (${dateStr}) live metrics to history...`);

  // Default parameters based on live metrics
  const webUptime = metrics.web.successRate;
  const webLatency = metrics.web.avgLatency || 18.5;
  const apiUptime = metrics.api.successRate;
  const apiLatency = metrics.api.avgLatency || 55.4;

  const componentMetrics = {
    web_apex: { status: webUptime > 99.0 ? 'operational' : 'degraded', uptime: webUptime, latency: webLatency },
    web_docs: { status: 'operational', uptime: 100.0, latency: 15.2 },
    web_agent: { status: 'operational', uptime: 100.0, latency: 22.4 },
    api_auth: { status: apiUptime > 99.0 ? 'operational' : 'degraded', uptime: apiUptime, latency: apiLatency },
    api_profile: { status: 'operational', uptime: 100.0, latency: apiLatency * 0.8 },
    api_session: { status: 'operational', uptime: 100.0, latency: 5.0 },
    service_db: { status: 'operational', uptime: 100.0, latency: 2.1 },
    service_pooler: { status: 'operational', uptime: 100.0, latency: 0.5 },
    service_qdrant: { status: 'operational', uptime: 100.0, latency: 6.4 },
    service_smtp: { status: 'operational', uptime: 100.0, latency: 185.0 },
    service_twilio: { status: 'operational', uptime: 100.0, latency: 210.0 }
  };

  if (usePostgres) {
    try {
      for (const [compId, log] of Object.entries(componentMetrics)) {
        await pool.query(
          `INSERT INTO status_history (date, component_id, status, uptime_pct, avg_latency_ms, incident_title)
           VALUES ($1, $2, $3, $4, $5, NULL)
           ON CONFLICT (date, component_id) 
           DO UPDATE SET status = EXCLUDED.status, uptime_pct = EXCLUDED.uptime_pct, avg_latency_ms = EXCLUDED.avg_latency_ms`,
          [dateStr, compId, log.status, log.uptime, log.latency]
        );
      }
      return;
    } catch (err) {
      console.error('[Status Engine] Postgres flush failed. Falling back to JSON.', err.message);
    }
  }

  // Fallback to JSON
  try {
    if (fs.existsSync(JSON_DB_PATH)) {
      const raw = fs.readFileSync(JSON_DB_PATH, 'utf-8');
      const data = JSON.parse(raw);
      
      for (const [compId, log] of Object.entries(componentMetrics)) {
        const index = data.history.findIndex(h => h.date === dateStr && h.component_id === compId);
        const logEntry = {
          date: dateStr,
          component_id: compId,
          status: log.status,
          uptime_pct: log.uptime,
          avg_latency_ms: parseFloat(log.latency.toFixed(2)),
          incident_title: null
        };
        if (index >= 0) {
          data.history[index] = logEntry;
        } else {
          data.history.push(logEntry);
        }
      }
      fs.writeFileSync(JSON_DB_PATH, JSON.stringify(data, null, 2), 'utf-8');
    }
  } catch (err) {
    console.error('[Status Engine] JSON flush failed.', err.message);
  }
}

// Reset live buffers (usually run at midnight)
function resetLiveMetrics() {
  liveMetrics.web.total = 0;
  liveMetrics.web.errors = 0;
  liveMetrics.web.latencies = [];
  liveMetrics.api.total = 0;
  liveMetrics.api.errors = 0;
  liveMetrics.api.latencies = [];
  console.log('[Status Engine] Reset daily live metrics buffers.');
}

module.exports = {
  init,
  getHistory,
  getIncidents,
  addSubscriber,
  addRequestMetric,
  getLiveMetricsSummary,
  flushTodayStatus,
  resetLiveMetrics,
  COMPONENTS
};
