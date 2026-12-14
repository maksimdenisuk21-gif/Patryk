// GDZ·AI server: shared config + one-time access keys stored in PostgreSQL (Supabase).
// Required env: ADMIN_USER, ADMIN_PASSWORD (>=16 chars), DATABASE_URL.
'use strict';
const http = require('http');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT || 3000);
const ADMIN_USER = process.env.ADMIN_USER || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
if (!ADMIN_USER || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 16) {
  console.error('Set ADMIN_USER and ADMIN_PASSWORD (at least 16 characters).'); process.exit(1);
}
if (!DATABASE_URL) {
  console.error('Set DATABASE_URL to your Supabase PostgreSQL connection string.'); process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  // Supabase requires TLS. The connection string must be kept secret.
  ssl: { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 15000
});

const EMPTY = { serviceUrl: '', key: '', models: [], chat: '', vis: '' };
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const safeEqual = (a, b) => {
  const x = Buffer.from(sha(a), 'hex');
  const y = Buffer.from(sha(b), 'hex');
  return crypto.timingSafeEqual(x, y);
};
function cleanConfig(o) {
  o = o && typeof o === 'object' ? o : {};
  const s = v => typeof v === 'string' ? v.trim() : '';
  const models = Array.isArray(o.models) ? [...new Set(o.models.map(s).filter(Boolean))].slice(0, 200) : [];
  return { serviceUrl: s(o.serviceUrl).replace(/\/+$/, ''), key: s(o.key), models, chat: s(o.chat), vis: s(o.vis) };
}
function send(res, code, obj) {
  if (res.headersSent) return;
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(JSON.stringify(obj));
}
function body(req, res) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > 100000) { reject(new Error('request body too large')); req.destroy(); }
    });
    req.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')); }
      catch (_) { send(res, 400, { error: 'invalid JSON' }); resolve(null); }
    });
    req.on('error', reject);
  });
}
function admin(req) {
  return safeEqual(req.headers['x-admin-user'] || '', ADMIN_USER) && safeEqual(req.headers['x-admin-password'] || '', ADMIN_PASSWORD);
}
function needAdmin(req, res) {
  if (!admin(req)) { send(res, 401, { error: 'admin authentication required' }); return false; }
  return true;
}
function keyString() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = 'GDZ';
  for (let b = 0; b < 3; b++) {
    let p = '';
    for (let i = 0; i < 4; i++) p += chars[crypto.randomInt(chars.length)];
    s += '-' + p;
  }
  return s;
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS gdz_app_config (
      id SMALLINT PRIMARY KEY CHECK (id = 1),
      config JSONB NOT NULL,
      updated_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS gdz_access_keys (
      id UUID PRIMARY KEY,
      key_hash CHAR(64) NOT NULL UNIQUE,
      note VARCHAR(80) NOT NULL DEFAULT '',
      duration_days INTEGER NOT NULL CHECK (duration_days IN (0,1,7,30,90,365)),
      created_at BIGINT NOT NULL,
      activated_at BIGINT,
      expires_at BIGINT,
      device_hash CHAR(64),
      revoked BOOLEAN NOT NULL DEFAULT FALSE
    );
    CREATE INDEX IF NOT EXISTS gdz_access_keys_created_idx ON gdz_access_keys (created_at DESC);
  `);
  console.log('Supabase PostgreSQL tables are ready.');
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');
    const route = u.pathname;

    if (route === '/' && req.method === 'GET') return send(res, 200, { ok: true, service: 'GDZ-AI', storage: 'postgresql' });

    if (route === '/config' && req.method === 'GET') {
      const result = await pool.query('SELECT config FROM gdz_app_config WHERE id = 1');
      return send(res, 200, result.rows[0] ? cleanConfig(result.rows[0].config) : EMPTY);
    }

    if (route === '/config' && req.method === 'PUT') {
      if (!needAdmin(req, res)) return;
      const obj = await body(req, res); if (obj === null) return;
      const config = cleanConfig(obj);
      if (!/^https:\/\//.test(config.serviceUrl) || !config.key || !config.models.length)
        return send(res, 400, { error: 'serviceUrl (https), key and models are required' });
      await pool.query(
        `INSERT INTO gdz_app_config (id, config, updated_at) VALUES (1, $1::jsonb, $2)
         ON CONFLICT (id) DO UPDATE SET config = EXCLUDED.config, updated_at = EXCLUDED.updated_at`,
        [JSON.stringify(config), Date.now()]
      );
      return send(res, 200, { ok: true });
    }

    if (route === '/admin/login' && req.method === 'POST') {
      const obj = await body(req, res); if (obj === null) return;
      if (safeEqual(obj.username || '', ADMIN_USER) && safeEqual(obj.password || '', ADMIN_PASSWORD))
        return send(res, 200, { ok: true });
      return send(res, 401, { error: 'wrong admin login or password' });
    }

    if (route === '/admin/keys' && req.method === 'GET') {
      if (!needAdmin(req, res)) return;
      const result = await pool.query(
        `SELECT id, note, duration_days, created_at, activated_at, expires_at, revoked
         FROM gdz_access_keys ORDER BY created_at DESC`
      );
      const keys = result.rows.map(r => ({
        id: r.id, note: r.note || '', durationDays: Number(r.duration_days),
        createdAt: Number(r.created_at), activatedAt: r.activated_at == null ? null : Number(r.activated_at),
        expiresAt: r.expires_at == null ? null : Number(r.expires_at),
        used: r.activated_at != null, revoked: !!r.revoked
      }));
      return send(res, 200, { keys });
    }

    if (route === '/admin/keys' && req.method === 'POST') {
      if (!needAdmin(req, res)) return;
      const obj = await body(req, res); if (obj === null) return;
      const days = Number(obj.durationDays);
      if (![1, 7, 30, 90, 365, 0].includes(days))
        return send(res, 400, { error: 'durationDays must be 1, 7, 30, 90, 365 or 0 (unlimited)' });
      const key = keyString();
      const note = String(obj.note || '').slice(0, 80);
      const id = crypto.randomUUID();
      await pool.query(
        `INSERT INTO gdz_access_keys (id, key_hash, note, duration_days, created_at)
         VALUES ($1, $2, $3, $4, $5)`,
        [id, sha(key), note, days, Date.now()]
      );
      return send(res, 201, { ok: true, key, note, durationDays: days });
    }

    const revoke = route.match(/^\/admin\/keys\/([a-f0-9-]+)$/i);
    if (revoke && req.method === 'DELETE') {
      if (!needAdmin(req, res)) return;
      const result = await pool.query('UPDATE gdz_access_keys SET revoked = TRUE WHERE id = $1 RETURNING id', [revoke[1]]);
      if (!result.rowCount) return send(res, 404, { error: 'key not found' });
      return send(res, 200, { ok: true });
    }

    if (route === '/activate' && req.method === 'POST') {
      const obj = await body(req, res); if (obj === null) return;
      const key = String(obj.key || '').trim().toUpperCase();
      const device = String(obj.deviceId || '');
      if (!key || device.length < 12) return send(res, 400, { error: 'key and deviceId required' });
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const found = await client.query('SELECT * FROM gdz_access_keys WHERE key_hash = $1 FOR UPDATE', [sha(key)]);
        const r = found.rows[0];
        if (!r || r.revoked) { await client.query('ROLLBACK'); return send(res, 403, { error: 'invalid or revoked key' }); }
        const deviceHash = sha(device);
        if (r.activated_at != null && r.device_hash !== deviceHash) {
          await client.query('ROLLBACK');
          return send(res, 409, { error: 'this one-time key has already been used on another device' });
        }
        if (r.activated_at == null) {
          const now = Date.now();
          const expiresAt = Number(r.duration_days) ? now + Number(r.duration_days) * 86400000 : 0;
          await client.query(
            'UPDATE gdz_access_keys SET activated_at = $1, device_hash = $2, expires_at = $3 WHERE id = $4',
            [now, deviceHash, expiresAt, r.id]
          );
          r.activated_at = now; r.expires_at = expiresAt;
        }
        if (Number(r.expires_at || 0) && Date.now() >= Number(r.expires_at)) {
          await client.query('ROLLBACK'); return send(res, 403, { error: 'access key expired' });
        }
        await client.query('COMMIT');
        return send(res, 200, { ok: true, expiresAt: Number(r.expires_at || 0) || null });
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {}); throw e;
      } finally { client.release(); }
    }

    if (route === '/verify' && req.method === 'POST') {
      const obj = await body(req, res); if (obj === null) return;
      const key = String(obj.key || '').trim().toUpperCase();
      const device = String(obj.deviceId || '');
      const result = await pool.query('SELECT * FROM gdz_access_keys WHERE key_hash = $1 LIMIT 1', [sha(key)]);
      const r = result.rows[0];
      const expired = r && r.expires_at != null && Number(r.expires_at) > 0 && Date.now() >= Number(r.expires_at);
      if (!r || r.revoked || r.activated_at == null || r.device_hash !== sha(device) || expired)
        return send(res, 403, { ok: false, error: expired ? 'access key expired' : 'access denied' });
      return send(res, 200, { ok: true, expiresAt: Number(r.expires_at || 0) || null });
    }

    return send(res, 404, { error: 'not found' });
  } catch (err) {
    console.error('Request failed:', err && err.message ? err.message : err);
    return send(res, 500, { error: 'internal server error' });
  }
});

(async () => {
  try {
    await initDatabase();
    server.listen(PORT, () => console.log('GDZ-AI server listening on ' + PORT));
  } catch (err) {
    console.error('Database startup failed:', err && err.message ? err.message : err);
    process.exit(1);
  }
})();

process.on('SIGTERM', async () => {
  server.close();
  await pool.end().catch(() => {});
  process.exit(0);
});
