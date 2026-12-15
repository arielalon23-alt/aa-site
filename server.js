'use strict';
// AA site server: serves the landing page, stores leads and reviews in Postgres,
// and provides a password-protected admin page at /admin.
//
// Environment variables (set in Railway):
//   DATABASE_URL    - Postgres connection string (reference to the Postgres service)
//   ADMIN_PASSWORD  - password for the admin page (set by the owner)
//   PORT            - set by Railway (defaults to 8080)

const express = require('express');
const crypto = require('crypto');
const path = require('path');

const PUBLIC_DIR = path.join(__dirname, 'public');
const COOKIE = 'aa_admin';
const SESSION_DAYS = 30;

// Reviews that were already on the site before the database existed.
const SEED_REVIEWS = [
  { name: 'דור', company: '', role: '', rating: 5, text: 'איש מקצוע ברמה הגבוהה ביותר. אמין ומסור, תמיד נגיש וזמין! ממליץ בחום!' },
  { name: 'רינה', company: 'תאגיד', role: '', rating: 5, text: 'חברה אמינה ומקצועית, שירות אדיב, רמה גבוהה. ממליצה בחום!' },
  { name: 'רוזי מישעלי', company: '', role: '', rating: 5, text: 'אמינה, מקצועית ויסודית. ממליצה בחום!' },
  { name: 'אילון סבח', company: '', role: '', rating: 5, text: 'שירות מקצועי ואמין, מספר 1 בתחום. באמת אין מה להוסיף, אלופים!' },
  { name: 'טל', company: 'תאגיד', role: 'כוח אדם', rating: 5, text: 'שירות אדיב מאוד, מטפל בכל תקלה בזמן. דואג לכל עובד ולכל פרט בדירה!' }
];

const LEAD_STATUSES = ['new', 'in_progress', 'closed', 'irrelevant'];
const REVIEW_STATUSES = ['pending', 'approved', 'hidden'];

// ---------- small helpers ----------
const str = (v, max) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '').trim().slice(0, max);

function rateLimiter(limit, windowMs) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now();
    const key = req.ip || 'x';
    const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
    if (arr.length >= limit) return res.status(429).json({ error: 'יותר מדי ניסיונות, נסו שוב מאוחר יותר' });
    arr.push(now);
    hits.set(key, arr);
    if (hits.size > 5000) hits.clear();
    next();
  };
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// ---------- database ----------
async function initDb(pool) {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS reviews (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      company TEXT NOT NULL DEFAULT '',
      role TEXT NOT NULL DEFAULT '',
      rating INT NOT NULL DEFAULT 5,
      text TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS leads (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL DEFAULT '',
      company TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL DEFAULT '',
      city TEXT NOT NULL DEFAULT '',
      address TEXT NOT NULL DEFAULT '',
      origin TEXT NOT NULL DEFAULT '',
      workers TEXT NOT NULL DEFAULT '',
      entry_date TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'new',
      notes TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
  const seeded = await pool.query(`SELECT v FROM settings WHERE k = 'reviews_seeded'`);
  if (!seeded.rows.length) {
    // oldest first, so the newest seeded review shows first
    const base = Date.now() - SEED_REVIEWS.length * 60000;
    for (let i = 0; i < SEED_REVIEWS.length; i++) {
      const r = SEED_REVIEWS[i];
      await pool.query(
        `INSERT INTO reviews (name, company, role, rating, text, status, created_at) VALUES ($1,$2,$3,$4,$5,'approved',$6)`,
        [r.name, r.company, r.role, r.rating, r.text, new Date(base + i * 60000)]
      );
    }
    await pool.query(`INSERT INTO settings (k, v) VALUES ('reviews_seeded', '1')`);
  }
  let secret = (await pool.query(`SELECT v FROM settings WHERE k = 'session_secret'`)).rows[0];
  if (!secret) {
    const v = crypto.randomBytes(32).toString('hex');
    await pool.query(`INSERT INTO settings (k, v) VALUES ('session_secret', $1) ON CONFLICT (k) DO NOTHING`, [v]);
    secret = (await pool.query(`SELECT v FROM settings WHERE k = 'session_secret'`)).rows[0];
  }
  return secret.v;
}

// ---------- app ----------
function createApp({ pool, adminPassword }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  let secret = null;
  let dbReady = false;
  const ready = pool
    ? initDb(pool).then(s => { secret = s; dbReady = true; }).catch(err => { console.error('DB init failed:', err.message); })
    : Promise.resolve();
  app.locals.ready = ready;

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    next();
  });
  app.use(express.json({ limit: '20kb' }));

  const needDb = (req, res, next) => (dbReady ? next() : res.status(503).json({ error: 'המערכת עדיין לא מחוברת למסד הנתונים' }));

  // ----- sessions -----
  const sign = (exp) => crypto.createHmac('sha256', secret).update('admin:' + exp).digest('hex');
  const isAdmin = (req) => {
    if (!secret || !adminPassword) return false;
    const tok = parseCookies(req)[COOKIE] || '';
    const [exp, sig] = tok.split('.');
    if (!exp || !sig || Number(exp) < Date.now()) return false;
    return safeEqual(sig, sign(exp));
  };
  const sameOrigin = (req) => {
    const o = req.headers.origin;
    if (!o) return true; // same-origin fetches from some browsers omit Origin on GET; SameSite=Strict cookie still applies
    try { return new URL(o).host === req.headers.host; } catch { return false; }
  };
  const requireAdmin = (req, res, next) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: 'forbidden' });
    if (!isAdmin(req)) return res.status(401).json({ error: 'צריך להתחבר' });
    next();
  };

  // ----- public API -----
  app.get('/api/reviews', needDb, async (req, res) => {
    const { rows } = await pool.query(
      `SELECT id, name, company, role, rating, text FROM reviews WHERE status = 'approved' ORDER BY created_at DESC LIMIT 100`
    );
    res.set('Cache-Control', 'no-store').json(rows);
  });

  app.post('/api/reviews', rateLimiter(5, 60 * 60 * 1000), needDb, async (req, res) => {
    const b = req.body || {};
    if (str(b.website, 100)) return res.json({ ok: true }); // honeypot
    const name = str(b.name, 80);
    const text = str(b.text, 1000);
    let rating = parseInt(b.rating, 10);
    if (!(rating >= 1 && rating <= 5)) rating = 5;
    if (!name || text.length < 3) return res.status(400).json({ error: 'נא למלא שם וטקסט להמלצה' });
    await pool.query(
      `INSERT INTO reviews (name, company, role, rating, text, status) VALUES ($1,$2,$3,$4,$5,'approved')`,
      [name, str(b.company, 120), str(b.role, 80), rating, text]
    );
    res.json({ ok: true });
  });

  app.post('/api/leads', rateLimiter(20, 60 * 60 * 1000), needDb, async (req, res) => {
    const b = req.body || {};
    if (str(b.website, 100)) return res.json({ ok: true }); // honeypot
    const lead = {
      name: str(b.name, 100), company: str(b.company, 120), phone: str(b.phone, 40),
      city: str(b.city, 80), address: str(b.address, 300), origin: str(b.origin, 80),
      workers: str(b.workers, 20), entry_date: str(b.date, 20)
    };
    if (!Object.values(lead).some(Boolean)) return res.status(400).json({ error: 'empty' });
    await pool.query(
      `INSERT INTO leads (name, company, phone, city, address, origin, workers, entry_date) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [lead.name, lead.company, lead.phone, lead.city, lead.address, lead.origin, lead.workers, lead.entry_date]
    );
    res.json({ ok: true });
  });

  // ----- admin auth -----
  app.post('/admin/login', rateLimiter(10, 15 * 60 * 1000), async (req, res) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: 'forbidden' });
    if (!adminPassword) return res.status(503).json({ error: 'עדיין לא הוגדרה סיסמה (ADMIN_PASSWORD ב-Railway)' });
    if (!dbReady) return res.status(503).json({ error: 'המערכת עדיין לא מחוברת למסד הנתונים' });
    if (!safeEqual(str((req.body || {}).password, 200), adminPassword)) {
      return res.status(401).json({ error: 'סיסמה שגויה' });
    }
    const exp = Date.now() + SESSION_DAYS * 86400000;
    res.setHeader('Set-Cookie',
      `${COOKIE}=${exp}.${sign(exp)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`);
    res.json({ ok: true });
  });

  app.post('/admin/logout', (req, res) => {
    res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`);
    res.json({ ok: true });
  });

  app.get('/admin/api/me', (req, res) => {
    res.set('Cache-Control', 'no-store').json({ admin: isAdmin(req), db: dbReady, passwordSet: !!adminPassword });
  });

  // ----- admin API -----
  app.get('/admin/api/leads', requireAdmin, async (req, res) => {
    const { rows } = await pool.query(`SELECT * FROM leads ORDER BY created_at DESC LIMIT 2000`);
    res.set('Cache-Control', 'no-store').json(rows);
  });

  app.patch('/admin/api/leads/:id', requireAdmin, async (req, res) => {
    const b = req.body || {};
    const sets = [];
    const vals = [];
    if (b.status !== undefined) {
      if (!LEAD_STATUSES.includes(b.status)) return res.status(400).json({ error: 'bad status' });
      vals.push(b.status); sets.push(`status = $${vals.length}`);
    }
    if (b.notes !== undefined) { vals.push(str(b.notes, 5000)); sets.push(`notes = $${vals.length}`); }
    if (!sets.length) return res.status(400).json({ error: 'nothing to update' });
    vals.push(parseInt(req.params.id, 10));
    const { rows } = await pool.query(
      `UPDATE leads SET ${sets.join(', ')}, updated_at = now() WHERE id = $${vals.length} RETURNING *`, vals);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  });

  app.delete('/admin/api/leads/:id', requireAdmin, async (req, res) => {
    await pool.query(`DELETE FROM leads WHERE id = $1`, [parseInt(req.params.id, 10)]);
    res.json({ ok: true });
  });

  app.get('/admin/api/leads.csv', requireAdmin, async (req, res) => {
    const { rows } = await pool.query(`SELECT * FROM leads ORDER BY created_at DESC`);
    const cols = ['created_at', 'status', 'name', 'company', 'phone', 'city', 'address', 'origin', 'workers', 'entry_date', 'notes'];
    const head = ['תאריך פנייה', 'סטטוס', 'שם', 'חברה', 'טלפון', 'עיר', 'כתובת / מיקום', 'מוצא', 'מספר עובדים', 'מועד כניסה', 'הערות'];
    const esc = (v) => {
      let s = v instanceof Date ? v.toISOString() : String(v ?? '');
      if (/^[=+\-@]/.test(s)) s = "'" + s; // avoid spreadsheet formulas
      return '"' + s.replace(/"/g, '""') + '"';
    };
    const csv = '﻿' + [head.map(esc).join(','), ...rows.map(r => cols.map(c => esc(r[c])).join(','))].join('\r\n');
    res.set('Content-Type', 'text/csv; charset=utf-8')
      .set('Content-Disposition', 'attachment; filename="leads.csv"')
      .send(csv);
  });

  app.get('/admin/api/reviews', requireAdmin, async (req, res) => {
    const { rows } = await pool.query(`SELECT * FROM reviews ORDER BY created_at DESC LIMIT 1000`);
    res.set('Cache-Control', 'no-store').json(rows);
  });

  app.patch('/admin/api/reviews/:id', requireAdmin, async (req, res) => {
    const b = req.body || {};
    if (!REVIEW_STATUSES.includes(b.status)) return res.status(400).json({ error: 'bad status' });
    const { rows } = await pool.query(`UPDATE reviews SET status = $1 WHERE id = $2 RETURNING *`,
      [b.status, parseInt(req.params.id, 10)]);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  });

  app.delete('/admin/api/reviews/:id', requireAdmin, async (req, res) => {
    await pool.query(`DELETE FROM reviews WHERE id = $1`, [parseInt(req.params.id, 10)]);
    res.json({ ok: true });
  });

  // ----- pages -----
  app.get(['/admin', '/admin/'], (req, res) => {
    res.set('Cache-Control', 'no-store').set('X-Robots-Tag', 'noindex').sendFile(path.join(PUBLIC_DIR, 'admin.html'));
  });
  app.get('/health', (req, res) => res.json({ ok: true, db: dbReady }));
  app.use(express.static(PUBLIC_DIR, { extensions: ['html'], index: 'index.html' }));

  // errors
  app.use((err, req, res, next) => {
    console.error(err);
    res.status(500).json({ error: 'שגיאת שרת' });
  });
  return app;
}

module.exports = { createApp };

if (require.main === module) {
  let pool = null;
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    const url = process.env.DATABASE_URL;
    const internal = /\.railway\.internal|localhost|127\.0\.0\.1/.test(url);
    pool = new Pool({ connectionString: url, ssl: internal ? false : { rejectUnauthorized: false }, max: 5 });
    pool.on('error', e => console.error('pg pool error', e.message));
  } else {
    console.warn('DATABASE_URL is not set: serving the site without leads/reviews storage.');
  }
  const app = createApp({ pool, adminPassword: process.env.ADMIN_PASSWORD || '' });
  // Listen on Railway's PORT and also on 8080, which the custom domains target.
  const ports = [...new Set([Number(process.env.PORT) || 8080, 8080])];
  for (const port of ports) app.listen(port, '0.0.0.0', () => console.log('AA site listening on', port));
}
