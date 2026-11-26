import 'dotenv/config';
import express from 'express';
import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import path from 'path';
import { fileURLToPath } from 'url';

console.log('JWT_SECRET:', process.env.JWT_SECRET);
console.log('ADMIN_EMAIL:', process.env.ADMIN_EMAIL);
console.log('ADMIN_PASSWORD:', process.env.ADMIN_PASSWORD);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const {
  PORT = 3000,
  JWT_SECRET,
  ADMIN_EMAIL,
  ADMIN_PASSWORD,
  DB_PATH = './data.db',
  UPI_ID = 'hardiksoni252007@okaxis',
  UPI_NAME = 'Hardik Soni'
} = process.env;

if (
  !JWT_SECRET ||
  JWT_SECRET.length < 16 ||
  !ADMIN_EMAIL ||
  !ADMIN_PASSWORD ||
  ADMIN_PASSWORD.length < 8
) {
  console.error(
    'Set JWT_SECRET (16+ chars), ADMIN_EMAIL and ADMIN_PASSWORD (8+ chars)'
  );
  process.exit(1);
}

const ADMIN = ADMIN_EMAIL.trim().toLowerCase();

const db = new Database(DB_PATH);

db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  name TEXT,
  email TEXT UNIQUE,
  hash TEXT,
  role TEXT,
  paid INTEGER DEFAULT 0,
  payment_id TEXT,
  paid_at INTEGER,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS buses(
  id INTEGER PRIMARY KEY,
  number TEXT UNIQUE,
  route TEXT,
  timing TEXT,
  updated_at INTEGER
);
`);

const adminHash = bcrypt.hashSync(ADMIN_PASSWORD, 10);

const ex = db
  .prepare('SELECT id FROM users WHERE email=?')
  .get(ADMIN);

if (ex) {
  db.prepare(
    "UPDATE users SET hash=?, role='admin', paid=1 WHERE id=?"
  ).run(adminHash, ex.id);
} else {
  db.prepare(
    "INSERT INTO users(name,email,hash,role,paid,created_at) VALUES('Admin',?,?,'admin',1,?)"
  ).run(ADMIN, adminHash, Date.now());
}

db.prepare(
  "UPDATE users SET role='student' WHERE role='admin' AND email!=?"
).run(ADMIN);

const app = express();

app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const cookies = req =>
  Object.fromEntries(
    (req.headers.cookie || '')
      .split(';')
      .filter(Boolean)
      .map(c => {
        const i = c.indexOf('=');
        return [
          c.slice(0, i).trim(),
          decodeURIComponent(c.slice(i + 1))
        ];
      })
  );

function auth(req, res, next) {
  try {
    const { id } = jwt.verify(
      cookies(req).t || '',
      JWT_SECRET
    );

    const u = db
      .prepare('SELECT * FROM users WHERE id=?')
      .get(id);

    if (!u) throw new Error();

    req.user = u;
    next();
  } catch {
    res.status(401).json({
      error: 'Please log in'
    });
  }
}

const admin = (req, res, next) =>
  req.user.role === 'admin'
    ? next()
    : res.status(403).json({
        error: 'Admins only'
      });

const paid = (req, res, next) =>
  req.user.paid || req.user.role === 'admin'
    ? next()
    : res.status(402).json({
        error: 'Payment required'
      });

const pub = u => ({
  id: u.id,
  name: u.name,
  email: u.email,
  role: u.role,
  paid: !!u.paid
});

const hits = new Map();

const limiter = (max, key) => (req, res, next) => {
  const k = key(req);
  const now = Date.now();

  const a = (hits.get(k) || []).filter(
    t => now - t < 600000
  );

  a.push(now);

  hits.set(k, a);

  if (a.length > max) {
    return res.status(429).json({
      error: 'Too many attempts. Try again in 10 minutes.'
    });
  }

  next();
};

setInterval(() => hits.clear(), 3600000);

const loginLimit = limiter(
  10,
  r =>
    'l|' +
    r.ip +
    '|' +
    String((r.body || {}).email || '').toLowerCase()
);

const signupLimit = limiter(
  100,
  r => 's|' + r.ip
);

const payLimit = limiter(
  10,
  r => 'p|' + r.user.id
);

function setSession(res, u) {
  const token = jwt.sign(
    { id: u.id },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  res.cookie('t', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 864e5
  });
}

/* ---------- accounts ---------- */

app.post('/api/signup', signupLimit, (req, res) => {
  const { name, email, password } = req.body || {};

  const em = String(email || '')
    .trim()
    .toLowerCase();

  const nm = String(name || '')
    .trim()
    .slice(0, 80);

  if (!nm) {
    return res.status(400).json({
      error: 'Enter your name'
    });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) {
    return res.status(400).json({
      error: 'Enter a valid email ID'
    });
  }

  if (String(password || '').length < 8) {
    return res.status(400).json({
      error:
        'Password must be at least 8 characters'
    });
  }

  try {
    const r = db
      .prepare(
        "INSERT INTO users(name,email,hash,role,created_at) VALUES(?,?,?,'student',?)"
      )
      .run(
        nm,
        em,
        bcrypt.hashSync(password, 10),
        Date.now()
      );

    const u = db
      .prepare(
        'SELECT * FROM users WHERE id=?'
      )
      .get(r.lastInsertRowid);

    setSession(res, u);

    res.json(pub(u));
  } catch {
    res.status(409).json({
      error:
        'This email is already registered. Log in instead.'
    });
  }
});

app.post('/api/login', loginLimit, (req, res) => {
  const { email, password } = req.body || {};

  const u = db
    .prepare('SELECT * FROM users WHERE email=?')
    .get(
      String(email || '')
        .trim()
        .toLowerCase()
    );

  if (
    !u ||
    !bcrypt.compareSync(
      String(password || ''),
      u.hash
    )
  ) {
    return res.status(401).json({
      error: 'Wrong email or password'
    });
  }

  setSession(res, u);

  res.json(pub(u));
});

app.post('/api/logout', (req, res) => {
  res.clearCookie('t');
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => {
  res.json(pub(req.user));
});

app.get('/api/config', (req, res) => {
  res.json({
    upi: UPI_ID,
    name: UPI_NAME,
    amount: 250
  });
});

/* ---------- payment ---------- */

app.post(
  '/api/pay/submit',
  auth,
  payLimit,
  (req, res) => {
    if (req.user.paid) {
      return res.json({ ok: true });
    }

    const utr = String(
      (req.body || {}).utr || ''
    ).trim();

    if (!/^\d{12}$/.test(utr)) {
      return res.status(400).json({
        error:
          'UTR must be exactly 12 digits'
      });
    }

    if (
      db
        .prepare(
          'SELECT 1 FROM users WHERE payment_id=?'
        )
        .get(utr)
    ) {
      return res.status(409).json({
        error:
          'This transaction reference was already used'
      });
    }

    db.prepare(
      'UPDATE users SET paid=1,payment_id=?,paid_at=? WHERE id=?'
    ).run(
      utr,
      Date.now(),
      req.user.id
    );

    res.json({ ok: true });
  }
);

/* ---------- live updates ---------- */

const clients = new Set();

app.get(
  '/api/stream',
  auth,
  paid,
  (req, res) => {
    res.set({
      'Content-Type':
        'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive'
    });

    res.flushHeaders();

    res.write('retry: 3000\n\n');

    clients.add(res);

    req.on('close', () =>
      clients.delete(res)
    );
  }
);

const push = () =>
  clients.forEach(r =>
    r.write('data: update\n\n')
  );

setInterval(
  () =>
    clients.forEach(r =>
      r.write(': ping\n\n')
    ),
  25000
);

/* ---------- buses ---------- */

app.get('/api/buses', auth, paid, (req, res) => {
  const rows = db
    .prepare('SELECT * FROM buses')
    .all();

  rows.sort((a, b) =>
    a.number.localeCompare(
      b.number,
      undefined,
      { numeric: true }
    )
  );

  res.json(rows);
});

const clean = b => ({
  number: String(
    b.number || ''
  ).trim().slice(0, 20),
  route: String(
    b.route || ''
  ).trim().slice(0, 200),
  timing: String(
    b.timing || ''
  ).trim().slice(0, 100)
});

app.post(
  '/api/buses',
  auth,
  admin,
  (req, res) => {
    const b = clean(req.body || {});

    if (!b.number || !b.route) {
      return res.status(400).json({
        error:
          'Bus number and route are required'
      });
    }

    try {
      db.prepare(
        'INSERT INTO buses(number,route,timing,updated_at) VALUES(?,?,?,?)'
      ).run(
        b.number,
        b.route,
        b.timing,
        Date.now()
      );
    } catch {
      return res.status(409).json({
        error:
          'That bus number already exists'
      });
    }

    push();
    res.json({ ok: true });
  }
);

app.put(
  '/api/buses/:id',
  auth,
  admin,
  (req, res) => {
    const b = clean({
      number: 'x',
      ...(req.body || {})
    });

    if (!b.route) {
      return res.status(400).json({
        error: 'Route is required'
      });
    }

    db.prepare(
      'UPDATE buses SET route=?,timing=?,updated_at=? WHERE id=?'
    ).run(
      b.route,
      b.timing,
      Date.now(),
      req.params.id
    );

    push();

    res.json({ ok: true });
  }
);

app.delete(
  '/api/buses/:id',
  auth,
  admin,
  (req, res) => {
    db.prepare(
      'DELETE FROM buses WHERE id=?'
    ).run(req.params.id);

    push();

    res.json({ ok: true });
  }
);

/* ---------- students ---------- */

app.get(
  '/api/students',
  auth,
  admin,
  (req, res) => {
    res.json(
      db.prepare(
        "SELECT id,name,email,paid,payment_id,paid_at FROM users WHERE role='student' ORDER BY created_at DESC"
      ).all()
    );
  }
);

app.post(
  '/api/students/:id/revoke',
  auth,
  admin,
  (req, res) => {
    db.prepare(
      "UPDATE users SET paid=0 WHERE id=? AND role='student'"
    ).run(req.params.id);

    push();

    res.json({ ok: true });
  }
);
app.get('/api/admin/users', auth, admin, (req, res) => {
  const users = db.prepare(`
    SELECT
      id,
      name,
      email,
      role,
      paid,
      payment_id,
      paid_at,
      created_at
    FROM users
    ORDER BY created_at DESC
  `).all();

  res.json(users);
});

app.get('/api/admin/buses', auth, admin, (req, res) => {
  const buses = db.prepare(`
    SELECT *
    FROM buses
    ORDER BY number
  `).all();

  res.json(buses);
});

app.get('/admin', auth, admin, (req, res) => {
  res.sendFile(
    path.join(__dirname, 'public', 'admin.html')
  );
});

app.get('/database', auth, admin, (req, res) => {
  res.json({
    users: db.prepare(`
      SELECT id,name,email,role,paid,payment_id,paid_at,created_at
      FROM users
    `).all(),

    buses: db.prepare(`
      SELECT *
      FROM buses
    `).all()
  });
});

app.get('/healthz', (req, res) => {
  res.send('ok');
});

app.listen(PORT, () => {
  console.log(
    'Bus app running on port ' + PORT
  );
});