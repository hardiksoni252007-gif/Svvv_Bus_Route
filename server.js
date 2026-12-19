import 'dotenv/config';
import express from 'express';
import { MongoClient, ObjectId } from 'mongodb';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const {
  PORT = 3000,
  JWT_SECRET,
  ADMIN_EMAIL,
  ADMIN_PASSWORD,
  MONGODB_URI,
  MONGODB_DB = 'bus_routes'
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

if (!MONGODB_URI) {
  console.error('Set MONGODB_URI to connect the app to MongoDB');
  process.exit(1);
}

const ADMIN = ADMIN_EMAIL.trim().toLowerCase();

let users;
let buses;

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

const asyncRoute = handler => (req, res, next) =>
  Promise.resolve(handler(req, res, next)).catch(next);

const auth = asyncRoute(async (req, res, next) => {
  let payload;
  try {
    payload = jwt.verify(
      cookies(req).t || '',
      JWT_SECRET
    );
  } catch {
    return res.status(401).json({
      error: 'Please log in'
    });
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    typeof payload.id !== 'string' ||
    !ObjectId.isValid(payload.id)
  ) {
    return res.status(401).json({ error: 'Please log in' });
  }

  const user = await users.findOne({
    _id: new ObjectId(payload.id)
  });

  if (!user) {
    return res.status(401).json({ error: 'Please log in' });
  }

  req.user = user;
  next();
});

const admin = (req, res, next) =>
  req.user.role === 'admin'
    ? next()
    : res.status(403).json({
        error: 'Admins only'
      });

const pub = u => ({
  id: u._id.toString(),
  name: u.name,
  email: u.email,
  role: u.role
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

function setSession(res, u) {
  const token = jwt.sign(
    { id: u._id.toString() },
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

app.post('/api/signup', signupLimit, asyncRoute(async (req, res) => {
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

  const u = {
    name: nm,
    email: em,
    hash: bcrypt.hashSync(password, 10),
    role: 'student',
    created_at: Date.now()
  };

  try {
    const result = await users.insertOne(u);
    u._id = result.insertedId;
  } catch (error) {
    if (error.code === 11000) {
      return res.status(409).json({
        error: 'This email is already registered. Log in instead.'
      });
    }
    throw error;
  }

  setSession(res, u);
  res.json(pub(u));
}));

app.post('/api/login', loginLimit, asyncRoute(async (req, res) => {
  const { email, password } = req.body || {};

  const u = await users.findOne({
    email: String(email || '')
      .trim()
      .toLowerCase()
  });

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
}));

app.post('/api/logout', (req, res) => {
  res.clearCookie('t');
  res.json({ ok: true });
});

app.get('/api/me', asyncRoute(async (req, res) => {
  let payload;
  try {
    payload = jwt.verify(
      cookies(req).t || '',
      JWT_SECRET
    );
  } catch {
    return res.json(null);
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    typeof payload.id !== 'string' ||
    !ObjectId.isValid(payload.id)
  ) {
    return res.json(null);
  }

  const user = await users.findOne({
    _id: new ObjectId(payload.id)
  });

  res.json(user ? pub(user) : null);
}));

/* ---------- live updates ---------- */

const clients = new Set();

app.get(
  '/api/stream',
  auth,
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

app.get('/api/buses', auth, asyncRoute(async (req, res) => {
  const rows = await buses.find({}).toArray();
  rows.sort((a, b) =>
    a.number.localeCompare(
      b.number,
      undefined,
      { numeric: true }
    )
  );

  res.json(rows.map(bus => ({
    id: bus._id.toString(),
    number: bus.number,
    route: bus.route,
    timing: bus.timing,
    updated_at: bus.updated_at
  })));
}));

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
  asyncRoute(async (req, res) => {
    const b = clean(req.body || {});

    if (!b.number || !b.route) {
      return res.status(400).json({
        error:
          'Bus number and route are required'
      });
    }

    try {
      await buses.insertOne({
        ...b,
        updated_at: Date.now()
      });
    } catch (error) {
      if (error.code === 11000) {
        return res.status(409).json({
          error: 'That bus number already exists'
        });
      }
      throw error;
    }

    push();
    res.json({ ok: true });
  })
);

app.put(
  '/api/buses/:id',
  auth,
  admin,
  asyncRoute(async (req, res) => {
    const b = clean(req.body || {});

    if (!b.number || !b.route) {
      return res.status(400).json({
        error: 'Bus number and route are required'
      });
    }

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid bus ID' });
    }

    try {
      const result = await buses.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { ...b, updated_at: Date.now() } }
      );
      if (!result.matchedCount) {
        return res.status(404).json({ error: 'Bus not found' });
      }
    } catch (error) {
      if (error.code === 11000) {
        return res.status(409).json({
          error: 'That bus number already exists'
        });
      }
      throw error;
    }

    push();

    res.json({ ok: true });
  })
);

app.delete(
  '/api/buses/:id',
  auth,
  admin,
  asyncRoute(async (req, res) => {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid bus ID' });
    }

    const result = await buses.deleteOne({
      _id: new ObjectId(req.params.id)
    });
    if (!result.deletedCount) {
      return res.status(404).json({ error: 'Bus not found' });
    }

    push();

    res.json({ ok: true });
  })
);

/* ---------- students ---------- */

app.get(
  '/api/students',
  auth,
  admin,
  asyncRoute(async (req, res) => {
    const rows = await users
      .find({ role: 'student' }, { projection: { name: 1, email: 1 } })
      .sort({ created_at: -1 })
      .toArray();

    res.json(rows.map(user => ({
      id: user._id.toString(),
      name: user.name,
      email: user.email
    })));
  })
);

app.get('/database', auth, admin, asyncRoute(async (req, res) => {
  const [userRows, busRows] = await Promise.all([
    users.find({}, { projection: { name: 1, email: 1, role: 1, created_at: 1 } }).toArray(),
    buses.find({}).toArray()
  ]);
  res.json({
    users: userRows.map(user => ({
      id: user._id.toString(),
      name: user.name,
      email: user.email,
      role: user.role,
      created_at: user.created_at
    })),
    buses: busRows.map(bus => ({
      id: bus._id.toString(),
      number: bus.number,
      route: bus.route,
      timing: bus.timing,
      updated_at: bus.updated_at
    }))
  });
}));

app.get('/healthz', (req, res) => {
  res.send('ok');
});

app.use((error, req, res, next) => {
  console.error('Request failed:', error.message);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: 'Internal server error' });
});

async function start() {
  const client = new MongoClient(MONGODB_URI);

  try {
    await client.connect();
    const database = client.db(MONGODB_DB);
    users = database.collection('users');
    buses = database.collection('buses');

    await Promise.all([
      users.createIndex({ email: 1 }, { unique: true }),
      buses.createIndex({ number: 1 }, { unique: true })
    ]);

    await users.updateOne(
      { email: ADMIN },
      {
        $set: {
          hash: bcrypt.hashSync(ADMIN_PASSWORD, 10),
          role: 'admin'
        },
        $setOnInsert: {
          name: 'Admin',
          created_at: Date.now()
        }
      },
      { upsert: true }
    );
    await users.updateMany(
      { role: 'admin', email: { $ne: ADMIN } },
      { $set: { role: 'student' } }
    );

    const server = app.listen(PORT, () => {
      console.log(`Svvv_bus_routes is active on port ${PORT}`);
    });
    server.on('error', error => {
      console.error('Failed to start HTTP server:', error.message);
      process.exit(1);
    });
  } catch (error) {
    await client.close().catch(() => {});
    throw error;
  }
}

start().catch(error => {
  console.error('MongoDB startup failed:', error.message);
  process.exit(1);
});