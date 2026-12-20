import 'dotenv/config';
import express from 'express';
import { MongoClient, ObjectId } from 'mongodb';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const {
  PORT = 3000,
  ADMIN_EMAIL,
  MONGODB_URI,
  MONGODB_DB = 'bus_routes',
  FIREBASE_API_KEY,
  FIREBASE_AUTH_DOMAIN,
  FIREBASE_PROJECT_ID,
  FIREBASE_APP_ID,
  FIREBASE_MESSAGING_SENDER_ID
} = process.env;

const EMAIL_LOCAL_PART =
  /^[A-Z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Z0-9!#$%&'*+/=?^_`{|}~-]+)*$/i;

function isValidEmail(email) {
  const value = String(email || '').trim();
  const at = value.lastIndexOf('@');

  if (value.length > 254 || at < 1 || at > 64) {
    return false;
  }

  const local = value.slice(0, at);
  const labels = value.slice(at + 1).split('.');

  return (
    EMAIL_LOCAL_PART.test(local) &&
    labels.length > 1 &&
    labels[labels.length - 1].length >= 2 &&
    labels.every(
      label =>
        label.length <= 63 &&
        /^[A-Z0-9](?:[A-Z0-9-]*[A-Z0-9])?$/i.test(label)
    )
  );
}

function todayISO() {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).formatToParts(new Date());
  const values = Object.fromEntries(parts.map(({ type, value }) => [type, value]));
  return `${values.year}-${values.month}-${values.day}`;
}

function isValidDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.valueOf()) && date.toISOString().slice(0, 10) === value;
}

if (!ADMIN_EMAIL) {
  console.error('Set ADMIN_EMAIL');
  process.exit(1);
}

if (!MONGODB_URI) {
  console.error('Set MONGODB_URI to connect the app to MongoDB');
  process.exit(1);
}

const firebaseConfig = {
  apiKey: FIREBASE_API_KEY,
  authDomain: FIREBASE_AUTH_DOMAIN || `${FIREBASE_PROJECT_ID}.firebaseapp.com`,
  projectId: FIREBASE_PROJECT_ID,
  appId: FIREBASE_APP_ID,
  messagingSenderId: FIREBASE_MESSAGING_SENDER_ID
};
if (
  !firebaseConfig.apiKey ||
  !firebaseConfig.projectId ||
  !firebaseConfig.appId ||
  !firebaseConfig.messagingSenderId
) {
  console.error(
    'Set FIREBASE_API_KEY, FIREBASE_PROJECT_ID, FIREBASE_APP_ID, and FIREBASE_MESSAGING_SENDER_ID'
  );
  process.exit(1);
}

const ADMIN = ADMIN_EMAIL.trim().toLowerCase();
const firebaseJwks = createRemoteJWKSet(
  new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com')
);

async function verifyFirebaseIdToken(token) {
  const { payload } = await jwtVerify(token, firebaseJwks, {
    algorithms: ['RS256'],
    audience: FIREBASE_PROJECT_ID,
    issuer: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`,
    requiredClaims: ['exp', 'iat', 'sub']
  });
  return payload;
}

let users;
let firstShiftBuses;
let secondShiftBuses;
let routePresets;
let settings;

const busesForShift = shift => shift === 'second' ? secondShiftBuses : firstShiftBuses;
const normalizeRouteName = name => name.trim().toLowerCase();

const app = express();

app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false, limit: '1kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.get('/api/config', (req, res) => {
  res.json({ firebaseConfig });
});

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

async function userFromFirebaseToken(token) {
  let payload;
  try {
    payload = await verifyFirebaseIdToken(token);
  } catch {
    return null;
  }

  if (
    typeof payload.sub !== 'string' ||
    !payload.sub ||
    payload.email_verified !== true
  ) {
    return null;
  }

  return users.findOne({ firebase_uid: payload.sub });
}

const auth = asyncRoute(async (req, res, next) => {
  const user = await userFromFirebaseToken(cookies(req).t || '');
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

const firebaseSessionLimit = limiter(30, req => 'f|' + req.ip);
const firebasePendingLimit = limiter(30, req => 'p|' + req.ip);

function setSession(res, token, expiresAt) {
  res.cookie('t', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: Math.max(0, expiresAt * 1000 - Date.now())
  });
}

/* ---------- Firebase authentication ---------- */

app.post(
  '/api/auth/pending',
  firebasePendingLimit,
  asyncRoute(async (req, res) => {
    const idToken = String((req.body || {}).idToken || '');
    if (!idToken) {
      return res.status(400).json({ error: 'Firebase ID token is required' });
    }

    let decoded;
    try {
      decoded = await verifyFirebaseIdToken(idToken);
    } catch {
      return res.status(401).json({ error: 'Firebase sign-in could not be verified' });
    }

    const email = String(decoded.email || '').trim().toLowerCase();
    if (
      typeof decoded.sub !== 'string' ||
      !decoded.sub ||
      !isValidEmail(email)
    ) {
      return res.status(401).json({ error: 'Firebase account has no valid email' });
    }
    if (decoded.email_verified !== false) {
      return res.status(409).json({
        error: 'This account is already verified. Log in to continue.'
      });
    }

    const name = String(
      (req.body || {}).name || decoded.name || email.split('@')[0]
    ).trim().slice(0, 80);
    await users.updateOne(
      { email },
      {
        $set: {
          name: name || email.split('@')[0],
          email_verified: false,
          auth_provider: 'firebase',
          firebase_uid: decoded.sub,
          role: email === ADMIN ? 'admin' : 'student'
        },
        $setOnInsert: { created_at: Date.now() }
      },
      { upsert: true }
    );

    res.status(202).json({ email, verificationRequired: true });
  })
);

app.post(
  '/api/auth/session',
  firebaseSessionLimit,
  asyncRoute(async (req, res) => {
    const idToken = String((req.body || {}).idToken || '');
    if (!idToken) {
      return res.status(400).json({ error: 'Firebase ID token is required' });
    }

    let decoded;
    try {
      decoded = await verifyFirebaseIdToken(idToken);
    } catch {
      return res.status(401).json({ error: 'Firebase sign-in could not be verified' });
    }

    const email = String(decoded.email || '').trim().toLowerCase();
    if (
      typeof decoded.sub !== 'string' ||
      !decoded.sub ||
      typeof decoded.exp !== 'number' ||
      !isValidEmail(email)
    ) {
      return res.status(401).json({ error: 'Firebase account has no valid email' });
    }
    if (decoded.email_verified !== true) {
      return res.status(403).json({
        error: 'Verify your email before continuing'
      });
    }

    const suppliedName = String(
      (req.body || {}).name || decoded.name || email.split('@')[0]
    ).trim().slice(0, 80);
    const user = await users.findOneAndUpdate(
      { email },
      {
        $set: {
          name: suppliedName || email.split('@')[0],
          email_verified: true,
          auth_provider: 'firebase',
          firebase_uid: decoded.sub,
          role: email === ADMIN ? 'admin' : 'student',
          last_login_at: Date.now()
        },
        $setOnInsert: { created_at: Date.now() }
      },
      { upsert: true, returnDocument: 'after' }
    );

    setSession(res, idToken, decoded.exp);
    res.json(pub(user));
  })
);

app.post('/api/logout', (req, res) => {
  res.clearCookie('t');
  res.json({ ok: true });
});

app.get('/api/me', asyncRoute(async (req, res) => {
  const user = await userFromFirebaseToken(cookies(req).t || '');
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

app.get(
  '/api/route-presets',
  auth,
  admin,
  asyncRoute(async (req, res) => {
    const rows = await routePresets.find({}).sort({ name: 1 }).toArray();
    res.json(rows.map(route => ({
      id: route._id.toString(),
      name: route.name
    })));
  })
);

app.post(
  '/api/route-presets',
  auth,
  admin,
  asyncRoute(async (req, res) => {
    const name = String(req.body?.name || '').trim();
    if (!name || name.length > 200) {
      return res.status(400).json({ error: 'Route name is required and must be 200 characters or fewer' });
    }

    try {
      await routePresets.insertOne({
        name,
        normalized_name: normalizeRouteName(name),
        created_at: Date.now()
      });
    } catch (error) {
      if (error.code === 11000) {
        return res.status(409).json({ error: 'That route name already exists' });
      }
      throw error;
    }

    push();
    res.json({ ok: true });
  })
);

app.get('/api/allotment-dates', auth, asyncRoute(async (req, res) => {
  const document = await settings.findOne({ _id: 'allotment_dates' });
  res.json({
    first: isValidDate(document?.first) ? document.first : todayISO(),
    second: isValidDate(document?.second) ? document.second : todayISO()
  });
}));

app.put(
  '/api/allotment-dates',
  auth,
  admin,
  asyncRoute(async (req, res) => {
    const { shift, date } = req.body || {};
    if (!['first', 'second'].includes(shift) || !isValidDate(date)) {
      return res.status(400).json({ error: 'A valid shift and date are required' });
    }

    const collection = busesForShift(shift);
    const currentSettings = await settings.findOne({ _id: 'allotment_dates' });
    const currentDate = isValidDate(currentSettings?.[shift])
      ? currentSettings[shift]
      : todayISO();

    if (currentDate !== date) {
      const currentBuses = await collection.find({ allotment_date: currentDate }).toArray();
      for (const bus of currentBuses) {
        const { _id, ...copy } = bus;
        try {
          await collection.updateOne(
            { allotment_date: date, number: bus.number },
            { $setOnInsert: { ...copy, allotment_date: date } },
            { upsert: true }
          );
        } catch (error) {
          if (error.code !== 11000) throw error;
        }
      }
    }

    await settings.updateOne(
      { _id: 'allotment_dates' },
      { $set: { [shift]: date } },
      { upsert: true }
    );
    push();
    res.json({ ok: true });
  })
);

app.get('/api/buses', auth, asyncRoute(async (req, res) => {
  const allotmentDate = req.query.date || todayISO();
  const shift = req.query.shift;
  if (!isValidDate(allotmentDate) || (shift && !['first', 'second'].includes(shift))) {
    return res.status(400).json({ error: 'Invalid allotment date' });
  }
  const shifts = shift ? [shift] : ['first', 'second'];
  const rowsByShift = await Promise.all(shifts.map(async busShift => ({
    shift: busShift,
    buses: await busesForShift(busShift).find({ allotment_date: allotmentDate }).toArray()
  })));
  const rows = rowsByShift.flatMap(({ shift: busShift, buses: shiftRows }) =>
    shiftRows.map(bus => ({ ...bus, shift: busShift }))
  );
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
    details: bus.details || '',
    shift: bus.shift === 'second' ? 'second' : 'first',
    allotment_date: bus.allotment_date,
    updated_at: bus.updated_at
  })));
}));

const clean = b => ({
  number: String(
    b.number || ''
  ).trim(),
  route: String(
    b.route || ''
  ).trim().slice(0, 200),
  details: String(
    b.details || ''
  ).trim(),
  allotment_date: isValidDate(b.allotment_date) ? b.allotment_date : '',
  shift: b.shift === 'second' ? 'second' : b.shift === 'first' || !b.shift ? 'first' : ''
});

app.post(
  '/api/buses',
  auth,
  admin,
  asyncRoute(async (req, res) => {
    const b = clean(req.body || {});

    if (!/^[0-9]{1,2}$/.test(b.number)) {
      return res.status(400).json({ error: 'Bus number must contain 1-2 digits only' });
    }
    if (b.details.length > 200) {
      return res.status(400).json({ error: 'Additional details must be 200 characters or fewer' });
    }
    if (!b.route || !b.shift || !b.allotment_date) {
      return res.status(400).json({
        error: 'Bus number, route, allotment date, and a valid shift are required'
      });
    }
    const route = await routePresets.findOne({
      normalized_name: normalizeRouteName(b.route)
    });
    if (!route) {
      return res.status(400).json({ error: 'Choose a predefined route name' });
    }
    b.route = route.name;

    try {
      await busesForShift(b.shift).insertOne({
        ...b,
        updated_at: Date.now()
      });
    } catch (error) {
      if (error.code === 11000) {
        return res.status(409).json({
          error: 'That bus number already exists for this date'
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
    const body = req.body || {};
    const b = clean(body);
    const sourceShift = body.current_shift;

    if (!/^[0-9]{1,2}$/.test(b.number)) {
      return res.status(400).json({ error: 'Bus number must contain 1-2 digits only' });
    }
    if (b.details.length > 200) {
      return res.status(400).json({ error: 'Additional details must be 200 characters or fewer' });
    }
    if (!b.route || !b.shift || !b.allotment_date ||
        (sourceShift && !['first', 'second'].includes(sourceShift))) {
      return res.status(400).json({
        error: 'Bus number, route, allotment date, and a valid shift are required'
      });
    }
    const route = await routePresets.findOne({
      normalized_name: normalizeRouteName(b.route)
    });
    if (!route) {
      return res.status(400).json({ error: 'Choose a predefined route name' });
    }
    b.route = route.name;

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid bus ID' });
    }

    try {
      const id = new ObjectId(req.params.id);
      let source = sourceShift ? busesForShift(sourceShift) : null;
      if (!source) {
        source = await firstShiftBuses.findOne({ _id: id })
          ? firstShiftBuses
          : secondShiftBuses;
      }
      const target = busesForShift(b.shift);
      const current = await source.findOne({ _id: id });
      if (!current) {
        return res.status(404).json({ error: 'Bus not found' });
      }
      if (source === target) {
        await source.updateOne(
          { _id: id },
          { $set: { ...b, updated_at: Date.now() } }
        );
      } else {
        await target.replaceOne(
          { _id: id },
          { ...current, ...b, updated_at: Date.now() },
          { upsert: true }
        );
        await source.deleteOne({ _id: id });
      }
    } catch (error) {
      if (error.code === 11000) {
        return res.status(409).json({
          error: 'That bus number already exists for this date'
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
    const allotmentDate = req.query.date;
    const shift = req.query.shift;
    if (!isValidDate(allotmentDate) || !['first', 'second'].includes(shift)) {
      return res.status(400).json({ error: 'Invalid allotment date or shift' });
    }
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid bus ID' });
    }

    const result = await busesForShift(shift).deleteOne({
      _id: new ObjectId(req.params.id),
      allotment_date: allotmentDate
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
      .find(
        { role: 'student', email_verified: true },
        { projection: { name: 1, email: 1 } }
      )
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
    users.find(
      {},
      {
        projection: {
          name: 1,
          email: 1,
          role: 1,
          email_verified: 1,
          created_at: 1
        }
      }
    ).toArray(),
    Promise.all([
      firstShiftBuses.find({}).toArray(),
      secondShiftBuses.find({}).toArray()
    ]).then(groups => groups.flat())
  ]);
  res.json({
    users: userRows.map(user => ({
      id: user._id.toString(),
      name: user.name,
      email: user.email,
      role: user.role,
      email_verified: user.email_verified === true,
      created_at: user.created_at
    })),
    buses: busRows.map(bus => ({
      id: bus._id.toString(),
      number: bus.number,
      route: bus.route,
      details: bus.details || '',
      shift: bus.shift === 'second' ? 'second' : 'first',
      allotment_date: bus.allotment_date,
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
    const legacyBuses = database.collection('buses');
    firstShiftBuses = database.collection('first_shift_buses');
    secondShiftBuses = database.collection('second_shift_buses');
    routePresets = database.collection('route_presets');
    settings = database.collection('settings');

    await legacyBuses.updateMany(
      { allotment_date: { $exists: false } },
      { $set: { allotment_date: todayISO() } }
    );
    await legacyBuses.updateMany(
      { shift: { $exists: false } },
      { $set: { shift: 'first' } }
    );
    await settings.updateOne(
      { _id: 'allotment_dates' },
      { $setOnInsert: { first: todayISO(), second: todayISO() } },
      { upsert: true }
    );
    await Promise.all([
      users.createIndex({ email: 1 }, { unique: true }),
      users.createIndex({ firebase_uid: 1 }, { unique: true, sparse: true }),
      firstShiftBuses.createIndex({ allotment_date: 1, number: 1 }, { unique: true }),
      secondShiftBuses.createIndex({ allotment_date: 1, number: 1 }, { unique: true }),
      routePresets.createIndex({ normalized_name: 1 }, { unique: true })
    ]);

    if (!await settings.findOne({ _id: 'bus_shift_collection_migration_v1' })) {
      const legacyRows = await legacyBuses.find({}).toArray();
      const firstRows = legacyRows.filter(bus => bus.shift !== 'second');
      const secondRows = legacyRows.filter(bus => bus.shift === 'second');
      const copyRows = async (collection, rows) => {
        if (!rows.length) return;
        await collection.bulkWrite(rows.map(bus => ({
          replaceOne: {
            filter: { _id: bus._id },
            replacement: bus,
            upsert: true
          }
        })));
      };
      await Promise.all([
        copyRows(firstShiftBuses, firstRows),
        copyRows(secondShiftBuses, secondRows)
      ]);
      await settings.insertOne({
        _id: 'bus_shift_collection_migration_v1',
        migrated_at: Date.now()
      });
    }

    if (!await settings.findOne({ _id: 'route_presets_migration_v1' })) {
      const assignments = await Promise.all([
        firstShiftBuses.find({}, { projection: { route: 1 } }).toArray(),
        secondShiftBuses.find({}, { projection: { route: 1 } }).toArray()
      ]);
      const names = new Map();
      assignments.flat().forEach(({ route }) => {
        const name = String(route || '').trim().slice(0, 200);
        const normalizedName = normalizeRouteName(name);
        if (name && !names.has(normalizedName)) names.set(normalizedName, name);
      });
      if (names.size) {
        await routePresets.bulkWrite([...names].map(([normalizedName, name]) => ({
          updateOne: {
            filter: { normalized_name: normalizedName },
            update: {
              $setOnInsert: { name, normalized_name: normalizedName, created_at: Date.now() }
            },
            upsert: true
          }
        })));
      }
      await settings.insertOne({
        _id: 'route_presets_migration_v1',
        migrated_at: Date.now()
      });
    }

    await users.updateMany(
      { email_verified: { $exists: false } },
      { $set: { email_verified: false } }
    );
    await users.updateOne(
      { email: ADMIN },
      {
        $set: { role: 'admin' },
        $setOnInsert: {
          name: 'Admin',
          email: ADMIN,
          email_verified: false,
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