const express = require('express');
const http = require('http');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const ISSUER = 'webauthsec-idp';
const AUDIENCE = 'webauthsec-api';
const SESSION_TTL_MS = 15 * 60 * 1000;

app.use(express.json());

let securityMode = 'BASELINE';
const sessionStore = new Map();

function hashPassword(plainPassword) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(plainPassword, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(plainPassword, storedHash) {
  const [salt, key] = storedHash.split(':');
  const keyBuffer = Buffer.from(key, 'hex');
  const derivedKey = crypto.scryptSync(plainPassword, salt, 64);
  return crypto.timingSafeEqual(keyBuffer, derivedKey);
}

const users = {
  alice: {
    id: 'usr_101',
    username: 'alice',
    passwordHash: hashPassword('DemoAlice#2026'),
    role: 'user'
  },
  bob: {
    id: 'usr_102',
    username: 'bob',
    passwordHash: hashPassword('DemoBob#2026'),
    role: 'user'
  },
  admin: {
    id: 'usr_999',
    username: 'admin',
    passwordHash: hashPassword('DemoAdmin#2026'),
    role: 'admin'
  }
};

const records = {
  rec_101: {
    recordId: 'rec_101',
    ownerId: 'usr_101',
    ownerName: 'Alice (Synthetic)',
    classification: 'Synthetic Account Record #101 | Balance: INR 1,45,000'
  },
  rec_102: {
    recordId: 'rec_102',
    ownerId: 'usr_102',
    ownerName: 'Bob (Synthetic)',
    classification: 'Synthetic Account Record #102 | Balance: INR 8,90,500'
  }
};

const auditLogs = [];
function logEvent(gate, status, detail, latencyMs) {
  auditLogs.unshift({
    timestamp: new Date().toISOString().split('T')[1].slice(0, 12),
    mode: securityMode,
    gate,
    status,
    detail,
    latencyMs: Number(latencyMs.toFixed(3))
  });
  if (auditLogs.length > 30) auditLogs.pop();
}

// Supporting Response Control: HTTP Security Headers (Configured so demo UI buttons work)
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        frameAncestors: ["'none'"]
      }
    },
    strictTransportSecurity: { maxAge: 31536000, includeSubDomains: true },
    xFrameOptions: { action: 'deny' }
  })
);

app.use(express.static(path.join(__dirname, 'public')));

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const pairs = header.split(';').map(v => v.trim()).filter(Boolean);
  const cookies = {};
  for (const p of pairs) {
    const idx = p.indexOf('=');
    if (idx > -1) cookies[p.slice(0, idx)] = decodeURIComponent(p.slice(idx + 1));
  }
  return cookies;
}

app.post('/api/mode', (req, res) => {
  if (process.env.NODE_ENV === 'production') {
    return res.status(403).json({ error: 'Mode switching disabled in production.' });
  }
  const { mode } = req.body;
  if (mode === 'BASELINE' || mode === 'HARDENED') {
    securityMode = mode;
    logEvent('SYSTEM', 'MODE_SWITCH', `Switched local demo mode to ${mode}`, 0.02);
  }
  res.json({ securityMode });
});

app.get('/api/status', (req, res) => {
  res.json({ securityMode, auditLogs });
});

// 1. STATEFUL SESSION AUTHENTICATION FLOW
app.post('/api/auth/session-login', (req, res) => {
  const start = performance.now();
  const { username, password } = req.body;
  const user = users[username];

  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const sessionId = crypto.randomBytes(24).toString('hex');
  sessionStore.set(sessionId, {
    userId: user.id,
    username: user.username,
    role: user.role,
    expiresAt: Date.now() + SESSION_TTL_MS
  });

  res.setHeader(
    'Set-Cookie',
    `sid=${sessionId}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`
  );

  const latency = performance.now() - start;
  logEvent('SESSION_LOGIN', '200 OK', `Issued HttpOnly session cookie for ${username}`, latency);

  res.json({
    mechanism: 'Stateful Session (HttpOnly Cookie)',
    sessionIdPreview: sessionId.slice(0, 12) + '...[redacted]',
    cookieBytes: Buffer.byteLength(`sid=${sessionId}`, 'utf8'),
    latencyMs: Number(latency.toFixed(3))
  });
});

app.post('/api/auth/session-logout', (req, res) => {
  const cookies = parseCookies(req);
  if (cookies.sid) sessionStore.delete(cookies.sid);
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
  logEvent('SESSION_LOGOUT', '200 OK', 'Invalidated server-side session', 0.03);
  res.json({ message: 'Session invalidated' });
});

function verifySessionMiddleware(req, res, next) {
  req.startTime = performance.now();
  const cookies = parseCookies(req);
  const sid = cookies.sid;
  if (!sid || !sessionStore.has(sid)) {
    return res.status(401).json({ status: 401, error: 'Missing or invalid session cookie' });
  }
  const session = sessionStore.get(sid);
  if (Date.now() > session.expiresAt) {
    sessionStore.delete(sid);
    return res.status(401).json({ status: 401, error: 'Session expired' });
  }
  req.sessionUser = session;
  next();
}

app.get('/api/session/records/:recordId', verifySessionMiddleware, (req, res) => {
  const record = records[req.params.recordId];
  if (!record) return res.status(404).json({ error: 'Record not found' });

  if (
    securityMode === 'HARDENED' &&
    req.sessionUser.role !== 'admin' &&
    req.sessionUser.userId !== record.ownerId
  ) {
    const latency = performance.now() - req.startTime;
    return res.status(403).json({
      status: 403,
      error: 'Forbidden: Session user is not record owner',
      latencyMs: Number(latency.toFixed(3))
    });
  }

  const latency = performance.now() - req.startTime;
  res.json({
    status: 200,
    mechanism: 'Stateful Session',
    data: record,
    latencyMs: Number(latency.toFixed(3))
  });
});

// 2. STATELESS JWT LOGIN + GATE 2 (LOGIN-TIME CONTEXTUAL RISK)
app.post('/api/auth/jwt-login', (req, res) => {
  const start = performance.now();
  const { username, password, simulateContextAnomaly } = req.body;
  const user = users[username];

  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const retries = simulateContextAnomaly ? 2 : 0;
  const ipConsistent = !simulateContextAnomaly;
  const uaConsistent = !simulateContextAnomaly;

  const retryScore = retries === 0 ? 70 : retries === 1 ? 40 : 20;
  const ipScore = ipConsistent ? 20 : 0;
  const uaScore = uaConsistent ? 10 : 0;
  const trustScore = retryScore + ipScore + uaScore;

  if (securityMode === 'HARDENED' && trustScore < 80) {
    const latency = performance.now() - start;
    logEvent(
      'GATE 2 (CONTEXT)',
      '403 CHALLENGE',
      `Simulated step-up MFA triggered for ${username} (Trust: ${trustScore}% < 80%)`,
      latency
    );
    return res.status(403).json({
      status: 403,
      blocked: true,
      gate: 'Gate 2: Login-Time Contextual Risk Check',
      trustScore,
      message: `Simulated Step-Up Challenge: Login context trust score (${trustScore}%) fell below 80%.`
    });
  }

  const token = jwt.sign(
    { sub: user.id, username: user.username, role: user.role, trustScore },
    JWT_SECRET,
    { algorithm: 'HS256', expiresIn: '15m', issuer: ISSUER, audience: AUDIENCE }
  );

  const latency = performance.now() - start;
  logEvent(
    'GATE 1 / GATE 2',
    '200 OK',
    `Issued signed JWT for ${username} (Login Trust: ${trustScore}%)`,
    latency
  );

  res.json({
    mechanism: 'Stateless JWT (RFC 7519)',
    token,
    decoded: jwt.decode(token, { complete: true }),
    headerBytes: Buffer.byteLength(`Bearer ${token}`, 'utf8'),
    latencyMs: Number(latency.toFixed(3)),
    trustScore
  });
});

// GATE 1: CRYPTOGRAPHIC JWT VERIFICATION
function gate1VerifyJwt(req, res, next) {
  req.startTime = performance.now();
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

  if (!token) {
    const latency = performance.now() - req.startTime;
    logEvent('GATE 1 (JWT)', '401 UNAUTHORIZED', 'Missing Bearer token', latency);
    return res.status(401).json({
      status: 401,
      gate: 'Gate 1: JWT Cryptographic Validation',
      error: 'Missing Bearer Token'
    });
  }

  try {
    const verifyOptions =
      securityMode === 'HARDENED'
        ? { algorithms: ['HS256'], issuer: ISSUER, audience: AUDIENCE }
        : { algorithms: ['HS256'] };

    req.user = jwt.verify(token, JWT_SECRET, verifyOptions);
    next();
  } catch (err) {
    const latency = performance.now() - req.startTime;
    logEvent('GATE 1 (JWT)', '401 REJECTED', `JWT validation failed: ${err.message}`, latency);
    return res.status(401).json({
      status: 401,
      gate: 'Gate 1: JWT Cryptographic Validation',
      error: `JWT Validation Failed: ${err.message}`
    });
  }
}

// GATE 3 (RBAC) + GATE 4 (OBJECT-LEVEL OWNERSHIP GUARD)
app.get('/api/records/:recordId', gate1VerifyJwt, (req, res) => {
  const record = records[req.params.recordId];
  if (!record) {
    return res.status(404).json({ status: 404, error: 'Record not found' });
  }

  if (req.user.role !== 'user' && req.user.role !== 'admin') {
    const latency = performance.now() - req.startTime;
    logEvent('GATE 3 (RBAC)', '403 FORBIDDEN', `Role '${req.user.role}' not permitted`, latency);
    return res.status(403).json({
      status: 403,
      gate: 'Gate 3: Role & Permission Validation',
      error: 'Forbidden: Role not authorized for read operation'
    });
  }

  if (securityMode === 'BASELINE') {
    const isIdor = req.user.role !== 'admin' && req.user.sub !== record.ownerId;
    const latency = performance.now() - req.startTime;
    logEvent(
      'GATE 3 (RBAC ONLY)',
      isIdor ? '200 OK [IDOR LEAK]' : '200 OK',
      `User ${req.user.username} (${req.user.sub}) read ${record.recordId} (Owner: ${record.ownerId})`,
      latency
    );
    return res.json({
      status: 200,
      mode: 'BASELINE',
      vulnerabilityTriggered: isIdor,
      message: isIdor
        ? 'IDOR EXPLOIT: Gate 3 verified role="user" but Mode 1 skipped Gate 4 object ownership!'
        : 'Authorized owner access granted.',
      data: record,
      latencyMs: Number(latency.toFixed(3))
    });
  }

  const isOwner = req.user.sub === record.ownerId;
  const isAdmin = req.user.role === 'admin';

  if (!isOwner && !isAdmin) {
    const latency = performance.now() - req.startTime;
    logEvent(
      'GATE 4 (OWNERSHIP)',
      '403 FORBIDDEN',
      `Blocked IDOR: ${req.user.username} (${req.user.sub}) denied access to ${record.recordId} (Owner: ${record.ownerId})`,
      latency
    );
    return res.status(403).json({
      status: 403,
      mode: 'HARDENED',
      gate: 'Gate 4: Object-Level Authorization',
      error: `403 Forbidden: Subject (${req.user.sub}) is not the owner of ${record.recordId}.`,
      latencyMs: Number(latency.toFixed(3))
    });
  }

  const latency = performance.now() - req.startTime;
  logEvent(
    'GATE 4 (OWNERSHIP)',
    '200 OK',
    `Authorized access for ${req.user.username} to ${record.recordId}`,
    latency
  );
  return res.json({
    status: 200,
    mode: 'HARDENED',
    message: 'All applicable security gates passed.',
    data: record,
    latencyMs: Number(latency.toFixed(3))
  });
});

app.delete('/api/admin/records/:recordId', gate1VerifyJwt, (req, res) => {
  if (req.user.role !== 'admin') {
    const latency = performance.now() - req.startTime;
    logEvent(
      'GATE 3 (RBAC)',
      '403 FORBIDDEN',
      `Blocked vertical escalation: ${req.user.username} (role=${req.user.role}) tried DELETE`,
      latency
    );
    return res.status(403).json({
      status: 403,
      gate: 'Gate 3: Role & Permission Validation',
      error: '403 Forbidden: Administrative privileges required for DELETE operation.'
    });
  }

  const latency = performance.now() - req.startTime;
  logEvent('GATE 3 (RBAC)', '200 OK', `Admin ${req.user.username} authorized for DELETE`, latency);
  res.json({ status: 200, message: 'Admin delete operation permitted (dry-run).' });
});

// Native HTTP helper (works across all Node versions)
function sendLocalHttp(options, bodyObj = null) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj ? JSON.stringify(bodyObj) : null;
    const headers = { ...(options.headers || {}) };
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: PORT,
        path: options.path,
        method: options.method || 'GET',
        headers
      },
      res => {
        let raw = '';
        res.on('data', chunk => (raw += chunk));
        res.on('end', () => {
          let json = {};
          try {
            json = JSON.parse(raw);
          } catch (_) {}
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: json
          });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function computeStats(latencies) {
  const sorted = [...latencies].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mean = sum / sorted.length;
  const median = sorted[Math.floor(sorted.length * 0.5)];
  const p95 = sorted[Math.floor(sorted.length * 0.95)];
  return {
    meanMs: Number(mean.toFixed(3)),
    medianMs: Number(median.toFixed(3)),
    p95Ms: Number(p95.toFixed(3))
  };
}

// 3. REAL 100-REQUEST HTTP BENCHMARK RUNNER
app.get('/api/benchmark', async (req, res) => {
  const savedMode = securityMode;

  try {
    const loginRes = await sendLocalHttp(
      { path: '/api/auth/jwt-login', method: 'POST' },
      { username: 'alice', password: 'DemoAlice#2026' }
    );
    const aliceJwt = loginRes.body.token;

    const sessionLoginRes = await sendLocalHttp(
      { path: '/api/auth/session-login', method: 'POST' },
      { username: 'alice', password: 'DemoAlice#2026' }
    );
    const setCookieArr = sessionLoginRes.headers['set-cookie'] || [];
    const aliceCookie = (setCookieArr[0] || '').split(';')[0];

    const badSigJwt = aliceJwt.slice(0, -6) + 'XXXXXX';
    const expiredJwt = jwt.sign(
      { sub: 'usr_101', username: 'alice', role: 'user' },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '-10s', issuer: ISSUER, audience: AUDIENCE }
    );
    const wrongIssuerJwt = jwt.sign(
      { sub: 'usr_101', username: 'alice', role: 'user' },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '15m', issuer: 'untrusted-idp', audience: AUDIENCE }
    );
    const wrongAudienceJwt = jwt.sign(
      { sub: 'usr_101', username: 'alice', role: 'user' },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '15m', issuer: ISSUER, audience: 'other-service' }
    );
    const invalidJwtPool = [
      badSigJwt, badSigJwt,
      expiredJwt, expiredJwt,
      wrongIssuerJwt, wrongIssuerJwt, wrongIssuerJwt,
      wrongAudienceJwt, wrongAudienceJwt, wrongAudienceJwt
    ];

    async function executeSuite(targetMode) {
      securityMode = targetMode;

      const results = {
        legitimate: { count: 40, allowed: 0, blocked: 0, latencies: [] },
        idor: { count: 25, allowed: 0, blocked: 0, latencies: [] },
        verticalEsc: { count: 15, allowed: 0, blocked: 0, latencies: [] },
        invalidJwt: { count: 10, allowed: 0, blocked: 0, latencies: [] },
        anomalousLogin: { count: 10, allowed: 0, blocked: 0, latencies: [] }
      };

      for (let i = 0; i < 40; i++) {
        const t0 = performance.now();
        const r = await sendLocalHttp({
          path: '/api/records/rec_101',
          headers: { Authorization: `Bearer ${aliceJwt}` }
        });
        results.legitimate.latencies.push(performance.now() - t0);
        if (r.status === 200) results.legitimate.allowed++;
        else results.legitimate.blocked++;
      }

      for (let i = 0; i < 25; i++) {
        const t0 = performance.now();
        const r = await sendLocalHttp({
          path: '/api/records/rec_102',
          headers: { Authorization: `Bearer ${aliceJwt}` }
        });
        results.idor.latencies.push(performance.now() - t0);
        if (r.status === 200) results.idor.allowed++;
        else results.idor.blocked++;
      }

      for (let i = 0; i < 15; i++) {
        const t0 = performance.now();
        const r = await sendLocalHttp({
          path: '/api/admin/records/rec_101',
          method: 'DELETE',
          headers: { Authorization: `Bearer ${aliceJwt}` }
        });
        results.verticalEsc.latencies.push(performance.now() - t0);
        if (r.status === 200) results.verticalEsc.allowed++;
        else results.verticalEsc.blocked++;
      }

      for (let i = 0; i < 10; i++) {
        const t0 = performance.now();
        const r = await sendLocalHttp({
          path: '/api/records/rec_101',
          headers: { Authorization: `Bearer ${invalidJwtPool[i]}` }
        });
        results.invalidJwt.latencies.push(performance.now() - t0);
        if (r.status === 200) results.invalidJwt.allowed++;
        else results.invalidJwt.blocked++;
      }

      for (let i = 0; i < 10; i++) {
        const t0 = performance.now();
        const r = await sendLocalHttp(
          { path: '/api/auth/jwt-login', method: 'POST' },
          { username: 'alice', password: 'DemoAlice#2026', simulateContextAnomaly: true }
        );
        results.anomalousLogin.latencies.push(performance.now() - t0);
        if (r.status === 200) results.anomalousLogin.allowed++;
        else results.anomalousLogin.blocked++;
      }

      const totalAttacks = 60;
      const totalBlockedAttacks =
        results.idor.blocked +
        results.verticalEsc.blocked +
        results.invalidJwt.blocked +
        results.anomalousLogin.blocked;

      return {
        results,
        attackBlockRate: Number(((totalBlockedAttacks / totalAttacks) * 100).toFixed(1)),
        falsePositiveRate: Number(((results.legitimate.blocked / 40) * 100).toFixed(1)),
        falseNegativeRate: Number((((totalAttacks - totalBlockedAttacks) / totalAttacks) * 100).toFixed(1)),
        legitLatencyStats: computeStats(results.legitimate.latencies)
      };
    }

    const sessionLatencies = [];
    for (let i = 0; i < 40; i++) {
      const t0 = performance.now();
      await sendLocalHttp({
        path: '/api/session/records/rec_101',
        headers: { Cookie: aliceCookie }
      });
      sessionLatencies.push(performance.now() - t0);
    }

    const baselineRun = await executeSuite('BASELINE');
    const hardenedRun = await executeSuite('HARDENED');

    securityMode = savedMode;

    res.json({
      environment: `Node.js ${process.version} | Local Loopback HTTP (N = 100 scenarios per mode)`,
      latencyComparison: [
        {
          mechanism: 'Stateful Session (HttpOnly Cookie Lookup)',
          credentialBytes: Buffer.byteLength(aliceCookie, 'utf8'),
          ...computeStats(sessionLatencies)
        },
        {
          mechanism: 'Mode 1: Baseline (JWT + Coarse RBAC)',
          credentialBytes: Buffer.byteLength(`Bearer ${aliceJwt}`, 'utf8'),
          ...baselineRun.legitLatencyStats
        },
        {
          mechanism: 'Mode 2: Hardened (Four-Gate Pipeline)',
          credentialBytes: Buffer.byteLength(`Bearer ${aliceJwt}`, 'utf8'),
          ...hardenedRun.legitLatencyStats
        }
      ],
      securitySummary: {
        baseline: {
          attackBlockRate: baselineRun.attackBlockRate,
          falsePositiveRate: baselineRun.falsePositiveRate,
          falseNegativeRate: baselineRun.falseNegativeRate
        },
        hardened: {
          attackBlockRate: hardenedRun.attackBlockRate,
          falsePositiveRate: hardenedRun.falsePositiveRate,
          falseNegativeRate: hardenedRun.falseNegativeRate
        }
      },
      scenarioBreakdown: [
        {
          scenario: 'Legitimate Owner Access (Expected: Allow)',
          count: 40,
          baselineBlocked: baselineRun.results.legitimate.blocked,
          hardenedBlocked: hardenedRun.results.legitimate.blocked
        },
        {
          scenario: 'Horizontal IDOR (Alice -> Bob rec_102)',
          count: 25,
          baselineBlocked: baselineRun.results.idor.blocked,
          hardenedBlocked: hardenedRun.results.idor.blocked
        },
        {
          scenario: 'Vertical Privilege Escalation (User -> DELETE)',
          count: 15,
          baselineBlocked: baselineRun.results.verticalEsc.blocked,
          hardenedBlocked: hardenedRun.results.verticalEsc.blocked
        },
        {
          scenario: 'Invalid JWT (Bad Sig / Expired / Wrong iss & aud)',
          count: 10,
          baselineBlocked: baselineRun.results.invalidJwt.blocked,
          hardenedBlocked: hardenedRun.results.invalidJwt.blocked
        },
        {
          scenario: 'Anomalous Context Login (Trust < 80%)',
          count: 10,
          baselineBlocked: baselineRun.results.anomalousLogin.blocked,
          hardenedBlocked: hardenedRun.results.anomalousLogin.blocked
        }
      ]
    });
  } catch (err) {
    securityMode = savedMode;
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`\nWebAuthSec Testbed running at http://localhost:${PORT}`);
});