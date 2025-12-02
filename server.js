// server.js
require('dotenv').config({ path: 'credentials.env' });
const path = require('path');
const express = require('express');
const fs = require('fs');
const https = require('https');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const Database = require('better-sqlite3');
const session = require('express-session');
const cookieParser = require('cookie-parser');

const app = express();
const port = process.env.PORT;

// --- Middleware ---
app.use(express.json());
app.use(cookieParser());
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 3600000,
    secure: false,
    httpOnly: true
  }
}));
app.use(express.static('public'));


// --- SQLite (better-sqlite3) setup ---
const db = new Database('visitors.db');

// create tables
db.prepare(`
  CREATE TABLE IF NOT EXISTS visitors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT, ip TEXT, userAgent TEXT, referrer TEXT,
    language TEXT, city TEXT, region TEXT, country TEXT, isp TEXT,
    screen TEXT, timezone TEXT, platform TEXT, vendor TEXT,
    fingerprint TEXT
  )
`).run();

db.prepare(`
  CREATE TABLE IF NOT EXISTS login_attempts (
    ip TEXT PRIMARY KEY, attempts INTEGER DEFAULT 0
  )
`).run();


// --- MailerSend setup ---
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT),
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});
function sendEmail(log) {
  transporter.sendMail({
    from: process.env.SMTP_FROM,
    to: process.env.SMTP_TO,
    subject: 'New Unique Visitor Logged',
    text: log
  }, (err, info) => {
    if (err) console.error('Email error:', err);
    else console.log('Email sent:', info.response);
  });
}


// --- Fingerprint Helpers ---
function getGeoLocation(ip, cb) {
  https.get(`https://ipapi.co/${ip}/json/`, res => {
    let data = '';
    res.on('data', c => data += c);
    res.on('end', () => {
      try { cb(JSON.parse(data)); }
      catch { cb({}); }
    });
  }).on('error', () => cb({}));
}

function generateFingerprint(d) {
  const s = `${d.screen}|${d.timezone}|${d.platform}|${d.vendor}|${d.language}|${d.userAgent}`;
  return crypto.createHash('sha256').update(s).digest('hex');
}


// --- Routes ---

// Homepage
app.get('/', (req, res) => {
  res.send(`
    <html><head><title>Pranked</title></head><body>
      <h1>Welcome! You have been Pranked.</h1>
      <script>
        fetch('/fingerprint', {
          method:'POST',
          headers:{'Content-Type':'application/json'},
          body: JSON.stringify({
            screen:screen.width+'x'+screen.height,
            timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,
            platform:navigator.platform,
            vendor:navigator.vendor,
            language:navigator.language,
            userAgent:navigator.userAgent
          })
        });
      </script>
    </body></html>
  `);
});


// ----- Fingerprint endpoint (converted to better-sqlite3) -----
app.post('/fingerprint', (req, res) => {
  const d = req.body;
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress).replace(/^.*:/, '');
  const time = new Date().toISOString();
  const hash = generateFingerprint(d);

  // Check if already logged
  const row = db.prepare(`SELECT 1 FROM visitors WHERE ip=? AND fingerprint=?`).get(ip, hash);

  if (!row) {
    getGeoLocation(ip, geo => {
      const log = `
New Unique Visitor:
Time: ${time}
IP: ${ip}
UA: ${d.userAgent}
Lang: ${d.language}
Screen: ${d.screen}
Platform: ${d.platform}
TZ: ${d.timezone}
City: ${geo.city || ''}, Region: ${geo.region || ''}, Country: ${geo.country_name || ''}, ISP: ${geo.org || ''}
Fingerprint: ${hash}
----------------
      `;

      sendEmail(log);

      db.prepare(`
        INSERT INTO visitors (
          timestamp, ip, userAgent, referrer, language,
          city, region, country, isp, screen, timezone,
          platform, vendor, fingerprint
        )
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      `).run(
        time, ip, d.userAgent, req.headers.referer || 'Direct', d.language,
        geo.city || '', geo.region || '', geo.country_name || '', geo.org || '',
        d.screen || '', d.timezone || '', d.platform || '', d.vendor || '', hash
      );
    });
  }

  res.sendStatus(200);
});


// ----- Admin login -----
let globalAttempts = 0;
const creds = {
  username: process.env.ADMIN_USERNAME,
  password: process.env.ADMIN_PASSWORD
};

app.post('/logs', (req, res) => {
  const { username, password } = req.body;
  if (globalAttempts >= 5) return res.status(403).json({ error: 'Too many attempts' });

  if (username === creds.username && password === creds.password) {
    globalAttempts = 0;
    req.session.loggedIn = true;
    return req.session.save(err => {
      if (err) return res.status(500).json({ error: 'Session save failed' });
      res.json({ success: true });
    });
  } else {
    globalAttempts++;
    return res.status(401).json({ error: 'Invalid credentials' });
  }
});


// Serve login page
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// Serve logs page
app.get('/logs', (req, res) => {
  if (!req.session.loggedIn) return res.redirect('/admin');
  res.sendFile(path.join(__dirname, 'public', 'logs.html'));
});


// ----- Logs API (converted to better-sqlite3) -----
app.get('/api/logs', (req, res) => {
  if (!req.session.loggedIn) return res.status(403).end();

  const rows = db.prepare(`SELECT * FROM visitors ORDER BY timestamp DESC`).all();
  res.json(rows);
});


// Start server
app.listen(port, () =>
  console.log(`🟢 Server on http://localhost:${port}`)
);
