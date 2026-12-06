'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const DB_PATH = path.join(ROOT, 'jbxr.sqlite');
const PORT = Number(process.env.PORT || 8787);
const PUBLIC_URL = (process.env.JBXR_PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const ADMIN_PASSWORD = process.env.JBXR_ADMIN_PASSWORD || '';
const EXE_PATH = path.resolve(ROOT, process.env.JBXR_SCANNER_EXE || './downloads/JBXR-Forensic-Scanner.exe');
const isProd = process.env.NODE_ENV === 'production';
const MAX_BODY = 128 * 1024;

if (ADMIN_PASSWORD.length < 16) {
  console.error('Set JBXR_ADMIN_PASSWORD to a unique password of at least 16 characters.');
  process.exit(1);
}

const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS invites (
    id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, code_hash TEXT NOT NULL,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
    download_hash TEXT, scan_hash TEXT, consent_at TEXT, recipient_label TEXT
  );
  CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY, invite_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
    report_json TEXT NOT NULL,
    FOREIGN KEY(invite_id) REFERENCES invites(id)
  );
`);
const sessions = new Map();
const rate = new Map();

const sha = value => crypto.createHash('sha256').update(value).digest('hex');
const random = bytes => crypto.randomBytes(bytes).toString('base64url');
const nowIso = () => new Date().toISOString();
const safeEqual = (a, b) => {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
};
const parseCookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(v => v.trim()).filter(Boolean).map(v => {
  const i = v.indexOf('='); return [v.slice(0, i), decodeURIComponent(v.slice(i + 1))];
}));
const send = (res, status, body, type = 'application/json; charset=utf-8') => {
  res.writeHead(status, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY' });
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
};
const json = async req => {
  let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > MAX_BODY) throw new Error('Request too large'); }
  return raw ? JSON.parse(raw) : {};
};
const limited = (req, res, key, max = 12) => {
  const ip = req.socket.remoteAddress || 'unknown'; const k = `${key}:${ip}`; const t = Date.now();
  const entry = rate.get(k) || { count: 0, start: t };
  if (t - entry.start > 60_000) { entry.count = 0; entry.start = t; }
  entry.count++; rate.set(k, entry);
  if (entry.count > max) { send(res, 429, { error: 'Too many attempts. Try again in one minute.' }); return false; }
  return true;
};
const admin = req => {
  const sid = parseCookies(req).jbxr_session; const exp = sessions.get(sid);
  if (!sid || !exp || exp < Date.now()) { if (sid) sessions.delete(sid); return false; }
  return true;
};
const requireAdmin = (req, res) => { if (!admin(req)) { send(res, 401, { error: 'Sign in required.' }); return false; } return true; };
const inviteByToken = token => db.prepare('SELECT * FROM invites WHERE token_hash=?').get(sha(token));
const codeValid = (invite, code) => !!invite && safeEqual(invite.code_hash, sha(String(code || '').trim().toUpperCase()));
const expired = invite => !invite || new Date(invite.expires_at).getTime() < Date.now();

function cleanReport(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Invalid report');
  // Deliberately limited to non-identifying, user-visible summary fields. No raw files,
  // tokens, browser data, message contents, hardware serials, IPs, or account identifiers.
  const out = {
    summary: String(input.summary || 'Scan completed').slice(0, 500),
    findings: Array.isArray(input.findings) ? input.findings.slice(0, 100).map(x => ({
      category: String(x?.category || 'General').slice(0, 80),
      severity: ['info','low','medium','high','critical'].includes(x?.severity) ? x.severity : 'info',
      description: String(x?.description || '').slice(0, 500)
    })) : [],
    totals: {
      checked: Math.max(0, Math.min(1_000_000, Number(input.totals?.checked) || 0)),
      flagged: Math.max(0, Math.min(100_000, Number(input.totals?.flagged) || 0))
    }
  };
  return out;
}

async function route(req, res) {
  const url = new URL(req.url, PUBLIC_URL); const p = url.pathname;
  if (req.method === 'GET' && p === '/health') return send(res, 200, { ok: true, service: 'JBXR Forensic Scanner Portal' });

  if (req.method === 'POST' && p === '/api/login') {
    if (!limited(req, res, 'login', 8)) return;
    let body; try { body = await json(req); } catch { return send(res, 400, { error: 'Invalid request.' }); }
    if (!safeEqual(sha(body.password || ''), sha(ADMIN_PASSWORD))) return send(res, 401, { error: 'Incorrect password.' });
    const sid = random(32); sessions.set(sid, Date.now() + 8 * 60 * 60 * 1000);
    res.setHeader('Set-Cookie', `jbxr_session=${encodeURIComponent(sid)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${isProd ? '; Secure' : ''}`);
    return send(res, 200, { ok: true });
  }
  if (req.method === 'POST' && p === '/api/logout') {
    const sid = parseCookies(req).jbxr_session; if (sid) sessions.delete(sid);
    res.setHeader('Set-Cookie', 'jbxr_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return send(res, 200, { ok: true });
  }
  if (p.startsWith('/api/admin/')) {
    if (!requireAdmin(req, res)) return;
    if (req.method === 'POST' && p === '/api/admin/invites') {
      const body = await json(req).catch(() => ({}));
      const id = random(12); const token = random(24); const code = crypto.randomBytes(4).toString('hex').toUpperCase();
      const created = nowIso(); const expires = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
      db.prepare('INSERT INTO invites(id,token_hash,code_hash,created_at,expires_at,recipient_label) VALUES(?,?,?,?,?,?)').run(id, sha(token), sha(code), created, expires, String(body.label || '').slice(0,80));
      return send(res, 201, { id, link: `${PUBLIC_URL}/invite/${token}`, code, createdAt: created, expiresAt: expires, label: String(body.label || '').slice(0, 80) });
    }
    if (req.method === 'GET' && p === '/api/admin/invites') {
      const rows = db.prepare(`SELECT i.id,i.created_at,i.expires_at,i.status,i.recipient_label,r.created_at AS completed_at,r.report_json
        FROM invites i LEFT JOIN reports r ON r.invite_id=i.id ORDER BY i.created_at DESC LIMIT 200`).all();
      return send(res, 200, rows.map(x => ({ id:x.id, createdAt:x.created_at, expiresAt:x.expires_at, status:x.status, recipient:x.recipient_label, completedAt:x.completed_at, report:x.report_json ? JSON.parse(x.report_json) : null })));
    }
    if (req.method === 'GET' && p.startsWith('/api/admin/reports/')) {
      const id = p.split('/').pop(); const row = db.prepare(`SELECT r.*,i.recipient_label FROM reports r JOIN invites i ON i.id=r.invite_id WHERE r.invite_id=?`).get(id);
      if (!row) return send(res, 404, { error: 'Report not found.' });
      return send(res, 200, { id:row.id, createdAt:row.created_at, recipient:row.recipient_label, report:JSON.parse(row.report_json) });
    }
  }

  const inviteMatch = p.match(/^\/api\/invites\/([A-Za-z0-9_-]+)\/(info|download|consent)$/);
  if (inviteMatch) {
    const [, token, action] = inviteMatch; const inv = inviteByToken(token);
    if (expired(inv)) return send(res, 410, { error: 'This invitation has expired or is invalid.' });
    if (action === 'info' && req.method === 'GET') return send(res, 200, { product:'JBXR Forensic Scanner', expiresAt:inv.expires_at, status:inv.status });
    if (action === 'download' && req.method === 'POST') {
      if (!limited(req, res, 'download', 10)) return;
      const body = await json(req).catch(() => ({})); if (!codeValid(inv, body.code)) return send(res, 403, { error: 'Invalid invitation code.' });
      if (!fs.existsSync(EXE_PATH)) return send(res, 503, { error: 'The scanner executable has not been installed on the server yet. Ask the administrator to deploy the signed JBXR executable.' });
      const dl = random(24); db.prepare('UPDATE invites SET download_hash=? WHERE id=?').run(sha(dl), inv.id);
      return send(res, 200, { downloadUrl:`/download/${token}/${dl}` });
    }
    if (action === 'consent' && req.method === 'POST') {
      const body = await json(req).catch(() => ({})); if (!codeValid(inv, body.code)) return send(res, 403, { error: 'Invalid invitation code.' });
      if (body.consent !== true) return send(res, 400, { error: 'Explicit consent is required.' });
      const scan = random(32); db.prepare('UPDATE invites SET scan_hash=?,consent_at=?,recipient_label=?,status=? WHERE id=?').run(sha(scan), nowIso(), String(body.recipientLabel || 'Recipient').slice(0,80), 'consented', inv.id);
      return send(res, 200, { scanToken:scan, message:'Consent recorded. You may now run the scanner.' });
    }
  }
  const downloadMatch = p.match(/^\/download\/([A-Za-z0-9_-]+)\/([A-Za-z0-9_-]+)$/);
  if (downloadMatch && req.method === 'GET') {
    const inv = inviteByToken(downloadMatch[1]);
    if (expired(inv) || !inv.download_hash || !safeEqual(inv.download_hash, sha(downloadMatch[2]))) return send(res, 403, { error:'Download link is invalid or expired.' });
    db.prepare('UPDATE invites SET download_hash=NULL WHERE id=?').run(inv.id);
    res.writeHead(200, { 'Content-Type':'application/vnd.microsoft.portable-executable', 'Content-Disposition':'attachment; filename="JBXR-Forensic-Scanner.exe"', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff' });
    return fs.createReadStream(EXE_PATH).pipe(res);
  }
  if (req.method === 'POST' && p === '/api/reports') {
    const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i,'');
    if (!auth || auth.length < 20) return send(res, 401, { error:'Valid scan authorization required.' });
    const inv = db.prepare('SELECT * FROM invites WHERE scan_hash=?').get(sha(auth));
    if (expired(inv) || !inv || inv.status === 'completed') return send(res, 403, { error:'Scan authorization is invalid or already used.' });
    let body; try { body = await json(req); } catch { return send(res, 400, { error:'Invalid report payload.' }); }
    let report; try { report = cleanReport(body); } catch { return send(res, 400, { error:'Report format is invalid.' }); }
    const id = random(12); db.prepare('INSERT INTO reports(id,invite_id,created_at,report_json) VALUES(?,?,?,?)').run(id, inv.id, nowIso(), JSON.stringify(report));
    db.prepare("UPDATE invites SET status='completed',scan_hash=NULL WHERE id=?").run(inv.id);
    return send(res, 201, { ok:true, reportId:id });
  }

  if (req.method === 'GET' && p.startsWith('/invite/')) return serveFile(res, 'invite.html');
  if (req.method === 'GET' && (p === '/' || p === '/dashboard')) return serveFile(res, 'index.html');
  if (req.method === 'GET' && p.startsWith('/assets/')) return serveFile(res, p.slice(1));
  return send(res, 404, { error:'Not found.' });
}
function serveFile(res, rel) {
  const file = path.resolve(PUBLIC, rel);
  if (!file.startsWith(PUBLIC + path.sep) || !fs.existsSync(file)) return send(res,404,{error:'Not found.'});
  const ext = path.extname(file); const type = ext === '.css' ? 'text/css; charset=utf-8' : ext === '.js' ? 'text/javascript; charset=utf-8' : 'text/html; charset=utf-8';
  res.writeHead(200, { 'Content-Type':type, 'X-Content-Type-Options':'nosniff', 'Cache-Control':'no-store', 'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'" });
  fs.createReadStream(file).pipe(res);
}
const server = http.createServer((req,res) => { Promise.resolve(route(req,res)).catch(err => { console.error(err); if (!res.headersSent) send(res,500,{error:'Internal server error.'}); else res.destroy(); }); });
server.listen(PORT, () => console.log(`JBXR Forensic Scanner Portal listening on ${PORT}`));
process.on('SIGINT', () => { server.close(); db.close(); process.exit(0); });
