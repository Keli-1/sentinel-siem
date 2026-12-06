// Sentinel — security monitoring / SIEM (inspired by Wazuh): agents ship logs, a rule engine raises alerts. Run: node server.js
const crypto = require('node:crypto');
const { createApp, openDb, USERS_SQL, mountAuth, seedUser, need, fail, page, hashPassword, isEmail } = require('./lib/core');
const images = require('./images.json');

const db = openDb(__dirname, USERS_SQL + `
CREATE TABLE IF NOT EXISTS agents (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, ip TEXT, os TEXT, grp TEXT DEFAULT 'default',
  key_hash TEXT NOT NULL, version TEXT, last_seen TEXT, created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT, pattern TEXT NOT NULL, source TEXT,
  level INTEGER NOT NULL CHECK(level BETWEEN 0 AND 15), mitre_id TEXT, mitre_tactic TEXT, groups TEXT,
  frequency INTEGER DEFAULT 0, timeframe INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, builtin INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, agent_id INTEGER REFERENCES agents(id) ON DELETE CASCADE, ts TEXT NOT NULL,
  source TEXT, message TEXT NOT NULL, src_ip TEXT, user TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, rule_id INTEGER REFERENCES rules(id) ON DELETE SET NULL, agent_id INTEGER REFERENCES agents(id) ON DELETE CASCADE,
  event_id INTEGER, ts TEXT NOT NULL, level INTEGER NOT NULL, title TEXT NOT NULL, message TEXT, src_ip TEXT, user TEXT,
  mitre_id TEXT, mitre_tactic TEXT, status TEXT NOT NULL DEFAULT 'open', assignee TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS al_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS blocklist (ip TEXT PRIMARY KEY, reason TEXT, created_at TEXT DEFAULT (datetime('now')));
`);
const app = createApp({ dir: __dirname, name: 'Sentinel', port: 3005, images });
mountAuth(app, db, { roles: ['analyst'] });
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const iso = (d = new Date()) => new Date(d).toISOString().replace('T', ' ').slice(0, 19);

// ---------- rule engine ----------
let compiled = [];
function loadRules() {
  compiled = db.all('SELECT * FROM rules WHERE enabled = 1').flatMap((r) => { try { return [{ ...r, re: new RegExp(r.pattern, 'i') }]; } catch { return []; } });
}
const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/; const USER_RE = /(?:user(?:name)?[=: ]+|for (?:invalid user )?)([\w.$-]+)/i;
function ingest(agentId, ev) {
  const ts = ev.ts ? iso(ev.ts) : iso(); const message = String(ev.message || '').slice(0, 4000); if (!message) return [];
  const src_ip = ev.src_ip || (message.match(IP_RE) || [])[0] || null; const user = ev.user || (message.match(USER_RE) || [])[1] || null;
  const e = db.run('INSERT INTO events (agent_id, ts, source, message, src_ip, user) VALUES (?,?,?,?,?,?)', agentId, ts, ev.source || 'syslog', message, src_ip, user);
  const raised = [];
  for (const r of compiled) {
    if (r.source && ev.source && r.source !== ev.source) continue;
    if (!r.re.test(message)) continue;
    if (r.frequency > 1) { // correlation: N matches from same IP within timeframe seconds
      const since = iso(new Date(ts.replace(' ', 'T') + 'Z').getTime() - r.timeframe * 1000);
      const recent = db.all('SELECT message FROM events WHERE agent_id = ? AND ts BETWEEN ? AND ? AND src_ip IS ? ORDER BY id DESC LIMIT 500', agentId, since, ts, src_ip)
        .filter((x) => r.re.test(x.message)).length;
      if (recent < r.frequency) continue;
      if (db.get('SELECT 1 FROM alerts WHERE rule_id = ? AND agent_id = ? AND src_ip IS ? AND ts BETWEEN ? AND ?', r.id, agentId, src_ip, since, ts)) continue; // already raised in this window
    }
    const a = db.run(`INSERT INTO alerts (rule_id, agent_id, event_id, ts, level, title, message, src_ip, user, mitre_id, mitre_tactic) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
      r.id, agentId, e.lastInsertRowid, ts, r.level, r.name, message, src_ip, user, r.mitre_id, r.mitre_tactic);
    raised.push(Number(a.lastInsertRowid));
  }
  return raised;
}

// ---------- agent API (used by agent/sentinel-agent.js) ----------
function agentFromKey(req) {
  const key = req.headers['x-agent-key']; if (!key) fail(401, 'Missing X-Agent-Key');
  return db.get('SELECT * FROM agents WHERE key_hash = ?', sha(String(key))) || fail(401, 'Unknown agent key');
}
app.post('/agent/heartbeat', (req) => {
  const a = agentFromKey(req);
  db.run("UPDATE agents SET last_seen = datetime('now'), ip = COALESCE(?, ip), os = COALESCE(?, os), version = COALESCE(?, version) WHERE id = ?", req.body.ip || null, req.body.os || null, req.body.version || null, a.id);
  return { ok: true, blocklist: db.all('SELECT ip FROM blocklist').map((r) => r.ip) };
});
app.post('/agent/events', (req) => {
  const a = agentFromKey(req); const events = Array.isArray(req.body.events) ? req.body.events.slice(0, 1000) : fail(400, 'events must be an array');
  db.run("UPDATE agents SET last_seen = datetime('now') WHERE id = ?", a.id);
  const alerts = db.tx(() => events.flatMap((e) => ingest(a.id, e)));
  return { accepted: events.length, alerts: alerts.length };
});

// ---------- analyst API ----------
const A = app.auth('admin', 'analyst');
const STATUS_SQL = `CASE WHEN last_seen IS NULL THEN 'never connected' WHEN last_seen >= datetime('now','-2 minutes') THEN 'active' ELSE 'disconnected' END`;
app.get('/overview', A, (req) => {
  const hours = Math.min(Number(req.query.hours) || 24, 24 * 30); const since = iso(Date.now() - hours * 36e5);
  const bucket = hours <= 48 ? "strftime('%Y-%m-%d %H:00', ts)" : "strftime('%Y-%m-%d', ts)";
  return {
    totals: db.get(`SELECT COUNT(*) total, SUM(level >= 12) critical, SUM(level BETWEEN 7 AND 11) high, SUM(status = 'open') open FROM alerts WHERE ts >= ?`, since),
    events: db.get('SELECT COUNT(*) n FROM events WHERE ts >= ?', since).n,
    agents: db.all(`SELECT ${STATUS_SQL} status, COUNT(*) n FROM agents GROUP BY 1`),
    timeline: db.all(`SELECT ${bucket} t, COUNT(*) n, SUM(level >= 12) crit FROM alerts WHERE ts >= ? GROUP BY t ORDER BY t`, since),
    topRules: db.all('SELECT title, level, COUNT(*) n FROM alerts WHERE ts >= ? GROUP BY title ORDER BY n DESC LIMIT 6', since),
    topAgents: db.all('SELECT g.name, COUNT(*) n FROM alerts a JOIN agents g ON g.id = a.agent_id WHERE ts >= ? GROUP BY g.id ORDER BY n DESC LIMIT 6', since),
    topIps: db.all('SELECT src_ip ip, COUNT(*) n, MAX(level) lvl FROM alerts WHERE ts >= ? AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY n DESC LIMIT 6', since),
    tactics: db.all('SELECT mitre_tactic tactic, COUNT(*) n FROM alerts WHERE ts >= ? AND mitre_tactic IS NOT NULL GROUP BY 1 ORDER BY n DESC', since),
    recent: db.all('SELECT a.*, g.name agent FROM alerts a JOIN agents g ON g.id = a.agent_id WHERE a.ts >= ? AND a.level >= 10 ORDER BY a.id DESC LIMIT 8', since),
  };
});
app.get('/alerts', A, (req) => {
  const q = req.query; const { limit, offset } = page(q, 50); const w = ['1=1']; const args = [];
  if (q.level) { w.push('a.level >= ?'); args.push(Number(q.level)); }
  if (q.agent) { w.push('a.agent_id = ?'); args.push(q.agent); }
  if (q.status) { w.push('a.status = ?'); args.push(q.status); }
  if (q.tactic) { w.push('a.mitre_tactic = ?'); args.push(q.tactic); }
  if (q.ip) { w.push('a.src_ip = ?'); args.push(q.ip); }
  if (q.q) { w.push('(a.title LIKE ? OR a.message LIKE ? OR a.user LIKE ?)'); args.push(`%${q.q}%`, `%${q.q}%`, `%${q.q}%`); }
  if (q.hours) { w.push('a.ts >= ?'); args.push(iso(Date.now() - Number(q.hours) * 36e5)); }
  const where = ' WHERE ' + w.join(' AND ');
  return { items: db.all(`SELECT a.*, g.name agent FROM alerts a JOIN agents g ON g.id = a.agent_id${where} ORDER BY a.id DESC LIMIT ? OFFSET ?`, ...args, limit, offset),
    total: db.get(`SELECT COUNT(*) n FROM alerts a${where}`, ...args).n };
});
app.get('/alerts/:id', A, (req) => {
  const a = db.get('SELECT a.*, g.name agent, g.ip agent_ip, g.os agent_os, r.description rule_description, r.pattern FROM alerts a JOIN agents g ON g.id = a.agent_id LEFT JOIN rules r ON r.id = a.rule_id WHERE a.id = ?', req.params.id) || fail(404, 'Alert not found');
  a.related = db.all('SELECT id, ts, title, level FROM alerts WHERE id != ? AND ((src_ip IS NOT NULL AND src_ip = ?) OR rule_id = ?) ORDER BY id DESC LIMIT 10', a.id, a.src_ip, a.rule_id);
  a.context = db.all('SELECT ts, source, message FROM events WHERE agent_id = ? AND id BETWEEN ? AND ? ORDER BY id', a.agent_id, (a.event_id || 0) - 5, (a.event_id || 0) + 5);
  a.blocked = a.src_ip ? !!db.get('SELECT 1 FROM blocklist WHERE ip = ?', a.src_ip) : false;
  return a;
});
app.put('/alerts/:id', A, (req) => {
  const s = req.body.status; if (s && !['open', 'investigating', 'resolved', 'false positive'].includes(s)) fail(400, 'Unknown status');
  db.run('UPDATE alerts SET status = COALESCE(?, status), note = COALESCE(?, note), assignee = COALESCE(?, assignee) WHERE id = ?', s || null, req.body.note ?? null, req.body.assign ? req.user.name : null, req.params.id);
  return { ok: true };
});
app.put('/alerts', A, (req) => { // bulk status
  const ids = (req.body.ids || []).map(Number).filter(Boolean); if (!ids.length) fail(400, 'No alerts selected');
  if (!['open', 'investigating', 'resolved', 'false positive'].includes(req.body.status)) fail(400, 'Unknown status');
  db.run(`UPDATE alerts SET status = ? WHERE id IN (${ids.map(() => '?').join(',')})`, req.body.status, ...ids); return { updated: ids.length };
});
app.get('/events', A, (req) => {
  const q = req.query; const { limit, offset } = page(q, 100); const w = ['1=1']; const a = [];
  if (q.agent) { w.push('e.agent_id = ?'); a.push(q.agent); } if (q.q) { w.push('e.message LIKE ?'); a.push(`%${q.q}%`); }
  return db.all(`SELECT e.*, g.name agent FROM events e JOIN agents g ON g.id = e.agent_id WHERE ${w.join(' AND ')} ORDER BY e.id DESC LIMIT ? OFFSET ?`, ...a, limit, offset);
});

// agents
app.get('/agents', A, () => db.all(`SELECT id, name, ip, os, grp, version, last_seen, created_at, ${STATUS_SQL} status,
  (SELECT COUNT(*) FROM alerts a WHERE a.agent_id = agents.id AND a.ts >= datetime('now','-1 day')) alerts24 FROM agents ORDER BY name`));
app.post('/agents', app.auth('admin'), (req) => {
  need(req.body, ['name']); const key = 'sk_agent_' + crypto.randomBytes(24).toString('hex');
  const r = db.run('INSERT INTO agents (name, ip, os, grp, key_hash) VALUES (?,?,?,?,?)', req.body.name.trim(), req.body.ip || null, req.body.os || null, req.body.grp || 'default', sha(key));
  return app.created({ id: Number(r.lastInsertRowid), key }); // the key is shown once
});
app.post('/agents/:id/rotate-key', app.auth('admin'), (req) => {
  const key = 'sk_agent_' + crypto.randomBytes(24).toString('hex');
  if (!db.run('UPDATE agents SET key_hash = ? WHERE id = ?', sha(key), req.params.id).changes) fail(404, 'Agent not found');
  return { key };
});
app.del('/agents/:id', app.auth('admin'), (req) => { db.run('DELETE FROM agents WHERE id = ?', req.params.id); return { ok: true }; });

// rules
app.get('/rules', A, () => db.all(`SELECT r.*, (SELECT COUNT(*) FROM alerts a WHERE a.rule_id = r.id) hits FROM rules r ORDER BY r.level DESC, r.id`));
app.post('/rules', app.auth('admin'), (req) => {
  const b = req.body; need(b, ['name', 'pattern', 'level']);
  try { new RegExp(b.pattern); } catch { fail(400, 'Pattern is not a valid regular expression'); }
  const lvl = parseInt(b.level, 10); if (!(lvl >= 0 && lvl <= 15)) fail(400, 'Level must be 0–15');
  db.run('INSERT INTO rules (name, description, pattern, source, level, mitre_id, mitre_tactic, frequency, timeframe) VALUES (?,?,?,?,?,?,?,?,?)',
    b.name, b.description || '', b.pattern, b.source || null, lvl, b.mitre_id || null, b.mitre_tactic || null, parseInt(b.frequency, 10) || 0, parseInt(b.timeframe, 10) || 0);
  loadRules(); return app.created({ ok: true });
});
app.put('/rules/:id', app.auth('admin'), (req) => { db.run('UPDATE rules SET enabled = ? WHERE id = ?', req.body.enabled ? 1 : 0, req.params.id); loadRules(); return { ok: true }; });
app.del('/rules/:id', app.auth('admin'), (req) => {
  const r = db.get('SELECT builtin FROM rules WHERE id = ?', req.params.id) || fail(404, 'Rule not found');
  if (r.builtin) fail(400, 'Built-in rules can be disabled but not deleted');
  db.run('DELETE FROM rules WHERE id = ?', req.params.id); loadRules(); return { ok: true };
});
app.post('/rules/test', A, (req) => {
  need(req.body, ['message']); loadRules();
  return compiled.filter((r) => r.re.test(req.body.message)).map((r) => ({ id: r.id, name: r.name, level: r.level, frequency: r.frequency }));
});

// blocklist (shared with agents on heartbeat — an agent can act on it, e.g. firewall rules)
app.get('/blocklist', A, () => db.all('SELECT * FROM blocklist ORDER BY created_at DESC'));
app.post('/blocklist', A, (req) => {
  need(req.body, ['ip']); if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(req.body.ip)) fail(400, 'Enter an IPv4 address');
  db.run('INSERT OR IGNORE INTO blocklist (ip, reason) VALUES (?,?)', req.body.ip, req.body.reason || `Blocked by ${req.user.name}`); return app.created({ ok: true });
});
app.del('/blocklist/:ip', A, (req) => { db.run('DELETE FROM blocklist WHERE ip = ?', req.params.ip); return { ok: true }; });

// users (admin)
app.get('/users', app.auth('admin'), () => db.all('SELECT id, name, email, role, created_at FROM users ORDER BY id'));
app.post('/users', app.auth('admin'), (req) => {
  const b = req.body; need(b, ['name', 'email', 'password']); if (!isEmail(b.email)) fail(400, 'Enter a valid email');
  db.run('INSERT INTO users (name, email, password, role) VALUES (?,?,?,?)', b.name, b.email, hashPassword(b.password), b.role === 'admin' ? 'admin' : 'analyst');
  return app.created({ ok: true });
});

// demo traffic generator — runs synthetic logs through the same engine
const SAMPLES = (ip) => [
  ['auth', `sshd[2211]: Failed password for invalid user admin from ${ip} port 52144 ssh2`],
  ['auth', `sshd[2211]: Failed password for root from ${ip} port 52150 ssh2`],
  ['auth', `sshd[2290]: Accepted publickey for keli from 10.0.0.12 port 50022 ssh2`],
  ['auth', 'sudo: keli : TTY=pts/0 ; PWD=/home/keli ; USER=root ; COMMAND=/usr/bin/apt update'],
  ['auth', 'useradd[3301]: new user: name=backup2, UID=1002, GID=1002, home=/home/backup2'],
  ['web', `${ip} - - "GET /products.php?id=1' UNION SELECT username,password FROM users-- HTTP/1.1" 200 512`],
  ['web', `${ip} - - "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 200 1024`],
  ['web', `${ip} - - "GET /../../etc/passwd HTTP/1.1" 404 0`],
  ['web', '10.0.0.44 - - "GET /index.html HTTP/1.1" 200 5120'],
  ['windows', `EventID=4625 An account failed to log on. Account Name: administrator Source Network Address: ${ip}`],
  ['windows', 'EventID=4720 A user account was created. Account Name: svc_temp'],
  ['windows', 'EventID=1102 The audit log was cleared. Subject: Account Name: jdoe'],
  ['firewall', `kernel: [UFW BLOCK] IN=eth0 SRC=${ip} DST=10.0.0.5 PROTO=TCP DPT=3389`],
  ['av', 'clamd: /home/keli/Downloads/invoice.pdf.exe: Win.Trojan.Agent-123 FOUND'],
  ['fim', 'File integrity: /etc/shadow checksum changed (sha256 mismatch)'],
];
const BAD_IPS = ['185.220.101.34', '45.155.205.99', '103.145.13.212', '91.240.118.172', '198.51.100.23'];
function simulate(n = 60, spreadHours = 0) {
  const agents = db.all('SELECT id FROM agents'); if (!agents.length) fail(400, 'Add an agent first');
  let alerts = 0;
  db.tx(() => {
    for (let i = 0; i < n; i++) {
      const ip = BAD_IPS[Math.floor(Math.random() * BAD_IPS.length)]; const s = SAMPLES(ip); const [source, message] = s[Math.floor(Math.random() * s.length)];
      const agent = agents[Math.floor(Math.random() * agents.length)].id;
      const ts = new Date(Date.now() - Math.random() * spreadHours * 36e5);
      alerts += ingest(agent, { ts, source, message }).length;
      if (Math.random() < 0.08) for (let k = 0; k < 6; k++) alerts += ingest(agent, { ts: new Date(ts.getTime() + k * 2000), source: 'auth', message: `sshd[9]: Failed password for root from ${ip} port ${40000 + k} ssh2` }).length;
    }
  });
  return { events: n, alerts };
}
app.post('/simulate', A, (req) => simulate(Math.min(Number(req.body.count) || 60, 500)));

// ---------- seed ----------
if (db.fresh) db.tx(() => {
  seedUser(db, 'SOC Admin', 'admin@sentinel.test', 'password', 'admin');
  seedUser(db, 'Keli Analyst', 'analyst@sentinel.test', 'password', 'analyst');
  const R = [
    ['SSH authentication failure', 'Failed SSH password attempt', 'Failed password for', 'auth', 5, 'T1110', 'Credential Access'],
    ['SSH brute force (5 failures in 60s)', 'Many failed SSH logins from one IP', 'Failed password for', 'auth', 12, 'T1110.001', 'Credential Access', 5, 60],
    ['Successful SSH login', 'Login accepted', 'Accepted (password|publickey) for', 'auth', 3, 'T1078', 'Initial Access'],
    ['Sudo to root', 'User ran a command as root', 'sudo: .*USER=root', 'auth', 4, 'T1548.003', 'Privilege Escalation'],
    ['New local user created', 'A new account was added', 'new user: name=|EventID=4720', null, 8, 'T1136.001', 'Persistence'],
    ['SQL injection attempt', 'SQL keywords in a web request', "(union(\\s|%20)+select|'\\s*or\\s*'1'='1|sleep\\(\\d+\\))", 'web', 10, 'T1190', 'Initial Access'],
    ['Cross-site scripting attempt', 'Script tags in a web request', '(<script|%3Cscript|javascript:|onerror=)', 'web', 8, 'T1059.007', 'Execution'],
    ['Path traversal attempt', 'Directory traversal in URL', '(\\.\\./|%2e%2e%2f)', 'web', 8, 'T1083', 'Discovery'],
    ['Windows logon failure', 'Event 4625', 'EventID=4625', 'windows', 5, 'T1110', 'Credential Access'],
    ['Windows audit log cleared', 'Event 1102 — possible cover-up', 'EventID=1102', 'windows', 12, 'T1070.001', 'Defense Evasion'],
    ['RDP connection blocked', 'Firewall blocked RDP', 'UFW BLOCK.*DPT=3389', 'firewall', 6, 'T1021.001', 'Lateral Movement'],
    ['Malware detected', 'Antivirus found a threat', 'FOUND$|Trojan|Ransom', 'av', 13, 'T1204.002', 'Execution'],
    ['Critical file modified', 'Integrity change on a sensitive file', '(/etc/shadow|/etc/passwd|/etc/sudoers).*(changed|modified)', 'fim', 11, 'T1565.001', 'Impact'],
  ];
  for (const [name, d, p, src, lvl, mid, tac, f = 0, tf = 0] of R)
    db.run('INSERT INTO rules (name, description, pattern, source, level, mitre_id, mitre_tactic, frequency, timeframe, builtin) VALUES (?,?,?,?,?,?,?,?,?,1)', name, d, p, src, lvl, mid, tac, f, tf);
  for (const [n, ip, os, g] of [['web-01', '10.0.0.5', 'Ubuntu 24.04', 'webservers'], ['db-01', '10.0.0.8', 'Debian 12', 'databases'], ['dc-01', '10.0.0.2', 'Windows Server 2022', 'domain'], ['hr-laptop-07', '10.0.1.37', 'Windows 11', 'endpoints']])
    db.run("INSERT INTO agents (name, ip, os, grp, key_hash, version, last_seen) VALUES (?,?,?,?,?,'1.0.0',datetime('now', ?))", n, ip, os, g, sha(crypto.randomUUID()), n === 'hr-laptop-07' ? '-3 hours' : '-30 seconds');
  loadRules(); simulate(400, 72);
});
loadRules();
app.listen();
