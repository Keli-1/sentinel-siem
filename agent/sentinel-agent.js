#!/usr/bin/env node
// Sentinel agent — tails log files and ships new lines to the Sentinel server. No dependencies.
// Usage:
//   SENTINEL_URL=http://localhost:3005 SENTINEL_KEY=sk_agent_xxx node sentinel-agent.js /var/log/auth.log:auth /var/log/nginx/access.log:web
// Each argument is  <file>[:<source>]  where source is one of auth, web, windows, firewall, av, fim, syslog.
'use strict';
const fs = require('node:fs');
const os = require('node:os');

const URL_ = (process.env.SENTINEL_URL || 'http://localhost:3005').replace(/\/$/, '');
const KEY = process.env.SENTINEL_KEY;
if (!KEY) { console.error('Set SENTINEL_KEY to the key shown when you added this agent in Sentinel.'); process.exit(1); }
const targets = process.argv.slice(2).map((a) => { const i = a.lastIndexOf(':'); return i > 1 ? { file: a.slice(0, i), source: a.slice(i + 1) } : { file: a, source: 'syslog' }; });
if (!targets.length) { console.error('Give at least one log file to watch, e.g. /var/log/auth.log:auth'); process.exit(1); }

const queue = [];
const offsets = new Map();
for (const t of targets) { try { offsets.set(t.file, fs.statSync(t.file).size); } catch { offsets.set(t.file, 0); console.warn(`Waiting for ${t.file} to exist`); } }

function poll() {
  for (const t of targets) {
    let size; try { size = fs.statSync(t.file).size; } catch { continue; }
    let start = offsets.get(t.file); if (size < start) start = 0; // file rotated
    if (size === start) continue;
    const fd = fs.openSync(t.file, 'r'); const buf = Buffer.alloc(Math.min(size - start, 4 * 1024 * 1024));
    fs.readSync(fd, buf, 0, buf.length, start); fs.closeSync(fd);
    const text = buf.toString('utf8'); const last = text.lastIndexOf('\n');
    if (last < 0) continue;
    offsets.set(t.file, start + Buffer.byteLength(text.slice(0, last + 1)));
    for (const line of text.slice(0, last).split(/\r?\n/)) if (line.trim()) queue.push({ ts: new Date().toISOString(), source: t.source, message: line });
  }
}
async function post(path, body) {
  const r = await fetch(URL_ + '/api' + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Agent-Key': KEY }, body: JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.status);
  return data;
}
async function flush() {
  if (!queue.length) return;
  const batch = queue.splice(0, 500);
  try { const r = await post('/agent/events', { events: batch }); if (r.alerts) console.log(`sent ${r.accepted} events → ${r.alerts} alerts`); }
  catch (e) { console.error('send failed, will retry:', e.message); queue.unshift(...batch); }
}
async function heartbeat() {
  const ip = Object.values(os.networkInterfaces()).flat().find((i) => i && i.family === 'IPv4' && !i.internal)?.address;
  try { const r = await post('/agent/heartbeat', { ip, os: `${os.type()} ${os.release()}`, version: '1.0.0' }); if (r.blocklist?.length) console.log('server blocklist:', r.blocklist.join(', ')); }
  catch (e) { console.error('heartbeat failed:', e.message); }
}
console.log(`Sentinel agent → ${URL_}, watching ${targets.map((t) => t.file).join(', ')}`);
heartbeat(); setInterval(heartbeat, 30000); setInterval(poll, 1000); setInterval(flush, 3000);
