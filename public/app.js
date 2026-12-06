const { api, html, raw, esc, toast, modal, formData, authView, actions, shell, requireUser, ago } = UI;
const lvlClass = (l) => (l >= 12 ? 'c' : l >= 7 ? 'h' : l >= 4 ? 'm' : 'l');
const lvl = (l) => html`<span class="lvl ${lvlClass(l)}" title="Level ${l}">${l}</span>`;
const statusBadge = (s) => html`<span class="badge ${{ open: 'err', investigating: 'warn', resolved: 'ok' }[s] || ''}">${s}</span>`;
const time = (ts) => new Date(ts.replace(' ', 'T') + 'Z').toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const hbars = (rows, label, href) => { const max = Math.max(1, ...rows.map((r) => r.n)); return rows.length ? html`<div class="hbar">${rows.map((r) => html`<a href="${href(r)}" style="color:inherit">${label(r)}</a><b class="right">${r.n}</b><span class="bar"><i style="width:${(r.n / max) * 100}%"></i></span>`)}</div>` : html`<p class="muted small">No data.</p>`; };

const landing = () => html`<section class="lhero frame">
    <div class="lhero__copy"><span class="kick">Real-time detection</span>
      <h1>Keep your servers<br>safe &amp; watched<br>around the clock</h1>
      <p>Sentinel collects logs from every agent, matches them against detection rules mapped to MITRE ATT&amp;CK, and raises alerts your team can triage in one place.</p>
      <div class="row"><a class="btn line" href="#/login">Open console</a><a class="btn white" href="#/login">Try the demo</a></div>
      <div class="rated"><span class="faces"><i></i><i></i><i></i></span><span>Built for SOC teams<br><span class="muted">admins &amp; analysts</span></span></div></div>
    <div class="lhero__art"><div class="globe"><b style="--x:38%;--y:30%"></b><b style="--x:62%;--y:22%"></b><b style="--x:70%;--y:48%"></b><b style="--x:48%;--y:58%"></b><b style="--x:80%;--y:70%"></b><b style="--x:30%;--y:72%"></b></div>
      <div class="mini"><span class="flags">● ● ●</span><small>Agents reporting from every server, around the world.</small><a href="#/login">Sign in →</a></div></div></section>
  <div class="logos frame">${['auth.log', 'nginx', 'Windows', 'firewall', 'antivirus', 'FIM'].map((x) => html`<span>◇ ${x}</span>`)}</div>
  <section class="frame center pad"><span class="kick">Security</span><h2 class="mono">More than a log viewer</h2>
    <p class="muted narrow">Sentinel is a lightweight SIEM: agents, rules, alerts, blocklists and team triage, all in one dashboard.</p></section>
  <div class="split frame">
    <div><h3 class="mono">Detection from day one</h3><p class="muted">Built-in rules spot brute force, web attacks, malware and file changes, and you can add your own regex rules.</p><a class="go" href="#/login">Get started →</a>
      <div class="shield"><span>🔒</span></div></div>
    <div><h3 class="mono">Control it from the dashboard</h3><p class="muted">When an agent connects it appears in your console, where you can watch its status, rotate keys and block IPs.</p><a class="go" href="#/login">Get started →</a>
      <div class="conn"><div class="row between"><b>◈ Sentinel</b><span class="g small">CONNECTED</span></div><div class="row between"><span>web-01<br><small class="muted">10.0.0.12 · Ubuntu</small></span><span>Active</span></div><div class="warnrow">⚠ 23 threats blocked<br><small>in the last 2 hours</small></div></div></div></div>
  <div class="statsrow frame">${[['15', 'Severity levels'], ['MITRE', 'ATT&amp;CK mapped'], ['HMAC', 'Signed agent keys'], ['24/7', 'Event ingest']].map(([b, s]) => html`<div><b>${b}</b><span>${UI.raw(s)}</span></div>`)}</div>
  <section class="frame center pad"><span class="kick">All-in-one security suite</span><h2 class="mono">Your complete<br>monitoring ecosystem</h2><p class="muted narrow">Alerts, events, agents, rules and blocklists working together.</p>
    <div class="trio">${[['⚡', 'Alerts', 'Triage, assign and resolve'], ['◎', 'Agents', 'Heartbeats and keys'], ['⛨', 'Blocklist', 'Pushed to every agent']].map(([i, b, t]) => html`<div><i>${i}</i><b>${b}</b><small class="muted">${t}</small></div>`)}</div></section>`;

async function overview(_, q, el) {
  if (!UI.user) { el.innerHTML = String(landing()); return; }
  const hours = q.hours || 24; const o = await api('/overview?hours=' + hours);
  const max = Math.max(1, ...o.timeline.map((t) => t.n));
  const agents = Object.fromEntries(o.agents.map((a) => [a.status, a.n]));
  el.innerHTML = String(html`<div class="row between mb"><h1 style="margin:0">Security overview</h1><div class="row">
    ${[[24, '24h'], [72, '3d'], [168, '7d'], [720, '30d']].map(([h, l]) => html`<a class="chip ${+hours === h ? 'on' : ''}" href="#/?hours=${h}">${l}</a>`)}
    <button class="btn sm" data-act="sim">⚡ Generate test events</button></div></div>
  <div class="kpis"><div class="card stat"><span>Alerts</span><b>${o.totals.total || 0}</b></div><div class="card stat c"><span>Critical (12+)</span><b>${o.totals.critical || 0}</b></div>
    <div class="card stat h"><span>High (7–11)</span><b>${o.totals.high || 0}</b></div><div class="card stat"><span>Open alerts</span><b>${o.totals.open || 0}</b></div>
    <div class="card stat"><span>Events ingested</span><b>${o.events}</b></div><a class="card stat" href="#/agents" style="color:inherit"><span>Agents</span><b>${agents.active || 0}<span class="muted" style="font-size:1rem"> / ${o.agents.reduce((s, a) => s + a.n, 0)} active</span></b></a></div>
  <div class="card mt"><div class="row between"><h3 style="margin:0">Alerts over time</h3><span class="small muted"><span class="dot" style="background:var(--primary)"></span>all <span class="dot" style="background:var(--err);margin-left:10px"></span>critical</span></div>
    <div class="chart">${o.timeline.map((t) => html`<div title="${t.t}: ${t.n} alerts, ${t.crit} critical"><i style="height:${((t.n - t.crit) / max) * 100}%"></i><i class="crit" style="height:${(t.crit / max) * 100}%"></i></div>`)}</div></div>
  <div class="panels">
    <div class="card"><h3>Top rules</h3>${hbars(o.topRules, (r) => html`${lvl(r.level)} ${r.title}`, (r) => '#/alerts?q=' + encodeURIComponent(r.title))}</div>
    <div class="card"><h3>MITRE ATT&amp;CK tactics</h3>${hbars(o.tactics, (r) => r.tactic, (r) => '#/alerts?tactic=' + encodeURIComponent(r.tactic))}</div>
    <div class="card"><h3>Top source IPs</h3>${hbars(o.topIps, (r) => html`${lvl(r.lvl)} <code>${r.ip}</code>`, (r) => '#/alerts?ip=' + r.ip)}</div>
    <div class="card"><h3>Noisiest agents</h3>${hbars(o.topAgents, (r) => r.name, () => '#/agents')}</div>
  </div>
  <div class="card mt flush"><div style="padding:16px 16px 0"><h3>Latest high-severity alerts</h3></div><div class="table-wrap"><table><tbody>
    ${o.recent.map((a) => html`<tr><td>${lvl(a.level)}</td><td><a href="#/alert/${a.id}">${a.title}</a><div class="msg">${a.message}</div></td><td>${a.agent}</td><td class="small muted">${ago(a.ts)}</td></tr>`)}
  </tbody></table></div></div>`);
  actions(el, { sim: async () => { const r = await api.post('/simulate', { count: 80 }); toast(`Sent ${r.events} events → ${r.alerts} alerts`); overview(_, q, el); } });
}

async function alerts(_, q, el) {
  requireUser();
  const [res, agents] = await Promise.all([api('/alerts?limit=100&' + new URLSearchParams(q)), api('/agents')]);
  const set = (k, v) => '#/alerts?' + new URLSearchParams({ ...q, [k]: v });
  el.innerHTML = String(html`<div class="row between mb"><h1 style="margin:0">Alerts <span class="muted" style="font-size:1rem">${res.total}</span></h1>
    <div class="row"><span class="small muted">Selected:</span>${['investigating', 'resolved', 'false positive'].map((s) => html`<button class="btn sm" data-act="bulk" data-s="${s}">${s}</button>`)}</div></div>
  <form class="filters" id="f"><input name="q" placeholder="Search title, log, user" value="${q.q || ''}" style="min-width:220px">
    <select name="level">${[['', 'Any level'], ['4', '4+ medium'], ['7', '7+ high'], ['12', '12+ critical']].map(([v, l]) => html`<option value="${v}" ${q.level === v ? 'selected' : ''}>${l}</option>`)}</select>
    <select name="status">${['', 'open', 'investigating', 'resolved', 'false positive'].map((s) => html`<option value="${s}" ${q.status === s ? 'selected' : ''}>${s || 'Any status'}</option>`)}</select>
    <select name="agent"><option value="">Any agent</option>${agents.map((a) => html`<option value="${a.id}" ${q.agent == a.id ? 'selected' : ''}>${a.name}</option>`)}</select>
    <select name="hours">${[['', 'All time'], ['1', 'Last hour'], ['24', 'Last 24h'], ['168', 'Last 7 days']].map(([v, l]) => html`<option value="${v}" ${q.hours === v ? 'selected' : ''}>${l}</option>`)}</select>
    <button class="btn primary">Filter</button><a class="btn ghost" href="#/alerts">Reset</a>
    ${q.ip ? html`<a class="chip on" href="${set('ip', '')}">IP ${q.ip} ×</a>` : ''}${q.tactic ? html`<a class="chip on" href="${set('tactic', '')}">${q.tactic} ×</a>` : ''}</form>
  <div class="card flush table-wrap"><table><thead><tr><th><input type="checkbox" id="all" aria-label="Select all"></th><th>Time</th><th>Lvl</th><th>Alert</th><th>Agent</th><th>Source IP</th><th>MITRE</th><th>Status</th></tr></thead><tbody>
  ${res.items.map((a) => html`<tr><td><input type="checkbox" class="pick" value="${a.id}" aria-label="Select"></td><td class="small" style="white-space:nowrap">${time(a.ts)}</td><td>${lvl(a.level)}</td>
    <td><a href="#/alert/${a.id}">${a.title}</a><div class="msg">${a.message}</div></td><td>${a.agent}</td><td>${a.src_ip ? html`<a href="${set('ip', a.src_ip)}"><code>${a.src_ip}</code></a>` : '—'}</td>
    <td class="small">${a.mitre_id || ''}</td><td>${statusBadge(a.status)}</td></tr>`)}</tbody></table>
    ${res.items.length ? '' : html`<div class="empty">No alerts match.</div>`}</div>`);
  el.querySelector('#f').onsubmit = (e) => { e.preventDefault(); location.hash = '#/alerts?' + new URLSearchParams(Object.entries({ ...q, ...formData(e.target) }).filter(([, v]) => v)); };
  el.querySelector('#all').onchange = (e) => el.querySelectorAll('.pick').forEach((c) => (c.checked = e.target.checked));
  actions(el, { bulk: async (b) => { const ids = [...el.querySelectorAll('.pick:checked')].map((c) => +c.value); if (!ids.length) return toast('Select alerts first', 'err'); await api.put('/alerts', { ids, status: b.dataset.s }); toast(`${ids.length} alerts → ${b.dataset.s}`); alerts(_, q, el); } });
}

async function alert({ id }, _, el) {
  requireUser(); const a = await api('/alerts/' + id);
  el.innerHTML = String(html`<p><a href="#/alerts">← Alerts</a></p>
  <div class="row between"><h1 style="margin:0">${lvl(a.level)} ${a.title}</h1>${statusBadge(a.status)}</div>
  <p class="muted">${time(a.ts)} · agent <b>${a.agent}</b> (${a.agent_ip || 'no IP'}, ${a.agent_os || 'unknown OS'})${a.assignee ? ` · assigned to ${a.assignee}` : ''}</p>
  <div class="cols-2"><section class="stack">
    <div class="card"><h3>Log that triggered it</h3><div class="log">${a.message}</div></div>
    <div class="card"><h3>Surrounding events</h3><div class="log">${a.context.map((c) => html`<span class="${c.message === a.message ? 'hit' : ''}">${time(c.ts)} [${c.source}] ${c.message}</span>\n`)}</div></div>
    <form class="card stack" id="tri"><h3 style="margin:0">Triage</h3><div class="row">${['open', 'investigating', 'resolved', 'false positive'].map((s) => html`<label class="row" style="font-weight:500"><input type="radio" name="status" value="${s}" ${a.status === s ? 'checked' : ''}> ${s}</label>`)}</div>
      <label>Analyst note<textarea name="note">${a.note || ''}</textarea></label><div class="row"><button class="btn primary">Save</button><button type="button" class="btn" data-act="assign">Assign to me</button></div></form>
  </section><aside class="stack" style="align-content:start">
    <div class="card"><h3>Details</h3><dl class="small" style="display:grid;grid-template-columns:110px 1fr;gap:6px;margin:0">
      ${[['Rule', a.rule_description], ['Pattern', raw(`<code>${esc(a.pattern || '')}</code>`)], ['MITRE', a.mitre_id ? raw(`<a target="_blank" rel="noopener" href="https://attack.mitre.org/techniques/${esc(a.mitre_id.replace('.', '/'))}/">${esc(a.mitre_id)}</a> · ${esc(a.mitre_tactic)}`) : '—'], ['User', a.user || '—'], ['Source IP', a.src_ip || '—']].map(([k, v]) => html`<dt class="muted">${k}</dt><dd style="margin:0">${v}</dd>`)}</dl>
      ${a.src_ip ? html`<button class="btn sm mt ${a.blocked ? '' : 'danger'}" data-act="block" ${a.blocked ? 'disabled' : ''}>${a.blocked ? 'IP is on the blocklist' : `Block ${a.src_ip}`}</button>` : ''}</div>
    <div class="card"><h3>Related alerts</h3>${a.related.length ? a.related.map((r) => html`<p class="small" style="margin:0 0 6px">${lvl(r.level)} <a href="#/alert/${r.id}">${r.title}</a> <span class="muted">${ago(r.ts)}</span></p>`) : html`<p class="muted small">None</p>`}</div>
  </aside></div>`);
  el.querySelector('#tri').onsubmit = async (e) => { e.preventDefault(); await api.put('/alerts/' + id, formData(e.target)); toast('Alert updated'); alert({ id }, _, el); };
  actions(el, {
    assign: async () => { await api.put('/alerts/' + id, { assign: true, status: a.status === 'open' ? 'investigating' : a.status }); toast('Assigned to you'); alert({ id }, _, el); },
    block: async () => { await api.post('/blocklist', { ip: a.src_ip, reason: `Alert #${a.id}: ${a.title}` }); toast(`${a.src_ip} blocked`); alert({ id }, _, el); },
  });
}

async function events(_, q, el) {
  requireUser(); const [list, agents] = await Promise.all([api('/events?limit=200&' + new URLSearchParams(q)), api('/agents')]);
  el.innerHTML = String(html`<h1>Event log</h1><form class="filters" id="f"><input name="q" placeholder="Search raw logs" value="${q.q || ''}" style="min-width:260px">
    <select name="agent"><option value="">All agents</option>${agents.map((a) => html`<option value="${a.id}" ${q.agent == a.id ? 'selected' : ''}>${a.name}</option>`)}</select><button class="btn primary">Search</button></form>
  <div class="log" style="max-height:70vh;overflow:auto">${list.map((e) => html`<span>${time(e.ts)}  ${e.agent.padEnd(14)} [${e.source}] ${e.message}</span>\n`)}${list.length ? '' : 'No events.'}</div>`);
  el.querySelector('#f').onsubmit = (e) => { e.preventDefault(); location.hash = '#/events?' + new URLSearchParams(Object.entries(formData(e.target)).filter(([, v]) => v)); };
}

async function agents(_, __, el) {
  const u = requireUser(); const list = await api('/agents');
  el.innerHTML = String(html`<div class="row between mb"><h1 style="margin:0">Agents</h1>${u.role === 'admin' ? html`<button class="btn primary" data-act="add">+ Deploy new agent</button>` : ''}</div>
  <div class="card flush table-wrap"><table><thead><tr><th>Name</th><th>Status</th><th>IP</th><th>OS</th><th>Group</th><th>Last seen</th><th>Alerts 24h</th><th></th></tr></thead><tbody>
  ${list.map((a) => html`<tr><td><b>${a.name}</b></td><td><span class="dot ${a.status.split(' ')[0]}"></span>${a.status}</td><td><code>${a.ip || '—'}</code></td><td>${a.os || '—'}</td><td>${a.grp}</td>
    <td class="small">${a.last_seen ? ago(a.last_seen) : 'never'}</td><td><a href="#/alerts?agent=${a.id}">${a.alerts24}</a></td>
    <td class="right">${u.role === 'admin' ? html`<button class="btn sm" data-act="rotate" data-id="${a.id}">New key</button> <button class="btn sm ghost danger" data-act="del" data-id="${a.id}">Remove</button>` : ''}</td></tr>`)}</tbody></table></div>`);
  const showKey = (name, key) => modal(String(html`<h2>Agent key for ${name}</h2><p class="muted">Copy it now — it won't be shown again.</p><div class="keybox">${key}</div>
    <h3 class="mt">Run the agent on that machine</h3><p class="small muted">Copy <code>agent/sentinel-agent.js</code> to the server (needs Node.js 18+) and run:</p>
    <div class="log">SENTINEL_URL=${location.origin} \\\nSENTINEL_KEY=${key} \\\nnode sentinel-agent.js /var/log/auth.log:auth /var/log/nginx/access.log:web</div>`));
  actions(el, {
    add: () => modal(`<form id="af" class="stack"><h2>Deploy new agent</h2><label>Name<input name="name" required placeholder="web-02"></label><div class="row"><label class="grow">IP<input name="ip"></label><label class="grow">OS<input name="os"></label></div><label>Group<input name="grp" value="default"></label><button class="btn primary">Create agent</button></form>`,
      { onMount: (m, close) => m.querySelector('#af').onsubmit = async (e) => { e.preventDefault(); try { const d = formData(e.target); const r = await api.post('/agents', d); close(); agents(_, __, el); showKey(d.name, r.key); } catch (err) { toast(err.message, 'err'); } } }),
    rotate: async (b) => { if (!confirm('Issue a new key? The old one stops working.')) return; const r = await api.post(`/agents/${b.dataset.id}/rotate-key`); showKey(list.find((a) => a.id === +b.dataset.id).name, r.key); },
    del: async (b) => { if (!confirm('Remove this agent and its alerts?')) return; await api.del('/agents/' + b.dataset.id); toast('Agent removed'); agents(_, __, el); },
  });
}

async function rules(_, __, el) {
  const u = requireUser(); const list = await api('/rules');
  el.innerHTML = String(html`<div class="row between mb"><h1 style="margin:0">Detection rules</h1>${u.role === 'admin' ? html`<button class="btn primary" data-act="add">+ Custom rule</button>` : ''}</div>
  <form class="card row mb" id="tester"><input name="message" class="grow" placeholder="Paste a log line to see which rules match" style="flex:1"><button class="btn">Test</button><div id="tres" style="width:100%"></div></form>
  <div class="card flush table-wrap"><table><thead><tr><th>Lvl</th><th>Rule</th><th>Source</th><th>Pattern</th><th>MITRE</th><th>Hits</th><th>Enabled</th><th></th></tr></thead><tbody>
  ${list.map((r) => html`<tr style="${r.enabled ? '' : 'opacity:.5'}"><td>${lvl(r.level)}</td><td><b>${r.name}</b><div class="muted small">${r.description}${r.frequency > 1 ? ` · ${r.frequency}× in ${r.timeframe}s` : ''}</div></td><td>${r.source || 'any'}</td>
    <td><code class="small">${r.pattern}</code></td><td class="small">${r.mitre_id || ''}<div class="muted">${r.mitre_tactic || ''}</div></td><td>${r.hits}</td>
    <td><input type="checkbox" data-toggle="${r.id}" ${r.enabled ? 'checked' : ''} ${u.role === 'admin' ? '' : 'disabled'} aria-label="Enabled"></td>
    <td>${!r.builtin && u.role === 'admin' ? html`<button class="btn sm ghost danger" data-act="del" data-id="${r.id}">Delete</button>` : ''}</td></tr>`)}</tbody></table></div>`);
  el.querySelector('#tester').onsubmit = async (e) => {
    e.preventDefault(); const r = await api.post('/rules/test', formData(e.target));
    el.querySelector('#tres').innerHTML = r.length ? String(html`<p class="small" style="margin:8px 0 0">Matches: ${r.map((x) => html`${lvl(x.level)} ${x.name}${x.frequency > 1 ? ' (needs repeats)' : ''} &nbsp; `)}</p>`) : '<p class="small muted" style="margin:8px 0 0">No rules match.</p>';
  };
  el.querySelectorAll('[data-toggle]').forEach((c) => c.onchange = async () => { await api.put('/rules/' + c.dataset.toggle, { enabled: c.checked }); toast(c.checked ? 'Rule enabled' : 'Rule disabled'); rules(_, __, el); });
  actions(el, {
    add: () => modal(`<form id="rf" class="stack"><h2>Custom rule</h2><label>Name<input name="name" required></label><label>Description<input name="description"></label>
      <label>Regex pattern (case-insensitive)<input name="pattern" required placeholder="Failed password for root"></label>
      <div class="row"><label class="grow">Level 0–15<input name="level" type="number" min="0" max="15" value="7" required></label><label class="grow">Log source<select name="source"><option value="">any</option><option>auth</option><option>web</option><option>windows</option><option>firewall</option><option>av</option><option>fim</option><option>syslog</option></select></label></div>
      <div class="row"><label class="grow">MITRE ID<input name="mitre_id" placeholder="T1110"></label><label class="grow">Tactic<input name="mitre_tactic" placeholder="Credential Access"></label></div>
      <div class="row"><label class="grow">Repeat count (optional)<input name="frequency" type="number" min="0" value="0"></label><label class="grow">Within seconds<input name="timeframe" type="number" min="0" value="0"></label></div><button class="btn primary">Save rule</button></form>`,
    { onMount: (m, close) => m.querySelector('#rf').onsubmit = async (e) => { e.preventDefault(); try { await api.post('/rules', formData(e.target)); close(); toast('Rule added'); rules(_, __, el); } catch (err) { toast(err.message, 'err'); } } }),
    del: async (b) => { if (!confirm('Delete this rule?')) return; await api.del('/rules/' + b.dataset.id); rules(_, __, el); },
  });
}

async function blocklist(_, __, el) {
  requireUser(); const list = await api('/blocklist');
  el.innerHTML = String(html`<h1>IP blocklist</h1><p class="muted">Agents receive this list on every heartbeat so they can block these addresses locally.</p>
  <form class="card row mb" id="bf"><input name="ip" placeholder="IPv4 address" required style="width:200px"><input name="reason" placeholder="Reason" style="flex:1"><button class="btn primary">Block</button></form>
  <div class="card flush table-wrap"><table><thead><tr><th>IP</th><th>Reason</th><th>Added</th><th></th></tr></thead><tbody>${list.map((b) => html`<tr><td><code>${b.ip}</code></td><td>${b.reason}</td><td class="small">${ago(b.created_at)}</td><td class="right"><button class="btn sm" data-act="unblock" data-ip="${b.ip}">Unblock</button></td></tr>`)}</tbody></table>${list.length ? '' : html`<div class="empty">No blocked IPs.</div>`}</div>`);
  el.querySelector('#bf').onsubmit = async (e) => { e.preventDefault(); try { await api.post('/blocklist', formData(e.target)); toast('IP blocked'); blocklist(_, __, el); } catch (err) { toast(err.message, 'err'); } };
  actions(el, { unblock: async (b) => { await api.del('/blocklist/' + b.dataset.ip); blocklist(_, __, el); } });
}

async function users(_, __, el) {
  requireUser('admin'); const list = await api('/users');
  el.innerHTML = String(html`<h1>Team</h1><div class="cols-2"><div class="card flush table-wrap"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th></tr></thead><tbody>${list.map((u) => html`<tr><td>${u.name}</td><td>${u.email}</td><td><span class="badge info">${u.role}</span></td></tr>`)}</tbody></table></div>
  <form class="card stack" id="uf" style="align-self:start"><h3 style="margin:0">Add team member</h3><label>Name<input name="name" required></label><label>Email<input name="email" type="email" required></label><label>Password<input name="password" required minlength="6"></label><label>Role<select name="role"><option>analyst</option><option>admin</option></select></label><button class="btn primary">Add</button></form></div>`);
  el.querySelector('#uf').onsubmit = async (e) => { e.preventDefault(); try { await api.post('/users', formData(e.target)); toast('User added'); users(_, __, el); } catch (err) { toast(err.message, 'err'); } };
}

UI.router({
  '/': overview, '/alerts': alerts, '/alert/:id': alert, '/events': events, '/agents': agents, '/rules': rules, '/blocklist': blocklist, '/users': users,
  '/profile': () => { const u = requireUser(); return html`<section class="auth-card card row">${UI.avatar(u, 56)}<div><h2 style="margin:0">${u.name}</h2><span class="muted">${u.email}</span> <span class="badge info">${u.role}</span></div></section>`; },
  '/login': () => html`<div class="login-hero"><img src="/img/login.jpg?w=1600" alt=""></div>${authView({ title: 'Sentinel SOC login', demo: [{ label: 'Admin', email: 'admin@sentinel.test' }, { label: 'Analyst', email: 'analyst@sentinel.test' }], onDone: () => (location.hash = '#/') })}`,
  '/register': () => authView({ mode: 'register', onDone: () => (location.hash = '#/') }),
}, { before: shell });
