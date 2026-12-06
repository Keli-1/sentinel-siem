# Sentinel — Security monitoring (SIEM)

![Screenshot](docs/screenshot.webp)

Lightweight agents ship logs to a rule engine that raises alerts mapped to MITRE ATT&CK, ready for analyst triage.

**Live demo:** https://keli-sentinel-siem.onrender.com *(free hosting: the first visit after a quiet spell can take up to a minute to wake up, and demo data resets then)*

## Features
- Log-shipping agent (agent/sentinel-agent.js) with per-agent keys
- Regex rules plus correlation (e.g. 5 failed SSH logins in 60s = brute force)
- Dashboard: alert timeline, top rules, tactics, source IPs, agents
- Alert triage workflow, related alerts, event context, IP blocklist pushed to agents

## Demo accounts
Password for all: `password` (there are one-click buttons on the login page)

| Role | Email |
|------|-------|
| Admin | admin@sentinel.test |
| Analyst | analyst@sentinel.test |

## Tech
- **Back end:** Node.js 22 with zero npm dependencies: a custom HTTP router, built-in `node:sqlite` database, scrypt password hashing, HMAC-signed tokens, role and ownership checks on every route
- **Front end:** vanilla JavaScript single-page app with hash routing and escaped HTML templates

## Run locally
```bash
node server.js          # http://localhost:3005
```
Requires Node.js 22.5+. The database (`data/app.db`) is created and filled with demo data on first start.

## Credits
Original code by [Ernest Kekeli Wemegah](https://keli-1.github.io), inspired by the features of Wazuh. Photos from [Unsplash](https://unsplash.com).
