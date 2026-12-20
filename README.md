# Firewall, IDS & IPS Simulator (SOC-Style)

A Python-based firewall simulator featuring **IDS, IPS, threat-intelligence
IP blocking, a SOC analytics dashboard, role-based access control (RBAC),
audit logging, and Docker deployment**.

Built to demonstrate real-world security engineering concepts used in SOC
environments and enterprise networks: default-deny policy, priority-based
rules, layered detection, and analyst/admin separation of duties.

## Features

- Rule-based firewall with a priority engine and a **default-deny** model
- Intrusion Detection System (IDS) with port-scan detection
- Intrusion Prevention System (IPS) with rate-limiting and auto-blocking
- Threat-intelligence IP blocklist checks
- SOC dashboard with traffic analytics (allow/deny, blocked IPs, rule hits)
- Role-Based Access Control — Admin (full access) / Analyst (view-only)
- Firewall rule management (add / edit / delete, admin only)
- Persistent rules, alerts, metrics and audit trail stored as JSON
- Web UI (Flask + Chart.js) with a CLI-ready core architecture
- Dockerised for portable deployment

## Architecture

```text
Packet
  -> Threat-intelligence check
  -> IPS rate-limit / auto-blocking
  -> Firewall rules (priority-based)
  -> ALLOW / DENY decision (default: DENY)
  -> Logs, alerts, metrics & audit trail
  -> SOC dashboard
```

This layered design follows **defense-in-depth** principles used in real
firewalls: each layer can deny independently, and every decision is logged.

## Quick start

### Run locally

```bash
git clone https://github.com/champagnepaaji/firewall-simulator.git
cd firewall-simulator
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cd src
python web_app.py
```

Then open <http://localhost:5000>.

### Run with Docker

```bash
docker build -t firewall-simulator .
docker run -p 5000:5000 firewall-simulator
```

Then open <http://localhost:5000>.

## Demo accounts

For local evaluation only. Passwords are stored as Werkzeug hashes and can
be overridden with the `ADMIN_PASSWORD` / `ANALYST_PASSWORD` environment
variables (see `.env.example`). Set `FLASK_SECRET_KEY` to a long random
string outside local demos.

| Username  | Password    | Role    | Permissions                          |
|-----------|-------------|---------|--------------------------------------|
| `admin`   | `admin123`  | Admin   | Manage rules, dashboard, firewall    |
| `analyst` | `analyst123`| Analyst | View-only firewall and dashboard     |

## Project structure

```text
src/
  web_app.py      Flask routes: login, simulator, dashboard, rule admin
  firewall.py     Decision engine (threat intel -> IPS -> rules -> default deny)
  ids.py          Port-scan detection
  ips.py          Rate limiting, violations, auto-blocking
  threat_intel.py Malicious-IP blocklist
  auth.py         Hashed-password login, RBAC session handling
  rules.py        Persistent priority rules (JSON)
  alerts.py       Alert creation and storage
  audit.py        Audit trail for admin actions
  metrics.py      Allow/deny and blocked-IP metrics
  templates/      Jinja2 templates (login, dashboard, rules, alerts)
tests/
  test_firewall.py  Decision-engine unit tests
```

## Tests

```bash
pip install pytest
python -m pytest tests/ -q
```

## Tech stack

Python · Flask · Docker · HTML/CSS · Chart.js · JSON persistence

## Author

**Mannat Singh** — final-year BTech CSE, Lovely Professional University.
Cybersecurity intern focused on SOC, VAPT and application security.
[GitHub](https://github.com/champagnepaaji) ·
[LinkedIn](https://www.linkedin.com/in/mannatsinghkohli/)

## License

MIT — see [LICENSE](LICENSE).
