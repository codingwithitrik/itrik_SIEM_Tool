# SOC Central

A small SIEM (Security Information and Event Management) platform:
collect security events, detect attacks with rules, and work the resulting
alerts from a web dashboard.

- **Backend:** FastAPI, SQLAlchemy, PostgreSQL, Argon2 password hashing, JWT login
- **Frontend:** React, TypeScript, Vite, Recharts
- **Runs with:** Docker Compose (one command)

## Quick start (about 5 minutes)

### 1. Install the prerequisites
- **Docker Desktop** (includes Docker Compose): https://www.docker.com/products/docker-desktop/
- **Python 3** (only used once, to generate your secrets): https://www.python.org/downloads/

Start Docker Desktop and wait until it says it is running.

### 2. Create your `.env` file
Open a terminal in this folder (`soc-central`) and run:

```
python scripts/make_env.py
```

It prints your admin email and password. **Copy them now.** They are also saved in `.env`.
(On some systems the command is `python3` or `py` instead of `python`.)

### 3. Start everything
```
docker compose up --build
```

The first run downloads images and installs packages, so it takes a few minutes.
It is ready when you see `Application startup complete` (backend) and `ready in ... ms` (frontend).

### 4. Open the app
| What | Address |
|---|---|
| Dashboard | http://localhost:5173 |
| API docs (Swagger) | http://localhost:8000/docs |

Sign in with the email and password from step 2.

### 5. See it work
1. On **Overview**, click **Load demo data**.
2. You will see 4 alerts (each tagged with its MITRE ATT&CK technique): a brute-force attack, a port scan, a privilege escalation and a malware detection.
3. Open **Alerts** and change an alert's status, or click **Create ticket** to start an investigation.
4. Open **Events** and search or filter the raw log events.

### Stop / restart
```
docker compose down          # stop (keeps your data)
docker compose up            # start again
docker compose down -v       # stop and DELETE all data
```

## Sending your own events

**With the API key** (for log shippers and scripts). The key is `INGEST_API_KEY` in `.env`:

```
curl -X POST http://localhost:8000/api/v1/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_INGEST_API_KEY" \
  -d '{"events":[{"event_type":"failed_login","src_ip":"203.0.113.9","username":"root","message":"Failed password for root"}]}'
```

Event fields: `event_type` (required), `timestamp`, `source`, `severity` (low, medium, high, critical),
`src_ip`, `dest_ip`, `dest_port`, `username`, `host`, `message`, `raw`.
Up to 1000 events per request.

## Detection rules

Rules are stored in the database and evaluated on every batch of events. Open
**Detection rules** in the sidebar to see them. Everyone who is signed in can view
rules; **only a `siem_admin` can create, enable/disable or delete them**
(the API returns 403 for every other role).

Built-in rules (seeded on first start, never overwritten if you change them):

| Rule | Fires when | Severity | MITRE ATT&CK |
|---|---|---|---|
| brute_force | 5+ `failed_login` events from one IP within 2 minutes | high (critical at 20+) | Credential Access, T1110 Brute Force |
| port_scan | one IP touches 10+ different `dest_port` values within 1 minute | medium | Discovery, T1046 Network Service Discovery |
| priv_escalation | any `privilege_escalation` event | high | Privilege Escalation, T1548 Abuse Elevation Control Mechanism |
| malware_detected | any `malware_detected` event | critical | Execution, T1204.002 User Execution: Malicious File |
| audit_policy_changed | any `audit_policy_changed` event (Windows 4719) | high | Defense Evasion, T1562.002 Disable Windows Event Logging |
| scheduled_task_created | any `scheduled_task_created` event (Windows 4698) | medium | Persistence, T1053.005 Scheduled Task |
| event_log_cleared | any `event_log_cleared` event (1102 / 104) | critical | Defense Evasion, T1070.001 Clear Windows Event Logs |
| account_created | any `account_created` event (4720) | medium | Persistence, T1136 Create Account |

Repeated alerts for the same rule and entity are suppressed for 10 minutes.
Built-in rules cannot be deleted, only disabled. The MITRE mapping of a built-in
rule is a sensible default; change it through `PATCH /api/v1/rules/{id}` if your
team maps it differently.

### Custom rules (admin only)

Rules are declarative: you describe what to look for, nobody can upload code.

| Type | Meaning | Example |
|---|---|---|
| `match` | alert on every event that matches `event_type` and/or `message_contains` | `process_created` + message contains `sekurlsa` |
| `threshold` | `threshold` matching events per `group_by` (src_ip, username, host) within `window_seconds` | 10 `web_forbidden` per source IP in 60 s |
| `distinct_count` | `threshold` different values of `distinct_field` (dest_port, dest_ip, username, host) per group within the window | one user logging in to 5 hosts in 5 min |

`critical_at` raises the severity to critical once the count reaches that number.
There is a limit of 100 rules per organization.

Create one from the UI (**Detection rules > New rule**) or the API:

```
curl -X POST http://localhost:8000/api/v1/rules \
  -H "Authorization: Bearer YOUR_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Mimikatz on command line","rule_type":"match",
       "event_type":"process_created","message_contains":"sekurlsa",
       "severity":"critical","mitre_tactic_id":"TA0006","mitre_technique_id":"T1003.001"}'
```

### MITRE ATT&CK mapping

Every rule has a tactic and a technique. The API checks them:
the tactic must be one of the 14 Enterprise tactics, the technique must look like
`T1110` or `T1110.001`, and for the ~85 techniques in `backend/app/services/mitre.py`
the technique must belong to the chosen tactic. A technique outside that list is
accepted if you also send `mitre_technique_name`.

The mapping is copied onto each alert when it is raised, so editing a rule later does
not change old alerts. You see it in three places:

- **Alerts** page: a MITRE column that links to the technique on attack.mitre.org
- **Detection rules** page: tactic and technique per rule
- **Overview** page: an ATT&CK coverage grid (enabled rules and open alerts per tactic;
  a red "0 rules" marks a detection gap) and the top techniques

Related endpoints: `GET /api/v1/rules`, `GET /api/v1/rules/mitre` (pickers),
`GET /api/v1/stats/mitre` (coverage), `POST|PATCH|DELETE /api/v1/rules` (admin only).

## Tickets

Work an alert like a case: open a ticket, assign it, track it against an SLA, and keep
the investigation notes in one place. Open **Tickets** in the sidebar.

- **Create from an alert:** click **Create ticket** on the Alerts page. The title,
  severity and description (including the MITRE ATT&CK technique) are filled in, the alert
  is linked, and the alert moves from *open* to *investigating*.
- **Create by hand:** **Tickets > New ticket** for work that has no alert.
- **Numbering:** `SOC-0001`, `SOC-0002`, ... per organization.
- **Status:** open, in progress, pending, resolved, closed. Resolving or closing stamps the
  resolved time; reopening clears it.
- **Assignment:** any active analyst (every role except `auditor`). Read-only users cannot own tickets.
- **SLA due date** is set from severity and recalculated if the severity changes:

  | Severity | Time to resolve |
  |---|---|
  | critical | 4 hours |
  | high | 24 hours |
  | medium | 72 hours |
  | low | 7 days |

  Open tickets past their due date show as overdue in the list, on the ticket, and on the Overview page.
- **Activity:** analysts add comments; status, severity, assignment, title and alert-link
  changes are logged automatically with who did it and when.
- **Alerts:** a ticket can link several alerts (and an alert can appear in several tickets).

Everyone can read tickets. All roles except `auditor` can create, edit, comment, assign and link.
Tickets are not deleted; close them instead, so the history stays intact.

API: `GET|POST /api/v1/tickets`, `GET|PATCH /api/v1/tickets/{id}`,
`POST /api/v1/tickets/{id}/comments`, `POST|DELETE /api/v1/tickets/{id}/alerts[/{alert_id}]`,
`GET /api/v1/tickets/assignees`. List filters: `status`, `open_only`, `mine`, `overdue`, `severity`, `search`.

## Roles

`siem_admin`, `soc_manager`, `soc_l3`, `soc_l2`, `soc_l1` can read and change data.
`auditor` is read-only (including tickets). Only `siem_admin` can create users (`POST /api/v1/auth/users`),
load demo data, and create, change or delete detection rules.

## Run the tests

```
docker compose run --rm backend sh -c "pip install -r requirements-dev.txt && pytest -v"
```

## Troubleshooting

| Problem | Fix |
|---|---|
| `JWT_SECRET must be at least 32 characters` | You skipped step 2. Run `python scripts/make_env.py`. |
| `port is already allocated` | Something else uses port 8000, 5173. Stop it, or change the ports in `docker-compose.yml`. |
| Page is blank or "Cannot reach the server" | Wait for `Application startup complete` in the logs, then refresh. |
| Login says "Too many failed attempts" | Wait 5 minutes, or run `docker compose restart backend`. |
| Changed the Postgres password after first start | Run `docker compose down -v` to reset the database, then start again. |
| Frontend shows install errors | Check your internet connection; the frontend runs `npm install` on start. |

## Project layout

```
soc-central/
  docker-compose.yml        postgres + backend + frontend
  .env.example              settings template (make_env.py creates .env)
  scripts/make_env.py       generates secrets
  backend/
    app/core/               config, database, security, rate limiting, first-admin bootstrap
    app/models/             organizations, users, events, alerts, detection rules, tickets
    app/schemas/            request and response models
    app/api/                auth, events, alerts, rules, tickets, stats, health routes
    app/services/           detection engine, built-in rules, MITRE data, event storage, demo data
    tests/                  automated tests
  frontend/
    src/pages/              Login, Dashboard, Alerts, Events, Rules, Tickets, TicketDetail
    src/api.ts              API client
    Dockerfile + nginx.conf production image (optional)
  docs/database-relationships.mmd   planned full data model (Mermaid)
```

## Before using this for real

This is a solid starting point, not a hardened product. Before real use:

1. Replace `create_all` with Alembic migrations.
2. Put the site behind HTTPS and move the login token to an HttpOnly cookie.
3. Use Redis for the login rate limiter if you run more than one backend copy.
4. Add an audit log for user and alert changes, and email/chat notifications for ticket assignment and overdue SLAs (see the data model in `docs/`).
5. For high event volume, store events in OpenSearch or Elasticsearch instead of PostgreSQL.
