# Lab Watch: n8n emails me about the lab

The MCP servers in [`../n8n`](../n8n) and [`../n8n-wazuh`](../n8n-wazuh) only act when Claude asks. Lab Watch is the other half: n8n runs on a schedule in the background and emails me, with no AI client open.

```mermaid
flowchart LR
    S["Schedule Trigger<br/>(n8n in Docker)"] --> R["Wazuh Tools - Runner<br/>(existing, read-only)"]
    R --> M["wazuh.manager:55000<br/>agents, daemons"]
    R --> I["wazuh.indexer:9200<br/>alerts"]
    R --> C["Code node<br/>builds HTML email"]
    C --> G["Gmail SMTP<br/>app password"] --> Me["My inbox"]
```

It reuses the **Wazuh Tools - Runner** sub-workflow, so it gets the same read-only accounts, input checks and TLS setup. Nothing in Lab Watch can change Wazuh.

## The workflows

### Lab Watch - Hourly Update ([`lab-watch-hourly.json`](lab-watch-hourly.json))

Runs every hour at :00 (Europe/Paris) and always sends one email.

| Step | Runner action | What |
|---|---|---|
| Agents | `agents_status` | every agent, active or not |
| Manager | `manager_status` | Wazuh daemons running |
| Alerts last hour | `alert_summary` hours=1 | totals, per level, top rules, MITRE techniques |
| Notable alerts | `search_alerts` hours=1 min_level=7 | each level 7+ alert |
| Failed logins | `search_alerts` group=`authentication_failed` | each failed login |

The subject shows the status at a glance: `[Lab] 🟢 09 Dec, 19:59 · 348 alerts · 2/2 agents up`

| Status | When |
|---|---|
| 🟢 GREEN | nothing to look at |
| 🟠 ORANGE | 3+ failed logins in the hour, or a check failed |
| 🔴 RED | an agent not active, a core Wazuh service stopped, or a level 10+ alert |

### Lab Watch - Critical Alerts ([`lab-watch-critical-alerts.json`](lab-watch-critical-alerts.json))

Runs every 5 minutes and only emails when something **new** happens: a level 10+ alert, or 3+ new failed logins since the last check (brute force or password spraying).

- Alert ids already sent are kept in workflow static data for 3 hours, so nothing is emailed twice.
- The first run only learns what already exists, so switching it on doesn't send old alerts.
- The email lists the alert ids, so I can ask Claude to `get_alert` one and dig in.

Thresholds are constants at the top of the Code nodes (`NOTABLE_LEVEL`, `FAILED_LOGIN_WARN`, `FAILED_LOGIN_BURST`).

## Setup

1. Create a Google **app password** (Google account → Security → 2-Step Verification → App passwords). Not the normal Google password.
2. Generate the workflows and the credential shell with your address, then import them:

   ```bash
   python build-lab-watch.py you@gmail.com .
   export MSYS_NO_PATHCONV=1   # Git Bash only
   for f in lab-watch-hourly lab-watch-critical-alerts gmail-smtp-credential; do docker cp $f.json n8n:/tmp/$f.json; done
   docker exec n8n n8n import:credentials --input=/tmp/gmail-smtp-credential.json
   docker exec n8n n8n import:workflow --input=/tmp/lab-watch-hourly.json
   docker exec n8n n8n import:workflow --input=/tmp/lab-watch-critical-alerts.json
   ```

3. In n8n, open the **Gmail SMTP** credential and paste the app password (host `smtp.gmail.com`, port 465, SSL on are already set). The password lives only there, encrypted.
4. Run each workflow once with **Execute workflow** to check the email arrives.
5. **Publish** both workflows. Schedule triggers only fire in published workflows. Publishing doesn't expose anything: n8n still only listens on `127.0.0.1`.

The JSON files in this folder use `you@example.com`; the generated credential file holds your address and is git-ignored.

## Problems I hit

- **Empty sub-workflow inputs aren't empty.** Inputs left out of the Execute Workflow mapping reached the runner as text (`"null"`), which became a full-text filter and returned 0 alerts. Fix: set every input, with `""` for unused ones.
- **`n8n execute` inside the running container** fails with `Task Broker's port 5679 is already in use`. Give it other ports: `docker exec -e N8N_RUNNERS_BROKER_PORT=5690 -e N8N_PORT=5691 n8n n8n execute --id=<id> --rawOutput`.
- The container has no timezone set, so the workflows set `Europe/Paris` in their own settings.
- The manager agent (000) reports a keep-alive in the year 9999; it's hidden in the email.
- `agentlessd`, `csyslogd`, `integratord`, `maild`, `reportd` and `clusterd` are stopped by default (optional features), so only core daemons turn the email red.

## Ideas

- Daily 8:00 digest with `vulnerability_summary` (critical and high CVEs per machine)
- AD watch: new users, Domain Admins changes, locked accounts, using the AD Tools runner
- Email when a Docker container stops
- A local LLM (LM Studio) writes a 3-line summary at the top of the email
- Telegram or Discord for phone notifications
