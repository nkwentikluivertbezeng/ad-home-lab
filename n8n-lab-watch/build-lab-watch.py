"""Generates the two Lab Watch workflows and the SMTP credential shell (no password).

Usage: python build-lab-watch.py <your-gmail-address> <output-folder>
Then import with the n8n CLI (see README.md). The app password is added in the n8n UI, never here.
"""
import json, sys

EMAIL = sys.argv[1] if len(sys.argv) > 1 else "you@example.com"
OUT = sys.argv[2] if len(sys.argv) > 2 else "."
RUNNER = {"__rl": True, "value": "wazuhToolsRun001", "mode": "list", "cachedResultName": "Wazuh Tools - Runner"}
FIELDS = [("action", "string"), ("hours", "any"), ("min_level", "any"), ("agent", "string"), ("rule_id", "string"),
          ("group", "string"), ("text", "string"), ("limit", "any"), ("alert_id", "string"), ("severity", "string")]
SMTP = {"smtp": {"id": "gmailSmtp000001", "name": "Gmail SMTP"}}
SETTINGS = {"executionOrder": "v1", "timezone": "Europe/Paris", "saveDataSuccessExecution": "all",
            "saveDataErrorExecution": "all", "callerPolicy": "workflowsFromSameOwner"}


def call(name, pos, **inputs):
    return {
        "id": name.lower().replace(" ", "-"), "name": name, "type": "n8n-nodes-base.executeWorkflow",
        "typeVersion": 1.2, "position": pos, "onError": "continueRegularOutput", "alwaysOutputData": True,
        "parameters": {
            "workflowId": RUNNER,
            "workflowInputs": {
                "mappingMode": "defineBelow", "value": {f: str(inputs.get(f, "")) for f, _ in FIELDS}, "matchingColumns": [],
                "schema": [{"id": f, "displayName": f, "required": False, "defaultMatch": False, "display": True,
                            "canBeUsedToMatch": True, "type": t, "removed": False} for f, t in FIELDS],
                "attemptToConvertTypes": False, "convertFieldsToString": True},
            "options": {"waitForSubWorkflow": True}}}


def code(name, pos, js):
    return {"id": name.lower().replace(" ", "-"), "name": name, "type": "n8n-nodes-base.code", "typeVersion": 2,
            "position": pos, "parameters": {"mode": "runOnceForAllItems", "language": "javaScript", "jsCode": js}}


def send(pos):
    return {"id": "send-email", "name": "Send email", "type": "n8n-nodes-base.emailSend", "typeVersion": 2.1,
            "position": pos, "credentials": SMTP,
            "parameters": {"fromEmail": f"Lab Watch <{EMAIL}>", "toEmail": EMAIL,
                           "subject": "={{ $json.subject }}", "emailFormat": "html", "html": "={{ $json.html }}",
                           "options": {"appendAttribution": False}}}


def chain(names):
    return {a: {"main": [[{"node": b, "type": "main", "index": 0}]]} for a, b in zip(names, names[1:])}


# Shared HTML helpers, prepended to both email builders.
HELPERS = r"""
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const get = n => { try { return $(n).first().json || {}; } catch (e) { return { ok: false, error: String(e.message || e) }; } };
const table = (head, rows) => rows.length
  ? `<table cellpadding="6" style="border-collapse:collapse;font-size:13px;width:100%">` +
    `<tr style="background:#f0f0f0;text-align:left">${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr>` +
    rows.map(r => `<tr style="border-top:1px solid #ddd">${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('') + `</table>`
  : '<p style="color:#666">None.</p>';
const h2 = t => `<h3 style="margin:18px 0 6px;font-family:sans-serif">${esc(t)}</h3>`;
const fmtTime = t => { const d = t ? new Date(t) : null; return d && !isNaN(d) && d.getFullYear() < 9000 ? d.toLocaleString('en-GB', { timeZone: 'Europe/Paris' }) : ''; };
const alertRows = list => (list || []).map(a => [fmtTime(a.time), a.agent, a.rule && a.rule.level, a.rule && a.rule.description, a.user || a.src_ip || '']);
"""

HOURLY_JS = HELPERS + r"""
// Settings: change these to tune the hourly email.
const NOTABLE_LEVEL = 7;          // levels at or above this are listed by rule
const FAILED_LOGIN_WARN = 3;      // failed logins in the hour that turn the email orange

const agents = get('Agents');
const manager = get('Manager');
const alerts = get('Alerts last hour');
const notable = get('Notable alerts');
const failed = get('Failed logins');

const issues = [];
const errors = [agents, manager, alerts, notable, failed].filter(x => x.ok === false).map(x => x.error);
if (errors.length) issues.push(`${errors.length} check(s) failed`);

const down = (agents.agents || []).filter(a => a.status !== 'active');
if (down.length) issues.push(`${down.length} agent(s) not active`);
const stopped = manager.not_running || [];
const important = ['wazuh-analysisd', 'wazuh-remoted', 'wazuh-db', 'wazuh-modulesd', 'wazuh-logcollector'];
const stoppedImportant = stopped.filter(s => important.some(i => s.startsWith(i)));
if (stoppedImportant.length) issues.push('Wazuh manager services stopped');
const high = alerts.high_severity_count || 0;
if (high) issues.push(`${high} high-severity alert(s)`);
const failedCount = failed.total_matches || 0;
if (failedCount >= FAILED_LOGIN_WARN) issues.push(`${failedCount} failed logins`);

const status = high || stoppedImportant.length || down.length ? 'RED' : issues.length ? 'ORANGE' : 'GREEN';
const colour = { GREEN: '#1a7f37', ORANGE: '#bf6a02', RED: '#c62828' }[status];
const icon = { GREEN: '🟢', ORANGE: '🟠', RED: '🔴' }[status];
const now = new Date().toLocaleString('en-GB', { timeZone: 'Europe/Paris', hour: '2-digit', minute: '2-digit', day: '2-digit', month: 'short' });
const total = alerts.total_alerts ?? '?';
const agentLine = agents.total != null ? `${agents.total - down.length}/${agents.total} agents up` : 'agents unknown';

const subject = `[Lab] ${icon} ${now} · ${total} alerts · ${agentLine}` + (issues.length ? ` · ${issues[0]}` : '');

const levels = (alerts.by_level || []).map(b => `L${b.level}: ${b.count}`).join(' · ') || 'none';
const html = `<div style="font-family:sans-serif;max-width:720px">
<div style="background:${colour};color:#fff;padding:12px 16px;border-radius:6px">
  <b style="font-size:16px">${icon} Lab status: ${status}</b><br>
  <span>${esc(issues.length ? issues.join(' · ') : 'Nothing needs your attention.')}</span>
</div>
<p style="font-size:13px;color:#444">Window: the last hour, up to ${esc(now)} (Paris time).</p>

${h2('Agents')}
${table(['Agent', 'Status', 'IP', 'OS', 'Last keep-alive'], (agents.agents || []).map(a => [a.name, a.status, a.ip, a.os, fmtTime(a.last_keepalive)]))}
${stoppedImportant.length ? `<p style="font-size:13px;color:#c62828">Core Wazuh services stopped: ${esc(stoppedImportant.join(', '))}</p>` : '<p style="font-size:13px;color:#666">All core Wazuh manager services running.</p>'}

${h2(`Alerts in the last hour: ${total}`)}
<p style="font-size:13px">By level: ${esc(levels)}</p>
${h2(`Notable rules (level ${NOTABLE_LEVEL}+)`)}
${table(['Time', 'Agent', 'Level', 'Rule', 'User / IP'], alertRows(notable.alerts))}
${h2(`Failed logins: ${failedCount}`)}
${table(['Time', 'Agent', 'Level', 'Rule', 'User / IP'], alertRows(failed.alerts))}
${h2('Top rules')}
${table(['Rule', 'Level', 'Count', 'Description'], (alerts.top_rules || []).slice(0, 5).map(r => [r.rule_id, r.level, r.count, r.description]))}
${h2('MITRE techniques')}
<p style="font-size:13px">${esc((alerts.mitre_techniques || []).map(m => `${m.key} (${m.count})`).join(' · ') || 'none')}</p>
${errors.length ? h2('Checks that failed') + `<pre style="font-size:12px">${esc(errors.join('\n'))}</pre>` : ''}
<p style="font-size:11px;color:#888;margin-top:24px">Sent by the n8n workflow "Lab Watch - Hourly Update". Dashboard: https://localhost</p>
</div>`;

return [{ json: { subject, html, status } }];
"""

WATCH_JS = HELPERS + r"""
// Settings
const FAILED_LOGIN_BURST = 3;   // new failed logins since the last check that trigger an email
const KEEP_MINUTES = 180;       // how long an alert id is remembered so it is not sent twice

const high = get('High alerts');
const failed = get('Failed logins');
const store = $getWorkflowStaticData('global');
const seen = store.seen || {};
const nowMs = Date.now();
for (const [id, t] of Object.entries(seen)) if (nowMs - t > KEEP_MINUTES * 60000) delete seen[id];

const fresh = list => (list || []).filter(a => a.alert_id && !seen[a.alert_id]);
const newHigh = fresh(high.alerts);
const newFailed = fresh(failed.alerts);
const firstRun = !store.initialised;
for (const a of [...(high.alerts || []), ...(failed.alerts || [])]) if (a.alert_id) seen[a.alert_id] = nowMs;
store.seen = seen;
store.initialised = true;

// The first run only learns what already exists, so activating the workflow does not send old news.
if (firstRun) return [];
const reasons = [];
if (newHigh.length) reasons.push(`${newHigh.length} new high-severity alert(s)`);
if (newFailed.length >= FAILED_LOGIN_BURST) reasons.push(`${newFailed.length} new failed logins`);
if (!reasons.length) return [];

const top = newHigh[0] || newFailed[0];
const subject = `[Lab] 🚨 ${reasons.join(' · ')} — ${top.rule ? top.rule.description : ''}`.slice(0, 180);
const html = `<div style="font-family:sans-serif;max-width:720px">
<div style="background:#c62828;color:#fff;padding:12px 16px;border-radius:6px"><b style="font-size:16px">🚨 ${esc(reasons.join(' · '))}</b></div>
${newHigh.length ? h2('High-severity alerts') + table(['Time', 'Agent', 'Level', 'Rule', 'User / IP'], alertRows(newHigh)) : ''}
${newFailed.length ? h2('Failed logins') + table(['Time', 'Agent', 'Level', 'Rule', 'User / IP'], alertRows(newFailed)) : ''}
<p style="font-size:13px">Alert ids, for asking Claude to look closer (get_alert):<br><code>${esc([...newHigh, ...newFailed].map(a => a.alert_id).join(', '))}</code></p>
<p style="font-size:11px;color:#888;margin-top:24px">Sent by the n8n workflow "Lab Watch - Critical Alerts" (checks every 5 minutes).</p>
</div>`;
return [{ json: { subject, html } }];
"""

hourly_nodes = [
    {"id": "every-hour", "name": "Every hour", "type": "n8n-nodes-base.scheduleTrigger", "typeVersion": 1.2,
     "position": [0, 0], "parameters": {"rule": {"interval": [{"field": "hours", "hoursInterval": 1, "triggerAtMinute": 0}]}}},
    call("Agents", [220, 0], action="agents_status"),
    call("Manager", [440, 0], action="manager_status"),
    call("Alerts last hour", [660, 0], action="alert_summary", hours="1"),
    call("Notable alerts", [880, 0], action="search_alerts", hours="1", min_level="7", limit="15"),
    call("Failed logins", [1100, 0], action="search_alerts", hours="1", group="authentication_failed", limit="15"),
    code("Build email", [1320, 0], HOURLY_JS),
    send([1540, 0]),
]
hourly = {"id": "labWatchHourly01", "name": "Lab Watch - Hourly Update", "active": False, "nodes": hourly_nodes,
          "connections": chain([n["name"] for n in hourly_nodes]), "settings": SETTINGS, "pinData": {},
          "tags": [], "versionId": "c0a1b2c3-0000-4000-8000-000000000001"}

watch_nodes = [
    {"id": "every-5-min", "name": "Every 5 minutes", "type": "n8n-nodes-base.scheduleTrigger", "typeVersion": 1.2,
     "position": [0, 0], "parameters": {"rule": {"interval": [{"field": "minutes", "minutesInterval": 5}]}}},
    call("High alerts", [220, 0], action="search_alerts", hours="1", min_level="10", limit="20"),
    call("Failed logins", [440, 0], action="search_alerts", hours="1", group="authentication_failed", limit="30"),
    code("Only new alerts", [660, 0], WATCH_JS),
    send([880, 0]),
]
watch = {"id": "labWatchAlerts01", "name": "Lab Watch - Critical Alerts", "active": False, "nodes": watch_nodes,
         "connections": chain([n["name"] for n in watch_nodes]), "settings": SETTINGS, "pinData": {},
         "tags": [], "versionId": "c0a1b2c3-0000-4000-8000-000000000002"}

cred = [{"id": "gmailSmtp000001", "name": "Gmail SMTP", "type": "smtp",
         "data": {"user": EMAIL, "password": "", "host": "smtp.gmail.com", "port": 465, "secure": True}}]

for fn, obj in [("lab-watch-hourly.json", hourly), ("lab-watch-critical-alerts.json", watch), ("gmail-smtp-credential.json", cred)]:
    with open(f"{OUT}/{fn}", "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
print("ok")
