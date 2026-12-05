"""Hybrid AI SOC assistant.

Uses an external OpenAI-compatible / Ollama LLM when configured via AI_API_KEY
or a custom AI_BASE_URL, and automatically uses a built-in local SOC analysis
engine when no external LLM is configured (or if the external call fails).
"""
import json
import re
import urllib.error
import urllib.request
import uuid
from datetime import timedelta

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.alert import Alert
from app.models.audit import AuditLog
from app.models.event import Event, utcnow
from app.models.rule import DetectionRule
from app.models.ticket import Ticket, TicketAlert, TicketComment
from app.schemas.rule import _check_shape
from app.services import mitre
from app.services.detection import ACTIVE_STATUSES, as_aware

DEFAULT_OPENAI_URL = "https://api.openai.com/v1"

KEYWORD_MITRE_HINTS: list[tuple[tuple[str, ...], str, str]] = [
    (("mimikatz", "sekurlsa", "lsass", "credential dump"), "TA0006", "T1003.001"),
    (("brute", "failed_login", "password", "ssh", "login"), "TA0006", "T1110"),
    (("port scan", "port_scan", "nmap", "scan", "dest_port"), "TA0007", "T1046"),
    (("powershell", "encodedcommand", "invoke-"), "TA0002", "T1059.001"),
    (("cmd", "shell", "bash", "process_created", "command"), "TA0002", "T1059"),
    (("malware", "trojan", "ransomware", "virus", "edr"), "TA0002", "T1204.002"),
    (("privilege", "sudo", "uac", "elevation"), "TA0004", "T1548"),
    (("log clear", "event_log_cleared", "1102", "wevtutil"), "TA0005", "T1070.001"),
    (("audit", "4719", "firewall", "disable"), "TA0005", "T1562.002"),
    (("scheduled task", "schtasks", "cron", "4698"), "TA0003", "T1053.005"),
    (("account_created", "new user", "4720", "create account"), "TA0003", "T1136"),
    (("phish", "attachment", "spearphish"), "TA0001", "T1566"),
    (("rdp", "3389", "remote desktop"), "TA0008", "T1021.001"),
    (("beacon", "c2", "command and control", "outbound"), "TA0011", "T1071.001"),
    (("exfil", "upload", "data transfer"), "TA0010", "T1041"),
    (("403", "forbidden", "web_", "scanner", "vuln"), "TA0043", "T1595.002"),
]

PLAYBOOK_BY_TACTIC: dict[str, list[str]] = {
    "TA0006": [
        "Inspect recent authentication events for the target account or source IP.",
        "Block or rate-limit offending external source IPs at the perimeter firewall.",
        "Force a password reset and verify MFA status on targeted accounts.",
    ],
    "TA0007": [
        "Review firewall logs to see which destination ports accepted or refused connections.",
        "Verify whether the source IP belongs to an authorized vulnerability scanner.",
        "Block unauthorized scanning hosts and confirm unnecessary ports are closed.",
    ],
    "TA0002": [
        "Isolate the affected host from the network if active malicious execution is suspected.",
        "Collect process tree, command-line arguments, and file hashes from EDR.",
        "Check persistence locations (scheduled tasks, startup keys, services).",
    ],
    "TA0004": [
        "Verify whether the privilege elevation was part of an approved change.",
        "Audit sudoers, local Administrators group membership, and recent token usage.",
        "Revoke active sessions and rotate privileged credentials if unauthorized.",
    ],
    "TA0005": [
        "Check surrounding Windows/Linux logs for tampering or defense impairment.",
        "Restore auditing/logging policy immediately and preserve immutable log copies.",
        "Investigate the user session that initiated the defense modification.",
    ],
    "TA0003": [
        "Review newly created accounts, scheduled tasks, or autorun entries on the host.",
        "Disable unauthorized persistence artifacts and audit creator privileges.",
    ],
}


def ai_status() -> dict:
    has_key = bool(settings.AI_API_KEY.strip())
    custom_url = settings.AI_BASE_URL.strip().rstrip("/") != DEFAULT_OPENAI_URL
    mode = "external-llm" if (has_key or custom_url) else "local-soc"
    return {
        "mode": mode,
        "model": settings.AI_MODEL if mode == "external-llm" else "soc-central-local-v1",
        "base_url": settings.AI_BASE_URL if mode == "external-llm" else "built-in",
    }


def _llm_enabled() -> bool:
    return ai_status()["mode"] == "external-llm"


def _call_llm_json(system_prompt: str, user_prompt: str) -> dict:
    base = settings.AI_BASE_URL.strip().rstrip("/")
    url = f"{base}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if settings.AI_API_KEY.strip():
        headers["Authorization"] = f"Bearer {settings.AI_API_KEY.strip()}"

    payload = {
        "model": settings.AI_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.2,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = json.loads(resp.read().decode("utf-8"))

    content = raw["choices"][0]["message"]["content"].strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", content, re.S)
    if fence:
        content = fence.group(1)
    return json.loads(content)


def _infer_mitre(text: str) -> tuple[str, str, str, str]:
    lower = text.lower()
    for keywords, ta_id, te_id in KEYWORD_MITRE_HINTS:
        if any(k in lower for k in keywords):
            ta_name, norm_te, te_name = mitre.resolve(ta_id, te_id, None)
            return ta_id, ta_name, norm_te, te_name
    ta_name, norm_te, te_name = mitre.resolve("TA0002", "T1059", None)
    return "TA0002", ta_name, norm_te, te_name


def triage_alert(db: Session, org_id: uuid.UUID, alert: Alert) -> dict:
    related = db.query(Event).filter(
        Event.organization_id == org_id,
        or_(
            Event.src_ip == alert.entity,
            Event.username == alert.entity,
            Event.host == alert.entity,
            Event.dest_ip == alert.entity,
        ),
    ).order_by(Event.timestamp.desc()).limit(15).all()

    sev_base = {"critical": 86, "high": 72, "medium": 52, "low": 28}.get(alert.severity, 50)
    risk_score = min(99, sev_base + min(12, alert.event_count + len(related) // 2))
    verdict = (
        "Likely True Positive" if risk_score >= 70
        else "Needs Investigation" if risk_score >= 45
        else "Low Priority / Informational"
    )

    if alert.mitre_tactic_id and alert.mitre_technique_id:
        ta_id = alert.mitre_tactic_id
        ta_name = alert.mitre_tactic or mitre.TACTIC_NAMES.get(ta_id, ta_id)
        te_id = alert.mitre_technique_id
        te_name = alert.mitre_technique or te_id
    else:
        ta_id, ta_name, te_id, te_name = _infer_mitre(
            f"{alert.title} {alert.description} {alert.rule_id}"
        )

    mitre_suggestion = {
        "tactic_id": ta_id,
        "tactic": ta_name,
        "technique_id": te_id,
        "technique": te_name,
    }

    actions = list(PLAYBOOK_BY_TACTIC.get(ta_id, [
        f"Review raw events linked to entity {alert.entity}.",
        "Check if the activity matches an authorized admin or automated job.",
        "Escalate to a ticket if unauthorized behavior is confirmed.",
    ]))
    if len(related) > 0:
        actions.append(
            f"Correlate with the {len(related)} recent log events involving {alert.entity} (latest: {related[0].event_type})."
        )

    summary = (
        f"Alert '{alert.title}' ({alert.severity.upper()}) triggered on entity '{alert.entity}' "
        f"with {alert.event_count} event(s) under rule '{alert.rule_id}'. "
        f"Activity maps to MITRE ATT&CK {te_id} ({te_name} / {ta_name}) "
        f"and has {len(related)} recent correlated event(s) in telemetry."
    )

    engine = "local-soc"
    note = None
    if _llm_enabled():
        try:
            event_lines = [
                f"- {e.event_type} ({e.severity}) src={e.src_ip} user={e.username} host={e.host}: {e.message}"
                for e in related[:8]
            ]
            llm = _call_llm_json(
                "You are a Tier-3 SOC analyst. Respond ONLY with JSON containing keys: "
                "risk_score (int 1-100), verdict (str), summary (str), recommended_actions (list of 3-5 short strings).",
                f"Alert: {alert.title}\nSeverity: {alert.severity}\nEntity: {alert.entity}\n"
                f"Rule: {alert.rule_id}\nDescription: {alert.description}\n"
                f"MITRE: {ta_id} {ta_name} / {te_id} {te_name}\nRecent events:\n" + "\n".join(event_lines),
            )
            risk_score = max(1, min(100, int(llm.get("risk_score", risk_score))))
            verdict = str(llm.get("verdict") or verdict)[:100]
            summary = str(llm.get("summary") or summary)
            if isinstance(llm.get("recommended_actions"), list) and llm["recommended_actions"]:
                actions = [str(a) for a in llm["recommended_actions"][:6]]
            engine = "external-llm"
        except Exception as exc:
            note = f"External LLM unavailable ({type(exc).__name__}); used built-in SOC AI."

    return {
        "engine": engine,
        "alert_id": alert.id,
        "title": alert.title,
        "severity": alert.severity,
        "entity": alert.entity,
        "risk_score": risk_score,
        "verdict": verdict,
        "summary": summary,
        "mitre_suggestion": mitre_suggestion,
        "recommended_actions": actions,
        "related_events_count": len(related),
        "note": note,
    }


def summarize_ticket(db: Session, ticket: Ticket) -> dict:
    alerts = db.query(Alert).join(TicketAlert, TicketAlert.alert_id == Alert.id).filter(
        TicketAlert.ticket_id == ticket.id
    ).all()
    comments = db.query(TicketComment).filter(
        TicketComment.ticket_id == ticket.id
    ).order_by(TicketComment.created_at).all()

    now = as_aware(utcnow())
    due = as_aware(ticket.due_at)
    if ticket.status in ("resolved", "closed"):
        sla_status = "Completed"
    elif due < now:
        hours = round((now - due).total_seconds() / 3600.0, 1)
        sla_status = f"Overdue ({hours}h past SLA)"
    else:
        hours = round((due - now).total_seconds() / 3600.0, 1)
        sla_status = f"On track ({hours}h remaining)"

    entities = sorted({a.entity for a in alerts})
    techs = sorted({f"{a.mitre_technique_id} ({a.mitre_technique})" for a in alerts if a.mitre_technique_id})
    analyst_comments = [c for c in comments if c.kind == "comment"]

    summary = (
        f"Ticket {ticket.key} ('{ticket.title}') is currently '{ticket.status.replace('_', ' ')}' "
        f"with {ticket.severity.upper()} severity ({sla_status}). "
        f"It links {len(alerts)} alert(s)"
        + (f" involving {', '.join(entities[:4])}" if entities else "")
        + (f" across MITRE techniques {', '.join(techs[:3])}" if techs else "")
        + f", with {len(analyst_comments)} analyst comment(s)."
    )

    next_steps = []
    if sla_status.startswith("Overdue"):
        next_steps.append("Prioritize immediate triage — ticket has breached its SLA target.")
    if not ticket.assignee_id:
        next_steps.append("Assign an owner so investigation accountability is clear.")
    if alerts:
        next_steps.append(f"Validate containment on affected asset(s): {', '.join(entities[:3])}.")
    else:
        next_steps.append("Link relevant SIEM alerts or attach event evidence to this ticket.")
    if ticket.status not in ("resolved", "closed"):
        next_steps.append("Document root cause findings and close the ticket once remediated.")

    suggested_comment = (
        f"[AI Triage Summary]\n"
        f"- Status / SLA: {ticket.status} | {sla_status}\n"
        f"- Scope: {len(alerts)} linked alert(s)"
        + (f" ({', '.join(entities[:3])})" if entities else "")
        + "\n- Next step: " + (next_steps[0] if next_steps else "Continue investigation.")
    )

    engine = "local-soc"
    note = None
    if _llm_enabled():
        try:
            llm = _call_llm_json(
                "You are a SOC lead summarizing an incident ticket. Respond ONLY with JSON keys: "
                "summary (str), next_steps (list of 2-4 short strings), suggested_comment (str).",
                f"Ticket {ticket.key}: {ticket.title}\nSeverity: {ticket.severity}\nStatus: {ticket.status}\n"
                f"SLA: {sla_status}\nDescription: {ticket.description}\n"
                f"Linked alerts ({len(alerts)}): {', '.join(a.title for a in alerts[:5])}\n"
                f"Comments ({len(analyst_comments)}): {' | '.join(c.body[:120] for c in analyst_comments[-4:])}",
            )
            summary = str(llm.get("summary") or summary)
            if isinstance(llm.get("next_steps"), list) and llm["next_steps"]:
                next_steps = [str(s) for s in llm["next_steps"][:5]]
            suggested_comment = str(llm.get("suggested_comment") or suggested_comment)
            engine = "external-llm"
        except Exception as exc:
            note = f"External LLM unavailable ({type(exc).__name__}); used built-in SOC AI."

    return {
        "engine": engine,
        "ticket_id": ticket.id,
        "key": ticket.key,
        "title": ticket.title,
        "sla_status": sla_status,
        "summary": summary,
        "next_steps": next_steps,
        "suggested_comment": suggested_comment,
        "note": note,
    }


def _build_local_rule(prompt: str) -> tuple[str, dict]:
    lower = prompt.lower()
    ta_id, ta_name, te_id, te_name = _infer_mitre(prompt)

    nums = [int(n) for n in re.findall(r"\b(\d+)\b", lower)]
    threshold = next((n for n in nums if 2 <= n <= 10000), 5)
    window = 60
    sec_match = re.search(r"(\d+)\s*(?:s|sec|second|seconds)\b", lower)
    min_match = re.search(r"(\d+)\s*(?:m|min|minute|minutes)\b", lower)
    if sec_match:
        window = max(10, min(86400, int(sec_match.group(1))))
    elif min_match:
        window = max(10, min(86400, int(min_match.group(1)) * 60))

    severity = "critical" if any(w in lower for w in ("critical", "mimikatz", "sekurlsa", "ransom", "malware", "clear")) else (
        "high" if any(w in lower for w in ("high", "brute", "privilege", "sudo", "dump", "powershell", "exfil")) else "medium"
    )

    if any(w in lower for w in ("distinct", "different port", "port scan", "multiple host", "different host")):
        distinct_field = "host" if "host" in lower else "dest_ip" if "dest_ip" in lower else "dest_port"
        group_by = "username" if "user" in lower else "src_ip"
        rule = {
            "name": f"AI: Distinct {distinct_field} spike",
            "description": f"Generated from prompt: {prompt.strip()[:180]}",
            "rule_type": "distinct_count",
            "event_type": "connection_denied" if "port" in lower else None,
            "message_contains": None,
            "group_by": group_by,
            "distinct_field": distinct_field,
            "threshold": max(2, threshold),
            "window_seconds": window,
            "severity": severity,
            "critical_at": max(3, threshold * 2),
            "mitre_tactic_id": ta_id,
            "mitre_technique_id": te_id,
            "mitre_technique_name": None,
        }
        explanation = (
            f"Built a distinct_count rule alerting when a single {group_by} hits {rule['threshold']}+ "
            f"unique {distinct_field} values within {window}s, mapped to {te_id} ({te_name})."
        )
        return explanation, rule

    if any(w in lower for w in ("times", "within", "threshold", "burst", "repeated", "brute", "403", "failed")):
        event_type = "failed_login" if "login" in lower or "ssh" in lower or "brute" in lower else (
            "web_forbidden" if "403" in lower or "forbidden" in lower else "connection_denied"
        )
        group_by = "username" if "per user" in lower else "host" if "per host" in lower else "src_ip"
        rule = {
            "name": f"AI: {event_type.replace('_', ' ').title()} threshold",
            "description": f"Generated from prompt: {prompt.strip()[:180]}",
            "rule_type": "threshold",
            "event_type": event_type,
            "message_contains": None,
            "group_by": group_by,
            "distinct_field": None,
            "threshold": max(2, threshold),
            "window_seconds": window,
            "severity": severity,
            "critical_at": max(3, threshold * 2),
            "mitre_tactic_id": ta_id,
            "mitre_technique_id": te_id,
            "mitre_technique_name": None,
        }
        explanation = (
            f"Built a threshold rule alerting after {rule['threshold']}+ '{event_type}' events "
            f"per {group_by} in {window}s, mapped to {te_id} ({te_name})."
        )
        return explanation, rule

    # Default to a match rule with smart event_type / message_contains
    keyword = None
    for candidate in ("sekurlsa", "mimikatz", "powershell", "encodedcommand", "wevtutil", "schtasks", "nmap", "sudo"):
        if candidate in lower:
            keyword = candidate
            break
    event_type = (
        "process_created" if keyword in ("sekurlsa", "mimikatz", "powershell", "encodedcommand", "wevtutil", "schtasks")
        else "malware_detected" if "malware" in lower or "ransom" in lower
        else "privilege_escalation" if "privilege" in lower or "sudo" in lower
        else "event_log_cleared" if "log clear" in lower
        else None
    )
    if not event_type and not keyword:
        keyword = next((w for w in re.findall(r"[a-z0-9_-]{4,}", lower) if w not in ("detect", "alert", "when", "rule", "create")), "suspicious")

    rule = {
        "name": f"AI: {prompt.strip()[:60]}",
        "description": f"Generated from prompt: {prompt.strip()[:180]}",
        "rule_type": "match",
        "event_type": event_type,
        "message_contains": keyword,
        "group_by": "src_ip",
        "distinct_field": None,
        "threshold": 1,
        "window_seconds": 60,
        "severity": severity,
        "critical_at": None,
        "mitre_tactic_id": ta_id,
        "mitre_technique_id": te_id,
        "mitre_technique_name": None,
    }
    explanation = (
        f"Built a match rule checking event_type={event_type or 'any'} and message_contains='{keyword or 'any'}', "
        f"mapped to {te_id} ({te_name} / {ta_name})."
    )
    return explanation, rule


def suggest_rule(prompt: str) -> dict:
    explanation, rule = _build_local_rule(prompt)
    engine = "local-soc"
    note = None

    if _llm_enabled():
        try:
            llm = _call_llm_json(
                "You are a SIEM detection engineer. Convert the user's request into a valid declarative detection rule. "
                "Respond ONLY with JSON having keys: explanation (str), rule (object with name, description, "
                "rule_type in ['match','threshold','distinct_count'], event_type (str|null), message_contains (str|null), "
                "group_by in ['src_ip','username','host'], distinct_field in ['dest_port','dest_ip','username','host',null], "
                "threshold (int >=1, >=2 for threshold/distinct_count), window_seconds (10-86400), "
                "severity in ['low','medium','high','critical'], critical_at (int|null), "
                "mitre_tactic_id (e.g. 'TA0006'), mitre_technique_id (e.g. 'T1110'), mitre_technique_name (str|null)).",
                prompt,
            )
            candidate = llm["rule"]
            _check_shape(
                candidate["rule_type"],
                candidate.get("event_type"),
                candidate.get("message_contains"),
                candidate.get("distinct_field"),
                int(candidate.get("threshold", 1)),
                candidate.get("critical_at"),
            )
            mitre.resolve(
                candidate["mitre_tactic_id"],
                candidate["mitre_technique_id"],
                candidate.get("mitre_technique_name"),
            )
            rule = {
                "name": str(candidate["name"])[:255],
                "description": str(candidate.get("description", ""))[:2000],
                "rule_type": candidate["rule_type"],
                "event_type": candidate.get("event_type"),
                "message_contains": candidate.get("message_contains"),
                "group_by": candidate.get("group_by", "src_ip"),
                "distinct_field": candidate.get("distinct_field") if candidate["rule_type"] == "distinct_count" else None,
                "threshold": int(candidate.get("threshold", 1)) if candidate["rule_type"] != "match" else 1,
                "window_seconds": max(10, min(86400, int(candidate.get("window_seconds", 60)))),
                "severity": candidate.get("severity", "medium"),
                "critical_at": candidate.get("critical_at") if candidate["rule_type"] != "match" else None,
                "mitre_tactic_id": candidate["mitre_tactic_id"].strip().upper(),
                "mitre_technique_id": candidate["mitre_technique_id"].strip().upper(),
                "mitre_technique_name": candidate.get("mitre_technique_name"),
            }
            explanation = str(llm.get("explanation") or explanation)
            engine = "external-llm"
        except Exception as exc:
            note = f"External LLM unavailable or returned invalid rule ({type(exc).__name__}); used built-in rule builder."

    return {
        "engine": engine,
        "explanation": explanation,
        "rule": rule,
        "note": note,
    }


def chat(db: Session, org_id: uuid.UUID, message: str) -> dict:
    now = utcnow()
    since_24h = now - timedelta(hours=24)

    open_alerts = db.query(Alert).filter(
        Alert.organization_id == org_id,
        Alert.status.in_(ACTIVE_STATUSES),
    ).order_by(Alert.created_at.desc()).all()
    critical_alerts = [a for a in open_alerts if a.severity == "critical"]

    open_tickets = db.query(Ticket).filter(
        Ticket.organization_id == org_id,
        Ticket.status.in_(("open", "in_progress", "pending")),
    ).all()
    overdue_tickets = [t for t in open_tickets if as_aware(t.due_at) < as_aware(now)]

    covered_tactics = {
        ta for (ta,) in db.query(DetectionRule.mitre_tactic_id).filter(
            DetectionRule.organization_id == org_id,
            DetectionRule.enabled.is_(True),
        ).distinct().all()
    }
    gap_tactics = [name for tid, name in mitre.TACTICS if tid not in covered_tactics]

    events_24h = db.query(func.count(Event.id)).filter(
        Event.organization_id == org_id,
        Event.timestamp >= since_24h,
    ).scalar() or 0
    audit_failures_24h = db.query(func.count(AuditLog.id)).filter(
        AuditLog.organization_id == org_id,
        AuditLog.status == "failure",
        AuditLog.created_at >= since_24h,
    ).scalar() or 0

    highlights = [
        f"Active alerts: {len(open_alerts)} ({len(critical_alerts)} critical)",
        f"Open tickets: {len(open_tickets)} ({len(overdue_tickets)} overdue)",
        f"MITRE tactics covered: {len(covered_tactics)} / {len(mitre.TACTICS)}",
        f"24h telemetry: {events_24h} events | {audit_failures_24h} audit failures",
    ]
    links = [
        {"label": "Open Alerts", "to": "/alerts"},
        {"label": "Tickets", "to": "/tickets"},
        {"label": "MITRE ATT&CK Matrix", "to": "/mitre"},
    ]

    lower = message.lower()
    if any(w in lower for w in ("mitre", "tactic", "technique", "gap", "coverage")):
        reply = (
            f"You currently have enabled detection rules across {len(covered_tactics)} of {len(mitre.TACTICS)} "
            f"MITRE ATT&CK tactics. Tactic gaps with 0 enabled rules: "
            + (", ".join(gap_tactics[:8]) + ("…" if len(gap_tactics) > 8 else "") if gap_tactics else "None — all tactics covered!")
            + "."
        )
        links = [{"label": "MITRE ATT&CK Matrix", "to": "/mitre"}, {"label": "Detection Rules", "to": "/rules"}]
    elif any(w in lower for w in ("ticket", "sla", "overdue", "case")):
        reply = (
            f"There are {len(open_tickets)} active ticket(s), with {len(overdue_tickets)} overdue SLA."
            + (
                f" Priority overdue tickets: {', '.join(f'{t.key} ({t.title})' for t in overdue_tickets[:3])}."
                if overdue_tickets
                else " No tickets are currently past SLA."
            )
        )
        links = [{"label": "View Overdue Tickets", "to": "/tickets?overdue=1"}, {"label": "All Tickets", "to": "/tickets"}]
    elif any(w in lower for w in ("audit", "login", "failed", "user")):
        reply = (
            f"In the last 24 hours there were {audit_failures_24h} failed audit action(s)/login attempt(s) "
            f"and {events_24h} ingested security events."
        )
        links = [{"label": "Users & Audit Logs", "to": "/users"}, {"label": "Events", "to": "/events"}]
    elif any(w in lower for w in ("alert", "critical", "threat", "attack")):
        top_titles = ", ".join(f"{a.title} ({a.entity})" for a in open_alerts[:3])
        reply = (
            f"You have {len(open_alerts)} active alert(s) ({len(critical_alerts)} critical). "
            + (f"Most recent: {top_titles}." if top_titles else "No active alerts right now.")
        )
        links = [{"label": "Alerts", "to": "/alerts"}, {"label": "Create Alert", "to": "/alerts/new"}]
    else:
        reply = (
            f"SOC Posture Summary: {len(open_alerts)} active alert(s) ({len(critical_alerts)} critical), "
            f"{len(open_tickets)} open ticket(s) ({len(overdue_tickets)} overdue), "
            f"{len(covered_tactics)}/14 MITRE tactics covered, and {events_24h} events in the last 24h."
        )

    engine = "local-soc"
    note = None
    if _llm_enabled():
        try:
            ctx = (
                f"Active alerts ({len(open_alerts)}, critical={len(critical_alerts)}): "
                + "; ".join(f"{a.title} [{a.severity}] on {a.entity}" for a in open_alerts[:6])
                + f"\nOpen tickets ({len(open_tickets)}, overdue={len(overdue_tickets)}): "
                + "; ".join(f"{t.key} {t.title} [{t.severity}]" for t in open_tickets[:5])
                + f"\nMITRE covered tactics: {len(covered_tactics)}/14. Gaps: {', '.join(gap_tactics)}\n"
                + f"Events 24h: {events_24h}, Audit failures 24h: {audit_failures_24h}"
            )
            llm = _call_llm_json(
                "You are SOC Central's AI Security Copilot. Answer concisely using ONLY the live workspace context. "
                "Respond ONLY with JSON having keys: reply (str), highlights (list of 2-4 short strings).",
                f"Context:\n{ctx}\n\nUser question: {message}",
            )
            reply = str(llm.get("reply") or reply)
            if isinstance(llm.get("highlights"), list) and llm["highlights"]:
                highlights = [str(h) for h in llm["highlights"][:5]]
            engine = "external-llm"
        except Exception as exc:
            note = f"External LLM unavailable ({type(exc).__name__}); used built-in SOC AI."

    return {
        "engine": engine,
        "reply": reply,
        "highlights": highlights,
        "suggested_links": links,
        "note": note,
    }
