"""Rules every installation starts with. They are copied into the
detection_rules table on startup. Admin edits to them are never overwritten,
and a rule an admin deleted-by-disabling stays disabled."""

BUILTIN_RULES: list[dict] = [
    dict(
        rule_key="brute_force", name="Possible brute-force login attack",
        description="5+ failed logins from one IP within 2 minutes.",
        rule_type="threshold", event_type="failed_login", group_by="src_ip",
        threshold=5, window_seconds=120, severity="high", critical_at=20,
        tactic="TA0006", technique="T1110",
    ),
    dict(
        rule_key="port_scan", name="Possible port scan",
        description="One IP touched 10+ different destination ports within 1 minute.",
        rule_type="distinct_count", event_type=None, group_by="src_ip",
        distinct_field="dest_port", threshold=10, window_seconds=60, severity="medium",
        tactic="TA0007", technique="T1046",
    ),
    dict(
        rule_key="priv_escalation", name="Privilege escalation detected",
        description="Any privilege_escalation event.",
        rule_type="match", event_type="privilege_escalation", severity="high",
        tactic="TA0004", technique="T1548",
    ),
    dict(
        rule_key="malware_detected", name="Malware detected",
        description="Any malware_detected event (EDR / antivirus verdict).",
        rule_type="match", event_type="malware_detected", severity="critical",
        tactic="TA0002", technique="T1204.002",
    ),
    dict(
        rule_key="audit_policy_changed", name="Windows audit policy changed",
        description="Windows audit policy was modified (event 4719). Attackers weaken auditing to hide activity.",
        rule_type="match", event_type="audit_policy_changed", severity="high",
        tactic="TA0005", technique="T1562.002",
    ),
    dict(
        rule_key="scheduled_task_created", name="Scheduled task created",
        description="A scheduled task was created (event 4698). Common persistence method.",
        rule_type="match", event_type="scheduled_task_created", severity="medium",
        tactic="TA0003", technique="T1053.005",
    ),
    dict(
        rule_key="event_log_cleared", name="Windows event log cleared",
        description="The Security or System event log was cleared (event 1102 / 104).",
        rule_type="match", event_type="event_log_cleared", severity="critical",
        tactic="TA0005", technique="T1070.001",
    ),
    dict(
        rule_key="account_created", name="New user account created",
        description="A local or domain account was created (event 4720).",
        rule_type="match", event_type="account_created", severity="medium",
        tactic="TA0003", technique="T1136",
    ),
]
