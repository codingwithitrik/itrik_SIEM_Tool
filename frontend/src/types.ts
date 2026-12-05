export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "open" | "investigating" | "resolved" | "false_positive";

export interface User {
  id: string;
  full_name: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at?: string | null;
}

export interface AuditLogItem {
  id: string;
  actor_id: string | null;
  actor_email: string;
  actor_name: string;
  actor_role: string;
  action: string;
  category: string;
  status: string;
  target_type: string | null;
  target_id: string | null;
  details: string;
  ip_address: string | null;
  created_at: string;
}

export interface AuditStats {
  totals: {
    total_logs: number;
    logs_24h: number;
    failures_24h: number;
    total_users: number;
    active_users: number;
  };
  by_category: { category: string; count: number }[];
  by_role: { role: string; count: number }[];
  top_actions: { action: string; count: number }[];
  users_by_role: { role: string; count: number }[];
  daily_trend: { date: string; label: string; success: number; failure: number }[];
}

export interface AiStatus {
  mode: string;
  model: string;
  base_url: string;
}

export interface AiTriageResult {
  engine: string;
  alert_id: string;
  title: string;
  severity: Severity;
  entity: string;
  risk_score: number;
  verdict: string;
  summary: string;
  mitre_suggestion: {
    tactic_id: string;
    tactic: string;
    technique_id: string;
    technique: string;
  } | null;
  recommended_actions: string[];
  related_events_count: number;
  note?: string | null;
}

export interface AiTicketSummaryResult {
  engine: string;
  ticket_id: string;
  key: string;
  title: string;
  sla_status: string;
  summary: string;
  next_steps: string[];
  suggested_comment: string;
  note?: string | null;
}

export interface AiRuleSuggestion {
  engine: string;
  explanation: string;
  rule: RuleInput;
  note?: string | null;
}

export interface AiChatResult {
  engine: string;
  reply: string;
  highlights: string[];
  suggested_links: { label: string; to: string }[];
  note?: string | null;
}

export interface EventItem {
  id: string;
  timestamp: string;
  source: string;
  event_type: string;
  severity: Severity;
  src_ip: string | null;
  dest_ip: string | null;
  dest_port: number | null;
  username: string | null;
  host: string | null;
  message: string;
}

export interface AlertItem {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  entity: string;
  event_count: number;
  mitre_tactic_id: string | null;
  mitre_tactic: string | null;
  mitre_technique_id: string | null;
  mitre_technique: string | null;
  created_at: string;
  updated_at: string;
}

export interface AlertCreateInput {
  title: string;
  description?: string;
  severity: Severity;
  status?: AlertStatus;
  entity: string;
  event_count?: number;
  rule_id?: string;
  mitre_tactic_id?: string | null;
  mitre_technique_id?: string | null;
  mitre_technique_name?: string | null;
}

export interface Page<T> {
  items: T[];
  total: number;
}

export interface Overview {
  totals: {
    total_events: number;
    events_24h: number;
    open_alerts: number;
    critical_open_alerts: number;
    open_tickets: number;
    overdue_tickets: number;
  };
  alerts_by_severity: { severity: Severity; count: number }[];
  events_over_time: { hour: string; count: number }[];
  top_sources: { src_ip: string; count: number }[];
}

export interface IngestResult {
  accepted: number;
  alerts_created: number;
}

export type RuleType = "match" | "threshold" | "distinct_count";
export type GroupBy = "src_ip" | "username" | "host";
export type DistinctField = "dest_port" | "dest_ip" | "username" | "host";

export interface Rule {
  id: string;
  rule_key: string;
  name: string;
  description: string;
  rule_type: RuleType;
  event_type: string | null;
  message_contains: string | null;
  group_by: GroupBy;
  distinct_field: DistinctField | null;
  threshold: number;
  window_seconds: number;
  severity: Severity;
  critical_at: number | null;
  enabled: boolean;
  builtin: boolean;
  mitre_tactic_id: string;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique: string;
  created_at: string;
  updated_at: string;
}

export interface RuleInput {
  name: string;
  description: string;
  rule_type: RuleType;
  event_type: string | null;
  message_contains: string | null;
  group_by: GroupBy;
  distinct_field: DistinctField | null;
  threshold: number;
  window_seconds: number;
  severity: Severity;
  critical_at: number | null;
  enabled: boolean;
  mitre_tactic_id: string;
  mitre_technique_id: string;
  mitre_technique_name: string | null;
}

export interface MitreCatalog {
  tactics: { id: string; name: string }[];
  techniques: { id: string; name: string; tactics: string[] }[];
}

export interface MitreOverview {
  tactics: { tactic_id: string; tactic: string; rules: number; alerts: number }[];
  top_techniques: { technique_id: string; technique: string; tactic_id: string; alerts: number }[];
}

export interface MitreMatrixTechnique {
  technique_id: string;
  technique: string;
  rules: number;
  alerts: number;
  custom: boolean;
}

export interface MitreMatrixTactic {
  tactic_id: string;
  tactic: string;
  rules: number;
  alerts: number;
  techniques: MitreMatrixTechnique[];
}

export interface MitreMatrix {
  tactics: MitreMatrixTactic[];
}

export type TicketStatus = "open" | "in_progress" | "pending" | "resolved" | "closed";

export interface Ticket {
  id: string;
  key: string;
  number: number;
  title: string;
  description: string;
  severity: Severity;
  status: TicketStatus;
  assignee_id: string | null;
  assignee_name: string | null;
  created_by_name: string | null;
  created_at: string;
  updated_at: string;
  due_at: string;
  resolved_at: string | null;
  overdue: boolean;
  alert_count: number;
}

export interface TicketComment {
  id: string;
  kind: "comment" | "system";
  body: string;
  author_name: string | null;
  created_at: string;
}

export interface TicketDetail extends Ticket {
  alerts: AlertItem[];
  comments: TicketComment[];
}

export interface Assignee {
  id: string;
  full_name: string;
  role: string;
}

export interface TicketStats {
  totals: {
    total: number;
    open: number;
    in_progress: number;
    pending: number;
    resolved: number;
    closed: number;
    active: number;
    overdue: number;
    avg_resolution_hours: number | null;
  };
  by_status: { status: TicketStatus; label: string; count: number }[];
  by_severity: { severity: Severity; count: number }[];
  sla_health: { name: string; count: number }[];
  by_assignee: { name: string; open: number; closed: number; total: number }[];
  daily_trend: { date: string; label: string; created: number; closed: number }[];
}
