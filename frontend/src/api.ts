import type {
  AiChatResult,
  AiRuleSuggestion,
  AiStatus,
  AiTicketSummaryResult,
  AiTriageResult,
  AlertCreateInput,
  AlertItem,
  Assignee,
  AlertStatus,
  AuditLogItem,
  AuditStats,
  EventItem,
  IngestResult,
  MitreCatalog,
  MitreMatrix,
  MitreOverview,
  Overview,
  Page,
  Rule,
  RuleInput,
  Severity,
  TicketComment,
  TicketDetail,
  Ticket,
  TicketStats,
  TicketStatus,
  User,
} from "./types";

const BASE = "/api/v1";
const TOKEN_KEY = "soc_token";

let token: string | null = sessionStorage.getItem(TOKEN_KEY);
let unauthorizedHandler: (() => void) | null = null;

export function setToken(value: string | null): void {
  token = value;
  if (value) sessionStorage.setItem(TOKEN_KEY, value);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export function hasToken(): boolean {
  return token !== null;
}

export function onUnauthorized(handler: () => void): void {
  unauthorizedHandler = handler;
}

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body) headers.set("Content-Type", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);

  let response: Response;
  try {
    response = await fetch(BASE + path, { ...options, headers });
  } catch {
    throw new ApiError(0, "Cannot reach the server. Is the backend running?");
  }

  if (response.status === 401 && token) {
    setToken(null);
    if (unauthorizedHandler) unauthorizedHandler();
  }

  if (!response.ok) {
    let detail = response.statusText || "Request failed";
    try {
      const body = await response.json();
      if (typeof body.detail === "string") detail = body.detail;
      else if (Array.isArray(body.detail)) {
        const first = body.detail[0];
        const msg = typeof first?.msg === "string" ? first.msg.replace(/^Value error, /, "") : "";
        detail = msg || "Some fields are invalid.";
      }
    } catch {
      /* keep default message */
    }
    throw new ApiError(response.status, detail);
  }

  if (response.status === 204) return undefined as T;

  return (await response.json()) as T;
}

export async function login(email: string, password: string): Promise<void> {
  const result = await request<{ access_token: string }>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  setToken(result.access_token);
}

export const getMe = () => request<User>("/auth/me");

export const getOverview = () => request<Overview>("/stats/overview");

export const getAlerts = (
  status?: AlertStatus,
  mitre?: { tacticId?: string; techniqueId?: string },
) => {
  const query = new URLSearchParams();
  if (status) query.set("status", status);
  if (mitre?.tacticId) query.set("mitre_tactic_id", mitre.tacticId);
  if (mitre?.techniqueId) query.set("mitre_technique_id", mitre.techniqueId);
  const qs = query.toString();
  return request<Page<AlertItem>>(`/alerts${qs ? `?${qs}` : ""}`);
};

export const createAlert = (body: AlertCreateInput) =>
  request<AlertItem>("/alerts", {
    method: "POST",
    body: JSON.stringify(body),
  });

export const updateAlert = (
  id: string,
  body:
    | AlertStatus
    | {
        status?: AlertStatus;
        mitre_tactic_id?: string | null;
        mitre_technique_id?: string | null;
        mitre_technique_name?: string | null;
      },
) =>
  request<AlertItem>(`/alerts/${id}`, {
    method: "PATCH",
    body: JSON.stringify(typeof body === "string" ? { status: body } : body),
  });

export function getEvents(params: {
  severity?: Severity | "";
  search?: string;
  limit: number;
  offset: number;
}) {
  const query = new URLSearchParams();
  if (params.severity) query.set("severity", params.severity);
  if (params.search) query.set("search", params.search);
  query.set("limit", String(params.limit));
  query.set("offset", String(params.offset));
  return request<Page<EventItem>>(`/events?${query.toString()}`);
}

export const simulateEvents = () =>
  request<IngestResult>("/events/simulate", { method: "POST" });

export const getMitreOverview = () => request<MitreOverview>("/stats/mitre");

export const getMitreMatrix = () => request<MitreMatrix>("/stats/mitre/matrix");

export const getMitreCatalog = () => request<MitreCatalog>("/rules/mitre");

export const getRules = () => request<{ items: Rule[]; total: number }>("/rules");

export const createRule = (body: RuleInput) =>
  request<Rule>("/rules", { method: "POST", body: JSON.stringify(body) });

export const updateRule = (id: string, body: Partial<RuleInput>) =>
  request<Rule>(`/rules/${id}`, { method: "PATCH", body: JSON.stringify(body) });

export const deleteRule = (id: string) =>
  request<void>(`/rules/${id}`, { method: "DELETE" });

export interface TicketQuery {
  status?: TicketStatus | "";
  openOnly?: boolean;
  mine?: boolean;
  overdue?: boolean;
  severity?: Severity | "";
  search?: string;
}

export function getTickets(params: TicketQuery = {}) {
  const query = new URLSearchParams();
  if (params.status) query.set("status", params.status);
  if (params.openOnly) query.set("open_only", "true");
  if (params.mine) query.set("mine", "true");
  if (params.overdue) query.set("overdue", "true");
  if (params.severity) query.set("severity", params.severity);
  if (params.search) query.set("search", params.search);
  return request<Page<Ticket>>(`/tickets?${query.toString()}`);
}

export const getTicket = (id: string) => request<TicketDetail>(`/tickets/${id}`);

export const getTicketStats = () => request<TicketStats>("/tickets/stats");

export const getAssignees = () => request<Assignee[]>("/tickets/assignees");

export const createTicket = (body: {
  title?: string;
  description?: string;
  severity?: Severity;
  assignee_id?: string | null;
  alert_ids?: string[];
}) => request<TicketDetail>("/tickets", { method: "POST", body: JSON.stringify(body) });

export const updateTicket = (
  id: string,
  body: Partial<{
    title: string;
    description: string;
    severity: Severity;
    status: TicketStatus;
    assignee_id: string | null;
  }>,
) => request<TicketDetail>(`/tickets/${id}`, { method: "PATCH", body: JSON.stringify(body) });

export const addTicketComment = (id: string, body: string) =>
  request<TicketComment>(`/tickets/${id}/comments`, {
    method: "POST",
    body: JSON.stringify({ body }),
  });

export const linkTicketAlert = (id: string, alertId: string) =>
  request<TicketDetail>(`/tickets/${id}/alerts`, {
    method: "POST",
    body: JSON.stringify({ alert_id: alertId }),
  });

export const unlinkTicketAlert = (id: string, alertId: string) =>
  request<TicketDetail>(`/tickets/${id}/alerts/${alertId}`, { method: "DELETE" });

export const getUsers = () => request<Page<User>>("/users");

export const createUser = (body: {
  full_name: string;
  email: string;
  password: string;
  role: string;
}) =>
  request<User>("/users", {
    method: "POST",
    body: JSON.stringify(body),
  });

export const updateUser = (
  id: string,
  body: Partial<{ full_name: string; role: string; is_active: boolean }>,
) =>
  request<User>(`/users/${id}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });

export function getAuditLogs(params: {
  category?: string;
  actor_role?: string;
  status?: string;
  search?: string;
  limit: number;
  offset: number;
}) {
  const query = new URLSearchParams();
  if (params.category) query.set("category", params.category);
  if (params.actor_role) query.set("actor_role", params.actor_role);
  if (params.status) query.set("status", params.status);
  if (params.search) query.set("search", params.search);
  query.set("limit", String(params.limit));
  query.set("offset", String(params.offset));
  return request<Page<AuditLogItem>>(`/audit?${query.toString()}`);
}

export const getAuditStats = () => request<AuditStats>("/audit/stats");

export const getAiStatus = () => request<AiStatus>("/ai/status");

export const aiTriageAlert = (alertId: string) =>
  request<AiTriageResult>("/ai/triage-alert", {
    method: "POST",
    body: JSON.stringify({ alert_id: alertId }),
  });

export const aiSummarizeTicket = (ticketId: string) =>
  request<AiTicketSummaryResult>("/ai/summarize-ticket", {
    method: "POST",
    body: JSON.stringify({ ticket_id: ticketId }),
  });

export const aiSuggestRule = (prompt: string) =>
  request<AiRuleSuggestion>("/ai/suggest-rule", {
    method: "POST",
    body: JSON.stringify({ prompt }),
  });

export const aiChat = (message: string) =>
  request<AiChatResult>("/ai/chat", {
    method: "POST",
    body: JSON.stringify({ message }),
  });
