import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  ApiError,
  createTicket,
  getAlerts,
  getAssignees,
  getTickets,
  getTicketStats,
  updateTicket,
} from "../api";
import { useAuth } from "../auth";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";
import { dueLabel, formatDateTime, statusLabel } from "../format";
import type { AlertItem, Assignee, Severity, Ticket, TicketStats, TicketStatus } from "../types";

const STATUSES: TicketStatus[] = ["open", "in_progress", "pending", "resolved", "closed"];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

const STATUS_COLORS: Record<TicketStatus, string> = {
  open: "#6fb3ff",
  in_progress: "#f0b64a",
  pending: "#ff9a45",
  resolved: "#5fd08a",
  closed: "#7f8da8",
};

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "#ff5c6c",
  high: "#ff9a45",
  medium: "#6fb3ff",
  low: "#7f8da8",
};

const TOOLTIP_STYLE = {
  background: "#141d33",
  border: "1px solid #222d47",
  borderRadius: 6,
  color: "#e3e9f5",
};

export default function Tickets() {
  const { user } = useAuth();
  const [params] = useSearchParams();

  const canWrite = Boolean(user);

  const [view, setView] = useState<"open" | "mine" | "overdue" | "all">(
    params.get("overdue") ? "overdue" : "all",
  );
  const [status, setStatus] = useState<TicketStatus | "">("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [search, setSearch] = useState("");
  const [showGraphs, setShowGraphs] = useState(true);

  const [tickets, setTickets] = useState<Ticket[]>([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState<TicketStats | null>(null);
  const [assignees, setAssignees] = useState<Assignee[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Create ticket state
  const [showForm, setShowForm] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [newSeverity, setNewSeverity] = useState<Severity>("medium");
  const [assignee, setAssignee] = useState("");
  const [availableAlerts, setAvailableAlerts] = useState<AlertItem[]>([]);
  const [selectedAlerts, setSelectedAlerts] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);

  // Inline edit ticket state
  const [editingTicket, setEditingTicket] = useState<Ticket | null>(null);
  const [editTitle, setEditTitle] = useState("");
  const [editDescription, setEditDescription] = useState("");
  const [editSeverity, setEditSeverity] = useState<Severity>("medium");
  const [editStatus, setEditStatus] = useState<TicketStatus>("open");
  const [editAssignee, setEditAssignee] = useState("");
  const [savingEdit, setSavingEdit] = useState(false);

  const load = useCallback(async () => {
    try {
      const [page, ticketStats] = await Promise.all([
        getTickets({
          status,
          openOnly: view === "open" && status === "",
          mine: view === "mine",
          overdue: view === "overdue",
          severity,
          search: search.trim(),
        }),
        getTicketStats(),
      ]);
      setTickets(page.items);
      setTotal(page.total);
      setStats(ticketStats);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load tickets.");
    } finally {
      setLoading(false);
    }
  }, [view, status, severity, search]);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 150);
    return () => window.clearTimeout(timer);
  }, [load]);

  const ensureAssignees = useCallback(async () => {
    if (assignees.length > 0) return;
    try {
      setAssignees(await getAssignees());
    } catch {
      /* form still works without assignee list */
    }
  }, [assignees.length]);

  async function openForm() {
    setEditingTicket(null);
    setShowForm(true);
    setNotice(null);
    void ensureAssignees();
    try {
      const alertsPage = await getAlerts();
      setAvailableAlerts(alertsPage.items.slice(0, 20));
    } catch {
      setAvailableAlerts([]);
    }
  }

  function toggleAlertChoice(id: string) {
    setSelectedAlerts((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const ticket = await createTicket({
        title: title.trim(),
        description: description.trim(),
        severity: newSeverity,
        assignee_id: assignee || null,
        alert_ids: selectedAlerts,
      });
      setTitle("");
      setDescription("");
      setNewSeverity("medium");
      setAssignee("");
      setSelectedAlerts([]);
      setShowForm(false);
      setNotice(`Ticket ${ticket.key} created.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create the ticket.");
    } finally {
      setSaving(false);
    }
  }

  function startEdit(ticket: Ticket) {
    setShowForm(false);
    setEditingTicket(ticket);
    setEditTitle(ticket.title);
    setEditDescription(ticket.description);
    setEditSeverity(ticket.severity);
    setEditStatus(ticket.status);
    setEditAssignee(ticket.assignee_id ?? "");
    setNotice(null);
    void ensureAssignees();
  }

  async function handleSaveEdit(e: FormEvent) {
    e.preventDefault();
    if (!editingTicket) return;
    setSavingEdit(true);
    setError(null);
    try {
      const updated = await updateTicket(editingTicket.id, {
        title: editTitle.trim(),
        description: editDescription.trim(),
        severity: editSeverity,
        status: editStatus,
        assignee_id: editAssignee || null,
      });
      setNotice(`Ticket ${updated.key} updated.`);
      setEditingTicket(null);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update the ticket.");
    } finally {
      setSavingEdit(false);
    }
  }

  async function toggleClose(ticket: Ticket) {
    const isFinished = ticket.status === "resolved" || ticket.status === "closed";
    const nextStatus: TicketStatus = isFinished ? "open" : "closed";
    try {
      await updateTicket(ticket.id, { status: nextStatus });
      setNotice(`Ticket ${ticket.key} ${nextStatus === "closed" ? "closed" : "reopened"}.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not change ticket status.");
    }
  }

  const totals = stats?.totals;
  const statusPieData = (stats?.by_status ?? []).filter((d) => d.count > 0);
  const severityBarData = stats?.by_severity ?? [];
  const dailyTrendData = stats?.daily_trend ?? [];
  const assigneeBarData = stats?.by_assignee ?? [];

  return (
    <>
      <header className="page-head">
        <h1>Tickets</h1>
        <div className="inline-field">
          <button className="btn ghost" onClick={() => setShowGraphs((v) => !v)}>
            {showGraphs ? "Hide graphs" : "Show graphs"}
          </button>
          {canWrite && !showForm && (
            <button className="btn primary" onClick={() => void openForm()}>New ticket</button>
          )}
        </div>
      </header>

      {error && <div className="error" role="alert">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {totals && (
        <section className="ticket-kpis">
          <div className="panel mitre-stat">
            <div className="muted small">Total tickets</div>
            <div className="mitre-stat-val">{totals.total}</div>
          </div>
          <div className="panel mitre-stat">
            <div className="muted small">Active (Open / In progress)</div>
            <div className="mitre-stat-val">{totals.active}</div>
          </div>
          <div className="panel mitre-stat">
            <div className="muted small">Resolved / Closed</div>
            <div className="mitre-stat-val covered-text">{totals.resolved + totals.closed}</div>
          </div>
          <div className="panel mitre-stat">
            <div className="muted small">Overdue SLA</div>
            <div className={`mitre-stat-val${totals.overdue > 0 ? " gap-text" : ""}`}>
              {totals.overdue}
            </div>
          </div>
          <div className="panel mitre-stat">
            <div className="muted small">Avg resolution</div>
            <div className="mitre-stat-val">
              {totals.avg_resolution_hours !== null ? `${totals.avg_resolution_hours}h` : "-"}
            </div>
          </div>
        </section>
      )}

      {showGraphs && stats && (
        <section className="ticket-charts">
          <div className="panel">
            <div className="chart-head">
              <h2>Tickets by status (Pie chart)</h2>
              <span className="muted small">{stats.totals.total} total</span>
            </div>
            {statusPieData.length === 0 ? (
              <p className="empty">No tickets to chart yet.</p>
            ) : (
              <div className="chart">
                <ResponsiveContainer width="100%" height={240}>
                  <PieChart>
                    <Pie
                      data={statusPieData}
                      dataKey="count"
                      nameKey="label"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={82}
                      paddingAngle={2}
                    >
                      {statusPieData.map((entry) => (
                        <Cell key={entry.status} fill={STATUS_COLORS[entry.status]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend wrapperStyle={{ fontSize: 12, color: "#e3e9f5" }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          <div className="panel">
            <div className="chart-head">
              <h2>Tickets by severity (Bar graph)</h2>
              <span className="muted small">All tickets</span>
            </div>
            {stats.totals.total === 0 ? (
              <p className="empty">No tickets to chart yet.</p>
            ) : (
              <div className="chart">
                <ResponsiveContainer width="100%" height={240}>
                  <BarChart data={severityBarData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                    <CartesianGrid stroke="#222d47" vertical={false} />
                    <XAxis dataKey="severity" stroke="#8896b3" tickLine={false} fontSize={12} />
                    <YAxis stroke="#8896b3" tickLine={false} axisLine={false} allowDecimals={false} fontSize={12} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="count" name="Tickets" radius={[4, 4, 0, 0]}>
                      {severityBarData.map((entry) => (
                        <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          <div className="panel">
            <div className="chart-head">
              <h2>14-day ticket activity (Created vs Closed)</h2>
              <span className="muted small">Daily volume</span>
            </div>
            <div className="chart">
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={dailyTrendData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                  <CartesianGrid stroke="#222d47" vertical={false} />
                  <XAxis dataKey="label" stroke="#8896b3" tickLine={false} interval={1} fontSize={11} />
                  <YAxis stroke="#8896b3" tickLine={false} axisLine={false} allowDecimals={false} fontSize={12} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="created" name="Created" fill="#f0b64a" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="closed" name="Closed / Resolved" fill="#5fd08a" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="panel">
            <div className="chart-head">
              <h2>Workload by assignee &amp; SLA health</h2>
              <div className="sla-pills small">
                {stats.sla_health.map((s) => (
                  <span
                    key={s.name}
                    className={
                      s.name === "Overdue" && s.count > 0
                        ? "overdue-text"
                        : s.name === "Completed"
                          ? "covered-text"
                          : "muted"
                    }
                  >
                    {s.name}: {s.count}
                  </span>
                ))}
              </div>
            </div>
            {assigneeBarData.length === 0 ? (
              <p className="empty">No tickets assigned yet.</p>
            ) : (
              <div className="chart">
                <ResponsiveContainer width="100%" height={240}>
                  <BarChart data={assigneeBarData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                    <CartesianGrid stroke="#222d47" vertical={false} />
                    <XAxis dataKey="name" stroke="#8896b3" tickLine={false} fontSize={12} />
                    <YAxis stroke="#8896b3" tickLine={false} axisLine={false} allowDecimals={false} fontSize={12} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="open" name="Active" stackId="a" fill="#6fb3ff" />
                    <Bar dataKey="closed" name="Closed / Resolved" stackId="a" fill="#5fd08a" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </section>
      )}

      {canWrite && showForm && (
        <form className="panel rule-form" onSubmit={(e) => void handleCreate(e)}>
          <h2>New ticket</h2>
          <div className="form-grid">
            <label className="wide">
              Title
              <input
                required
                minLength={3}
                placeholder="e.g. Investigate brute-force attempts on vpn-gw"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
            </label>
            <label className="wide">
              Description
              <textarea
                rows={3}
                placeholder="Describe the issue, affected host/IP, or investigation steps…"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </label>
            <label>
              Severity
              <select value={newSeverity} onChange={(e) => setNewSeverity(e.target.value as Severity)}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            <label>
              Assign to
              <select value={assignee} onChange={(e) => setAssignee(e.target.value)}>
                <option value="">Unassigned</option>
                {assignees.map((a) => (
                  <option key={a.id} value={a.id}>{a.full_name}</option>
                ))}
              </select>
            </label>
            {availableAlerts.length > 0 && (
              <div className="wide">
                <div className="muted small" style={{ marginBottom: 6 }}>
                  Link alerts (optional)
                </div>
                <div className="alert-picker">
                  {availableAlerts.map((a) => (
                    <label key={a.id} className="alert-pick-row">
                      <input
                        type="checkbox"
                        checked={selectedAlerts.includes(a.id)}
                        onChange={() => toggleAlertChoice(a.id)}
                      />
                      <span>
                        <strong>{a.title}</strong>{" "}
                        <span className="muted small mono">({a.entity})</span>
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            )}
          </div>
          <div className="form-actions">
            <button type="button" className="btn ghost" onClick={() => setShowForm(false)}>Cancel</button>
            <button type="submit" className="btn primary" disabled={saving}>
              {saving ? "Creating…" : "Create ticket"}
            </button>
          </div>
        </form>
      )}

      {canWrite && editingTicket && (
        <form className="panel rule-form" onSubmit={(e) => void handleSaveEdit(e)}>
          <h2>Edit {editingTicket.key}</h2>
          <div className="form-grid">
            <label className="wide">
              Title
              <input
                required
                minLength={3}
                value={editTitle}
                onChange={(e) => setEditTitle(e.target.value)}
              />
            </label>
            <label className="wide">
              Description
              <textarea
                rows={3}
                value={editDescription}
                onChange={(e) => setEditDescription(e.target.value)}
              />
            </label>
            <label>
              Status
              <select value={editStatus} onChange={(e) => setEditStatus(e.target.value as TicketStatus)}>
                {STATUSES.map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
              </select>
            </label>
            <label>
              Severity
              <select value={editSeverity} onChange={(e) => setEditSeverity(e.target.value as Severity)}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            <label>
              Assignee
              <select value={editAssignee} onChange={(e) => setEditAssignee(e.target.value)}>
                <option value="">Unassigned</option>
                {assignees.map((a) => (
                  <option key={a.id} value={a.id}>{a.full_name}</option>
                ))}
              </select>
            </label>
          </div>
          <div className="form-actions">
            <button type="button" className="btn ghost" onClick={() => setEditingTicket(null)}>
              Cancel
            </button>
            <button type="submit" className="btn primary" disabled={savingEdit}>
              {savingEdit ? "Saving…" : "Save changes"}
            </button>
          </div>
        </form>
      )}

      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Ticket view">
          {([
            ["all", "All"],
            ["open", "Open"],
            ["mine", "Assigned to me"],
            ["overdue", "Overdue"],
          ] as const).map(([value, label]) => (
            <button
              key={value}
              className={view === value ? "seg active" : "seg"}
              onClick={() => setView(value)}
            >
              {label}
            </button>
          ))}
        </div>
        <select value={status} onChange={(e) => setStatus(e.target.value as TicketStatus | "")} aria-label="Status">
          <option value="">Any status</option>
          {STATUSES.map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity | "")} aria-label="Severity">
          <option value="">Any severity</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input
          type="search"
          placeholder="Search titles"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      <div className="panel flush">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Ticket</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Assignee</th>
                <th className="num">Alerts</th>
                <th>SLA</th>
                <th>Created</th>
                {canWrite && <th aria-label="Actions" />}
              </tr>
            </thead>
            <tbody>
              {tickets.map((t) => {
                const isFinished = t.status === "resolved" || t.status === "closed";
                return (
                  <tr key={t.id} className={`rail sev-rail-${t.severity}`}>
                    <td>
                      <Link to={`/tickets/${t.id}`} className="alert-title">{t.title}</Link>
                      <div className="muted small mono">{t.key}</div>
                    </td>
                    <td><SeverityBadge severity={t.severity} /></td>
                    <td><StatusBadge status={t.status} /></td>
                    <td>{t.assignee_name ?? <span className="muted">Unassigned</span>}</td>
                    <td className="num">{t.alert_count}</td>
                    <td className="nowrap">
                      {isFinished ? (
                        <span className="muted small">done</span>
                      ) : (
                        <span className={t.overdue ? "overdue-text small" : "muted small"}>
                          {dueLabel(t.due_at, t.overdue)}
                        </span>
                      )}
                    </td>
                    <td className="nowrap">{formatDateTime(t.created_at)}</td>
                    {canWrite && (
                      <td>
                        <div className="action-row">
                          <button className="btn ghost" onClick={() => startEdit(t)}>
                            Edit
                          </button>
                          <button className="btn ghost" onClick={() => void toggleClose(t)}>
                            {isFinished ? "Reopen" : "Close"}
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {!loading && tickets.length === 0 && <p className="empty">No tickets match these filters.</p>}
      </div>

      <p className="muted small">{total} {total === 1 ? "ticket" : "tickets"}</p>
    </>
  );
}
