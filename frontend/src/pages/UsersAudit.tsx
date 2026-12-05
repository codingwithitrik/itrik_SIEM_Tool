import { useCallback, useEffect, useState, type FormEvent } from "react";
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
import { ApiError, createUser, getAuditLogs, getAuditStats, getUsers, updateUser } from "../api";
import { useAuth } from "../auth";
import { formatDateTime } from "../format";
import type { AuditLogItem, AuditStats, User } from "../types";

const PRIMARY_ROLES = [
  { value: "super_admin", label: "Super Admin" },
  { value: "admin", label: "Admin" },
  { value: "operator", label: "Operator" },
  { value: "viewer", label: "Viewer" },
];

const CATEGORIES = ["auth", "users", "rules", "alerts", "tickets", "events", "ai"];
const PAGE_SIZE = 25;

const CHART_COLORS = ["#f0b64a", "#6fb3ff", "#5fd08a", "#ff9a45", "#ff5c6c", "#b794f4"];
const TOOLTIP_STYLE = {
  background: "#141d33",
  border: "1px solid #222d47",
  borderRadius: 6,
  color: "#e3e9f5",
};

const PERMISSION_MATRIX = [
  { capability: "View Dashboard, Alerts, Events, Rules & MITRE", super_admin: true, admin: true, operator: true, viewer: true },
  { capability: "Create, Edit, Comment & Close Tickets", super_admin: true, admin: true, operator: true, viewer: true },
  { capability: "Create Alerts, Map MITRE & Ingest Events", super_admin: true, admin: true, operator: true, viewer: false },
  { capability: "Create, Edit & Enable/Disable Detection Rules", super_admin: true, admin: true, operator: false, viewer: false },
  { capability: "Create & Manage Operator / Viewer Users", super_admin: true, admin: true, operator: false, viewer: false },
  { capability: "View Organization Audit Logs & Charts", super_admin: true, admin: true, operator: false, viewer: false },
  { capability: "Create / Manage Super Admin & Admin Users", super_admin: true, admin: false, operator: false, viewer: false },
  { capability: "Delete Detection Rules & Load Demo Data", super_admin: true, admin: false, operator: false, viewer: false },
];

function roleLabel(role: string): string {
  return role.replace(/_/g, " ");
}

export default function UsersAudit() {
  const { user } = useAuth();
  const isSuperAdmin = user?.role === "super_admin" || user?.role === "siem_admin";
  const isAdmin = isSuperAdmin || user?.role === "admin";

  const [users, setUsers] = useState<User[]>([]);
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [logTotal, setLogTotal] = useState(0);
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create user form
  const [showForm, setShowForm] = useState(false);
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("operator");
  const [saving, setSaving] = useState(false);

  // Audit filters
  const [catFilter, setCatFilter] = useState("");
  const [roleFilter, setRoleFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);

  const load = useCallback(async () => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    try {
      const [userPage, logPage, auditStats] = await Promise.all([
        getUsers(),
        getAuditLogs({
          category: catFilter || undefined,
          actor_role: roleFilter || undefined,
          status: statusFilter || undefined,
          search: search || undefined,
          limit: PAGE_SIZE,
          offset,
        }),
        getAuditStats(),
      ]);
      setUsers(userPage.items);
      setLogs(logPage.items);
      setLogTotal(logPage.total);
      setStats(auditStats);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load users and audit logs.");
    } finally {
      setLoading(false);
    }
  }, [isAdmin, catFilter, roleFilter, statusFilter, search, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreateUser(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const created = await createUser({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
        role,
      });
      setNotice(`User ${created.full_name} (${roleLabel(created.role)}) created.`);
      setFullName("");
      setEmail("");
      setPassword("");
      setRole("operator");
      setShowForm(false);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create user.");
    } finally {
      setSaving(false);
    }
  }

  async function changeUser(target: User, patch: { role?: string; is_active?: boolean }) {
    setError(null);
    setNotice(null);
    try {
      const updated = await updateUser(target.id, patch);
      setNotice(`Updated ${updated.full_name} (${roleLabel(updated.role)}).`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update user.");
    }
  }

  function applySearch(e: FormEvent) {
    e.preventDefault();
    setOffset(0);
    setSearch(searchInput.trim());
  }

  const first = logTotal === 0 ? 0 : offset + 1;
  const last = Math.min(offset + PAGE_SIZE, logTotal);

  return (
    <>
      <header className="page-head">
        <h1>Users &amp; Audit Logs</h1>
        {isAdmin && !showForm && (
          <button className="btn primary" onClick={() => setShowForm(true)}>New user</button>
        )}
      </header>

      {!isAdmin && (
        <div className="notice">
          Only <strong>Super Admin</strong> and <strong>Admin</strong> users can create users and inspect organization audit logs. Below is the role permission matrix for your workspace.
        </div>
      )}
      {error && <div className="error" role="alert">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {isAdmin && showForm && (
        <form className="panel rule-form" onSubmit={(e) => void handleCreateUser(e)}>
          <h2>Create user</h2>
          {!isSuperAdmin && (
            <p className="muted small">
              As an Admin, you can create <strong>Operator</strong> and <strong>Viewer</strong> accounts. Only a Super Admin can create Admin or Super Admin accounts.
            </p>
          )}
          <div className="form-grid">
            <label>
              Full name
              <input
                required
                minLength={2}
                placeholder="e.g. Rohan Sharma"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
              />
            </label>
            <label>
              Email
              <input
                required
                type="email"
                placeholder="rohan@company.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </label>
            <label>
              Password (min 12 characters)
              <input
                required
                type="password"
                minLength={12}
                placeholder="StrongPassword123!"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            <label>
              Role
              <select value={role} onChange={(e) => setRole(e.target.value)}>
                {PRIMARY_ROLES.map((r) => {
                  const locked = !isSuperAdmin && (r.value === "super_admin" || r.value === "admin");
                  return (
                    <option key={r.value} value={r.value} disabled={locked}>
                      {r.label}{locked ? " (Super Admin only)" : ""}
                    </option>
                  );
                })}
              </select>
            </label>
          </div>
          <div className="form-actions">
            <button type="button" className="btn ghost" onClick={() => setShowForm(false)}>Cancel</button>
            <button type="submit" className="btn primary" disabled={saving}>
              {saving ? "Creating…" : "Create user"}
            </button>
          </div>
        </form>
      )}

      {isAdmin && stats && (
        <>
          <section className="ticket-kpis">
            <div className="panel mitre-stat">
              <div className="muted small">Total users</div>
              <div className="mitre-stat-val">{stats.totals.total_users}</div>
            </div>
            <div className="panel mitre-stat">
              <div className="muted small">Active users</div>
              <div className="mitre-stat-val covered-text">{stats.totals.active_users}</div>
            </div>
            <div className="panel mitre-stat">
              <div className="muted small">Total audit logs</div>
              <div className="mitre-stat-val">{stats.totals.total_logs}</div>
            </div>
            <div className="panel mitre-stat">
              <div className="muted small">Audit events (24h)</div>
              <div className="mitre-stat-val">{stats.totals.logs_24h}</div>
            </div>
            <div className="panel mitre-stat">
              <div className="muted small">Failures (24h)</div>
              <div className={`mitre-stat-val${stats.totals.failures_24h > 0 ? " gap-text" : ""}`}>
                {stats.totals.failures_24h}
              </div>
            </div>
          </section>

          <section className="ticket-charts">
            <div className="panel">
              <div className="chart-head">
                <h2>Audit logs by category (Pie chart)</h2>
                <span className="muted small">{stats.totals.total_logs} events</span>
              </div>
              {stats.by_category.length === 0 ? (
                <p className="empty">No audit logs recorded yet.</p>
              ) : (
                <div className="chart">
                  <ResponsiveContainer width="100%" height={240}>
                    <PieChart>
                      <Pie
                        data={stats.by_category}
                        dataKey="count"
                        nameKey="category"
                        cx="50%"
                        cy="50%"
                        innerRadius={52}
                        outerRadius={82}
                        paddingAngle={2}
                      >
                        {stats.by_category.map((entry, idx) => (
                          <Cell key={entry.category} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                      <Legend wrapperStyle={{ fontSize: 12 }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="panel">
              <div className="chart-head">
                <h2>Activity by user role (Bar graph)</h2>
                <span className="muted small">Audit volume</span>
              </div>
              {stats.by_role.length === 0 ? (
                <p className="empty">No role activity yet.</p>
              ) : (
                <div className="chart">
                  <ResponsiveContainer width="100%" height={240}>
                    <BarChart data={stats.by_role} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                      <CartesianGrid stroke="#222d47" vertical={false} />
                      <XAxis dataKey="role" stroke="#8896b3" tickLine={false} fontSize={12} />
                      <YAxis stroke="#8896b3" tickLine={false} axisLine={false} allowDecimals={false} fontSize={12} />
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                      <Bar dataKey="count" name="Actions" radius={[4, 4, 0, 0]}>
                        {stats.by_role.map((entry, idx) => (
                          <Cell key={entry.role} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="panel">
              <div className="chart-head">
                <h2>14-day audit timeline (Success vs Failure)</h2>
                <span className="muted small">Daily trend</span>
              </div>
              <div className="chart">
                <ResponsiveContainer width="100%" height={240}>
                  <BarChart data={stats.daily_trend} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                    <CartesianGrid stroke="#222d47" vertical={false} />
                    <XAxis dataKey="label" stroke="#8896b3" tickLine={false} interval={1} fontSize={11} />
                    <YAxis stroke="#8896b3" tickLine={false} axisLine={false} allowDecimals={false} fontSize={12} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="success" name="Success" fill="#5fd08a" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="failure" name="Failure" fill="#ff5c6c" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel">
              <div className="chart-head">
                <h2>Top audit actions &amp; user breakdown</h2>
                <div className="sla-pills small">
                  {stats.users_by_role.map((r) => (
                    <span key={r.role} className="muted">
                      {roleLabel(r.role)}: {r.count}
                    </span>
                  ))}
                </div>
              </div>
              {stats.top_actions.length === 0 ? (
                <p className="empty">No actions recorded yet.</p>
              ) : (
                <div className="chart">
                  <ResponsiveContainer width="100%" height={240}>
                    <BarChart data={stats.top_actions} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                      <CartesianGrid stroke="#222d47" vertical={false} />
                      <XAxis dataKey="action" stroke="#8896b3" tickLine={false} fontSize={11} />
                      <YAxis stroke="#8896b3" tickLine={false} axisLine={false} allowDecimals={false} fontSize={12} />
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                      <Bar dataKey="count" name="Count" fill="#6fb3ff" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </section>

          <section className="panel flush" style={{ marginBottom: 20 }}>
            <div style={{ padding: "14px 18px", borderBottom: "1px solid var(--line)" }}>
              <h2 style={{ margin: 0 }}>Team users ({users.length})</h2>
            </div>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => {
                    const isSelf = u.id === user?.id;
                    const protectedAdmin = !isSuperAdmin && (u.role === "super_admin" || u.role === "admin" || u.role === "siem_admin");
                    return (
                      <tr key={u.id}>
                        <td className="alert-title">
                          {u.full_name} {isSelf && <span className="muted small">(you)</span>}
                        </td>
                        <td className="mono">{u.email}</td>
                        <td>
                          <select
                            value={u.role}
                            disabled={isSelf || protectedAdmin}
                            aria-label={`Role of ${u.full_name}`}
                            onChange={(e) => void changeUser(u, { role: e.target.value })}
                          >
                            {PRIMARY_ROLES.map((r) => {
                              const locked = !isSuperAdmin && (r.value === "super_admin" || r.value === "admin");
                              return (
                                <option key={r.value} value={r.value} disabled={locked}>
                                  {r.label}
                                </option>
                              );
                            })}
                            {!PRIMARY_ROLES.some((r) => r.value === u.role) && (
                              <option value={u.role}>{roleLabel(u.role)}</option>
                            )}
                          </select>
                        </td>
                        <td>
                          <span className={`badge ${u.is_active ? "st-resolved" : "st-closed"}`}>
                            {u.is_active ? "Active" : "Disabled"}
                          </span>
                        </td>
                        <td className="nowrap">
                          {u.created_at ? formatDateTime(u.created_at) : "-"}
                        </td>
                        <td>
                          {!isSelf && !protectedAdmin && (
                            <button
                              className="btn ghost"
                              onClick={() => void changeUser(u, { is_active: !u.is_active })}
                            >
                              {u.is_active ? "Disable" : "Enable"}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section style={{ marginBottom: 20 }}>
            <div className="panel-head" style={{ marginBottom: 10 }}>
              <h2>Audit logs</h2>
              <span className="muted small">{logTotal} {logTotal === 1 ? "entry" : "entries"}</span>
            </div>

            <form className="toolbar" onSubmit={applySearch}>
              <input
                type="search"
                placeholder="Search actor, action, or details"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                aria-label="Search audit logs"
              />
              <select
                value={catFilter}
                onChange={(e) => { setOffset(0); setCatFilter(e.target.value); }}
                aria-label="Category filter"
              >
                <option value="">All categories</option>
                {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
              <select
                value={roleFilter}
                onChange={(e) => { setOffset(0); setRoleFilter(e.target.value); }}
                aria-label="Role filter"
              >
                <option value="">All roles</option>
                {PRIMARY_ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
                <option value="siem_admin">siem admin</option>
              </select>
              <select
                value={statusFilter}
                onChange={(e) => { setOffset(0); setStatusFilter(e.target.value); }}
                aria-label="Status filter"
              >
                <option value="">Any status</option>
                <option value="success">Success</option>
                <option value="failure">Failure</option>
              </select>
              <button className="btn" type="submit">Search</button>
            </form>

            <div className="panel flush">
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Actor</th>
                      <th>Role</th>
                      <th>Category</th>
                      <th>Action</th>
                      <th>Status</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {logs.map((log) => (
                      <tr key={log.id}>
                        <td className="nowrap">{formatDateTime(log.created_at)}</td>
                        <td>
                          <div>{log.actor_name}</div>
                          <div className="muted small mono">{log.actor_email}</div>
                        </td>
                        <td className="small">{roleLabel(log.actor_role)}</td>
                        <td className="mono small">{log.category}</td>
                        <td className="mono small">{log.action}</td>
                        <td>
                          <span className={`badge ${log.status === "failure" ? "sev-critical" : "st-resolved"}`}>
                            {log.status}
                          </span>
                        </td>
                        <td className="message">{log.details}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {!loading && logs.length === 0 && <p className="empty">No audit logs match this filter.</p>}
            </div>

            <div className="pager">
              <span className="muted small">
                {first}-{last} of {logTotal.toLocaleString()}
              </span>
              <div>
                <button
                  className="btn"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                >
                  Previous
                </button>
                <button
                  className="btn"
                  disabled={offset + PAGE_SIZE >= logTotal}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                >
                  Next
                </button>
              </div>
            </div>
          </section>
        </>
      )}

      <section className="panel flush">
        <div style={{ padding: "14px 18px", borderBottom: "1px solid var(--line)" }}>
          <h2 style={{ margin: 0 }}>Role permissions matrix</h2>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Permission / Action</th>
                <th>Super Admin</th>
                <th>Admin</th>
                <th>Operator</th>
                <th>Viewer</th>
              </tr>
            </thead>
            <tbody>
              {PERMISSION_MATRIX.map((row) => (
                <tr key={row.capability}>
                  <td>{row.capability}</td>
                  <td><span className={row.super_admin ? "covered-text" : "muted"}>{row.super_admin ? "Allowed" : "No"}</span></td>
                  <td><span className={row.admin ? "covered-text" : "muted"}>{row.admin ? "Allowed" : "No"}</span></td>
                  <td><span className={row.operator ? "covered-text" : "muted"}>{row.operator ? "Allowed" : "No"}</span></td>
                  <td><span className={row.viewer ? "covered-text" : "muted"}>{row.viewer ? "Allowed" : "No"}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
