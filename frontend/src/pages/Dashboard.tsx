import { useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Link } from "react-router-dom";
import { ApiError, getAlerts, getMitreOverview, getOverview, simulateEvents } from "../api";
import { useAuth } from "../auth";
import SeverityBadge from "../components/SeverityBadge";
import { formatHour, timeAgo } from "../format";
import type { AlertItem, MitreOverview, Overview } from "../types";

const REFRESH_MS = 15000;

export default function Dashboard() {
  const { user } = useAuth();
  const [overview, setOverview] = useState<Overview | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [mitre, setMitre] = useState<MitreOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [stats, open, attack] = await Promise.all([
        getOverview(),
        getAlerts("open"),
        getMitreOverview(),
      ]);
      setOverview(stats);
      setMitre(attack);
      setAlerts(open.items.slice(0, 6));
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load data.");
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  async function handleDemo() {
    setBusy(true);
    setNotice(null);
    try {
      const result = await simulateEvents();
      setNotice(`Added ${result.accepted} demo events and raised ${result.alerts_created} alerts.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not add demo data.");
    } finally {
      setBusy(false);
    }
  }

  const totals = overview?.totals;
  const maxSeverity = Math.max(1, ...(overview?.alerts_by_severity.map((s) => s.count) ?? [1]));

  const chartData = (overview?.events_over_time ?? []).map((p) => ({
    label: formatHour(p.hour),
    count: p.count,
  }));

  return (
    <>
      <header className="page-head">
        <h1>Overview</h1>
        {(user?.role === "super_admin" || user?.role === "siem_admin") && (
          <button className="btn" onClick={handleDemo} disabled={busy}>
            {busy ? "Adding…" : "Load demo data"}
          </button>
        )}
      </header>

      {error && <div className="error" role="alert">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      <section className="situation">
        <div>
          <div className="situation-line">
            {totals === undefined
              ? "Loading…"
              : totals.open_alerts === 0
                ? "No open alerts."
                : `${totals.open_alerts} open ${totals.open_alerts === 1 ? "alert" : "alerts"}, ${totals.critical_open_alerts} critical.`}
          </div>
          <div className="muted">
            {totals === undefined
              ? ""
              : `${totals.events_24h.toLocaleString()} events in the last 24 hours, ${totals.total_events.toLocaleString()} stored in total.`}
          </div>
          {totals !== undefined && (
            <div className="muted">
              <Link to="/tickets">
                {totals.open_tickets} open {totals.open_tickets === 1 ? "ticket" : "tickets"}
              </Link>
              {totals.overdue_tickets > 0 && (
                <>
                  {", "}
                  <Link to="/tickets?overdue=1" className="overdue-text">
                    {totals.overdue_tickets} overdue
                  </Link>
                </>
              )}
              .
            </div>
          )}
        </div>
      </section>

      <section className="grid two">
        <div className="panel">
          <h2>Events per hour</h2>
          <div className="chart">
            <ResponsiveContainer width="100%" height={260}>
              <AreaChart data={chartData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="fillEvents" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#f0b64a" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#f0b64a" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#222d47" vertical={false} />
                <XAxis dataKey="label" stroke="#8896b3" tickLine={false} interval={3} fontSize={12} />
                <YAxis stroke="#8896b3" tickLine={false} axisLine={false} allowDecimals={false} fontSize={12} />
                <Tooltip
                  contentStyle={{ background: "#141d33", border: "1px solid #222d47", borderRadius: 6 }}
                  labelStyle={{ color: "#e3e9f5" }}
                  itemStyle={{ color: "#f0b64a" }}
                />
                <Area
                  type="monotone"
                  dataKey="count"
                  name="Events"
                  stroke="#f0b64a"
                  strokeWidth={2}
                  fill="url(#fillEvents)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel">
          <h2>Open alerts by severity</h2>
          <ul className="bars">
            {(overview?.alerts_by_severity ?? []).map((row) => (
              <li key={row.severity}>
                <span className="bar-label">{row.severity}</span>
                <span className="bar-track">
                  <span
                    className={`bar-fill sev-bg-${row.severity}`}
                    style={{ width: `${(row.count / maxSeverity) * 100}%` }}
                  />
                </span>
                <span className="bar-count">{row.count}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="grid two">
        <div className="panel">
          <div className="panel-head">
            <h2>Latest open alerts</h2>
            <Link to="/alerts">View all</Link>
          </div>
          {alerts.length === 0 ? (
            <p className="muted">Nothing needs attention right now.</p>
          ) : (
            <ul className="alert-list">
              {alerts.map((alert) => (
                <li key={alert.id} className={`rail sev-rail-${alert.severity}`}>
                  <div>
                    <div className="alert-title">{alert.title}</div>
                    <div className="muted small">
                      {alert.entity} · {timeAgo(alert.created_at)}
                    </div>
                  </div>
                  <SeverityBadge severity={alert.severity} />
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="panel">
          <h2>Most active sources (24h)</h2>
          {(overview?.top_sources.length ?? 0) === 0 ? (
            <p className="muted">No events with a source address yet.</p>
          ) : (
            <table className="table compact">
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th className="num">Events</th>
                </tr>
              </thead>
              <tbody>
                {overview?.top_sources.map((row) => (
                  <tr key={row.src_ip}>
                    <td className="mono">{row.src_ip}</td>
                    <td className="num">{row.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>MITRE ATT&amp;CK coverage</h2>
          <div className="inline-field">
            <Link to="/mitre">Open ATT&amp;CK matrix</Link>
            <Link to="/rules">Manage rules</Link>
          </div>
        </div>
        <p className="muted small attack-note">
          Each column is an ATT&amp;CK tactic. Rules is how many enabled detection rules map to it;
          the number below is open alerts. A tactic with no rules is a detection gap.
        </p>
        <div className="attack-grid">
          {(mitre?.tactics ?? []).map((t) => (
            <Link
              key={t.tactic_id}
              to={`/mitre?tactic=${t.tactic_id}`}
              className={`attack-cell${t.alerts > 0 ? " hot" : ""}${t.rules === 0 ? " gap" : ""}`}
            >
              <div className="attack-name">{t.tactic}</div>
              <div className="attack-id mono">{t.tactic_id}</div>
              <div className="attack-alerts">{t.alerts}</div>
              <div className="attack-rules">{t.rules} {t.rules === 1 ? "rule" : "rules"}</div>
            </Link>
          ))}
        </div>
        {(mitre?.top_techniques.length ?? 0) > 0 && (
          <table className="table compact attack-top">
            <thead>
              <tr>
                <th>Top techniques (open alerts)</th>
                <th className="num">Alerts</th>
              </tr>
            </thead>
            <tbody>
              {mitre?.top_techniques.map((row) => (
                <tr key={row.technique_id}>
                  <td>
                    <span className="mono">{row.technique_id}</span> {row.technique}
                  </td>
                  <td className="num">{row.alerts}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
