import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ApiError,
  addTicketComment,
  getAlerts,
  getAssignees,
  getTicket,
  linkTicketAlert,
  unlinkTicketAlert,
  updateTicket,
} from "../api";
import { useAuth } from "../auth";
import MitreTag from "../components/MitreTag";
import SeverityBadge from "../components/SeverityBadge";
import { dueLabel, formatDateTime, statusLabel } from "../format";
import type { AlertItem, Assignee, Severity, TicketDetail as Detail, TicketStatus } from "../types";

const STATUSES: TicketStatus[] = ["open", "in_progress", "pending", "resolved", "closed"];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export default function TicketDetail() {
  const { id = "" } = useParams();
  const { user } = useAuth();
  const canEdit = Boolean(user);

  const [ticket, setTicket] = useState<Detail | null>(null);
  const [assignees, setAssignees] = useState<Assignee[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const [posting, setPosting] = useState(false);

  const [editing, setEditing] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");

  const [candidates, setCandidates] = useState<AlertItem[] | null>(null);

  const load = useCallback(async () => {
    try {
      setTicket(await getTicket(id));
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load the ticket.");
    }
  }, [id]);

  useEffect(() => {
    void load();
    getAssignees().then(setAssignees).catch(() => undefined);
  }, [load]);

  async function change(body: Parameters<typeof updateTicket>[1]) {
    try {
      setTicket(await updateTicket(id, body));
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update the ticket.");
    }
  }

  function startEdit() {
    if (!ticket) return;
    setTitle(ticket.title);
    setDescription(ticket.description);
    setEditing(true);
  }

  async function saveEdit(e: FormEvent) {
    e.preventDefault();
    await change({ title: title.trim(), description: description.trim() });
    setEditing(false);
  }

  async function postComment(e: FormEvent) {
    e.preventDefault();
    if (!comment.trim()) return;
    setPosting(true);
    try {
      await addTicketComment(id, comment.trim());
      setComment("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not add the comment.");
    } finally {
      setPosting(false);
    }
  }

  async function openLinker() {
    try {
      const page = await getAlerts();
      const linked = new Set(ticket?.alerts.map((a) => a.id));
      setCandidates(page.items.filter((a) => !linked.has(a.id)));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load alerts.");
    }
  }

  async function link(alertId: string) {
    try {
      setTicket(await linkTicketAlert(id, alertId));
      setCandidates(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not link the alert.");
    }
  }

  async function unlink(alertId: string) {
    try {
      setTicket(await unlinkTicketAlert(id, alertId));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not unlink the alert.");
    }
  }

  if (!ticket) {
    return (
      <>
        <p><Link to="/tickets">&larr; Tickets</Link></p>
        {error ? <div className="error" role="alert">{error}</div> : <p className="muted">Loading…</p>}
      </>
    );
  }

  const finished = ticket.status === "resolved" || ticket.status === "closed";

  return (
    <>
      <p className="back"><Link to="/tickets">&larr; Tickets</Link></p>

      <header className="page-head">
        <div>
          <div className="muted mono">{ticket.key}</div>
          <h1>{ticket.title}</h1>
        </div>
        {canEdit && !editing && (
          <div className="inline-field">
            <Link className="btn ghost" to={`/ai?tab=ticket&ticket_id=${ticket.id}`}>
              AI Summary
            </Link>
            <button className="btn" onClick={startEdit}>Edit</button>
            <button
              className={finished ? "btn" : "btn primary"}
              onClick={() => void change({ status: finished ? "open" : "closed" })}
            >
              {finished ? "Reopen ticket" : "Close ticket"}
            </button>
          </div>
        )}
      </header>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="detail-grid">
        <div className="detail-main">
          <section className="panel">
            <h2>Description</h2>
            {editing ? (
              <form onSubmit={(e) => void saveEdit(e)} className="form-grid">
                <label className="wide">
                  Title
                  <input required minLength={3} value={title} onChange={(e) => setTitle(e.target.value)} />
                </label>
                <label className="wide">
                  Description
                  <textarea rows={6} value={description} onChange={(e) => setDescription(e.target.value)} />
                </label>
                <div className="form-actions wide">
                  <button type="button" className="btn ghost" onClick={() => setEditing(false)}>Cancel</button>
                  <button type="submit" className="btn primary">Save</button>
                </div>
              </form>
            ) : ticket.description ? (
              <p className="prewrap">{ticket.description}</p>
            ) : (
              <p className="muted">No description.</p>
            )}
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2>Linked alerts ({ticket.alerts.length})</h2>
              {canEdit && candidates === null && (
                <button className="btn ghost" onClick={() => void openLinker()}>Link an alert</button>
              )}
            </div>

            {candidates !== null && (
              <div className="linker">
                {candidates.length === 0 ? (
                  <p className="muted small">No other alerts available.</p>
                ) : (
                  <ul className="alert-list">
                    {candidates.slice(0, 10).map((a) => (
                      <li key={a.id} className={`rail sev-rail-${a.severity}`}>
                        <div>
                          <div className="alert-title">{a.title}</div>
                          <div className="muted small">{a.entity} · {formatDateTime(a.created_at)}</div>
                        </div>
                        <button className="btn" onClick={() => void link(a.id)}>Link</button>
                      </li>
                    ))}
                  </ul>
                )}
                <button className="btn ghost" onClick={() => setCandidates(null)}>Close</button>
              </div>
            )}

            {ticket.alerts.length === 0 ? (
              <p className="muted">No alerts linked.</p>
            ) : (
              <table className="table compact">
                <thead>
                  <tr>
                    <th>Alert</th>
                    <th>MITRE ATT&amp;CK</th>
                    <th>Entity</th>
                    <th>Severity</th>
                    {canEdit && <th aria-label="Actions" />}
                  </tr>
                </thead>
                <tbody>
                  {ticket.alerts.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <div className="alert-title">{a.title}</div>
                        <div className="muted small">{a.description}</div>
                      </td>
                      <td>
                        <MitreTag
                          tacticId={a.mitre_tactic_id}
                          tactic={a.mitre_tactic}
                          techniqueId={a.mitre_technique_id}
                          technique={a.mitre_technique}
                        />
                      </td>
                      <td className="mono">{a.entity}</td>
                      <td><SeverityBadge severity={a.severity} /></td>
                      {canEdit && (
                        <td>
                          <button className="btn ghost" onClick={() => void unlink(a.id)}>Unlink</button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="panel">
            <h2>Activity</h2>
            <ul className="timeline">
              {ticket.comments.map((c) => (
                <li key={c.id} className={c.kind === "system" ? "tl-system" : "tl-comment"}>
                  <div className="small muted">
                    {c.author_name ?? "System"} · {formatDateTime(c.created_at)}
                  </div>
                  <div className="prewrap">{c.body}</div>
                </li>
              ))}
            </ul>

            {canEdit ? (
              <form onSubmit={(e) => void postComment(e)} className="comment-form">
                <textarea
                  rows={3}
                  placeholder="Add a comment: what you checked, what you found…"
                  value={comment}
                  maxLength={5000}
                  onChange={(e) => setComment(e.target.value)}
                />
                <button className="btn primary" disabled={posting || !comment.trim()}>
                  {posting ? "Posting…" : "Add comment"}
                </button>
              </form>
            ) : (
              <p className="muted small">Auditors have read-only access.</p>
            )}
          </section>
        </div>

        <aside className="panel detail-side">
          <dl className="facts">
            <dt>Status</dt>
            <dd>
              <select
                value={ticket.status}
                disabled={!canEdit}
                aria-label="Status"
                onChange={(e) => void change({ status: e.target.value as TicketStatus })}
              >
                {STATUSES.map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
              </select>
            </dd>

            <dt>Severity</dt>
            <dd>
              <select
                value={ticket.severity}
                disabled={!canEdit}
                aria-label="Severity"
                onChange={(e) => void change({ severity: e.target.value as Severity })}
              >
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </dd>

            <dt>Assignee</dt>
            <dd>
              <select
                value={ticket.assignee_id ?? ""}
                disabled={!canEdit}
                aria-label="Assignee"
                onChange={(e) => void change({ assignee_id: e.target.value || null })}
              >
                <option value="">Unassigned</option>
                {assignees.map((a) => <option key={a.id} value={a.id}>{a.full_name}</option>)}
              </select>
            </dd>

            <dt>SLA</dt>
            <dd>
              {finished ? (
                <span className="muted">
                  Resolved {ticket.resolved_at ? formatDateTime(ticket.resolved_at) : ""}
                </span>
              ) : (
                <span className={ticket.overdue ? "overdue-text" : ""}>
                  {dueLabel(ticket.due_at, ticket.overdue)}
                </span>
              )}
              <div className="muted small">Due {formatDateTime(ticket.due_at)}</div>
            </dd>

            <dt>Created</dt>
            <dd>
              {formatDateTime(ticket.created_at)}
              {ticket.created_by_name && <div className="muted small">by {ticket.created_by_name}</div>}
            </dd>

            <dt>Updated</dt>
            <dd>{formatDateTime(ticket.updated_at)}</dd>
          </dl>
        </aside>
      </div>
    </>
  );
}
