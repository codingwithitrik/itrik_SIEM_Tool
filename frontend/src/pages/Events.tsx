import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, getEvents } from "../api";
import SeverityBadge from "../components/SeverityBadge";
import { formatDateTime } from "../format";
import type { EventItem, Severity } from "../types";

const PAGE_SIZE = 50;
const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];

export default function Events() {
  const [severity, setSeverity] = useState<Severity | "">("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);

  const [events, setEvents] = useState<EventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const page = await getEvents({ severity, search, limit: PAGE_SIZE, offset });
      setEvents(page.items);
      setTotal(page.total);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load events.");
    } finally {
      setLoading(false);
    }
  }, [severity, search, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  function applySearch(event: FormEvent) {
    event.preventDefault();
    setOffset(0);
    setSearch(searchInput.trim());
  }

  const first = total === 0 ? 0 : offset + 1;
  const last = Math.min(offset + PAGE_SIZE, total);

  return (
    <>
      <header className="page-head">
        <h1>Events</h1>
      </header>

      <form className="toolbar" onSubmit={applySearch}>
        <input
          type="search"
          placeholder="Search message, IP, user, host or type"
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          aria-label="Search events"
        />
        <select
          value={severity}
          aria-label="Filter by severity"
          onChange={(e) => {
            setOffset(0);
            setSeverity(e.target.value as Severity | "");
          }}
        >
          <option value="">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <button className="btn" type="submit">Search</button>
      </form>

      {error && <div className="error" role="alert">{error}</div>}

      <div className="panel flush">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Type</th>
                <th>Source IP</th>
                <th>User</th>
                <th>Host</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.id}>
                  <td className="nowrap">{formatDateTime(event.timestamp)}</td>
                  <td><SeverityBadge severity={event.severity} /></td>
                  <td className="mono">{event.event_type}</td>
                  <td className="mono">{event.src_ip ?? "-"}</td>
                  <td>{event.username ?? "-"}</td>
                  <td>{event.host ?? "-"}</td>
                  <td className="message">{event.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!loading && events.length === 0 && (
          <p className="empty">No events found. Admins can add sample data from the Overview page.</p>
        )}
      </div>

      <div className="pager">
        <span className="muted small">
          {first}-{last} of {total.toLocaleString()}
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
            disabled={offset + PAGE_SIZE >= total}
            onClick={() => setOffset(offset + PAGE_SIZE)}
          >
            Next
          </button>
        </div>
      </div>
    </>
  );
}
