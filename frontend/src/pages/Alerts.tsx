import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ApiError, createTicket, getAlerts, getMitreCatalog, updateAlert } from "../api";
import { useAuth } from "../auth";
import MitrePicker, {
  initMitreState,
  resolveMitrePayload,
  type MitrePickerState,
} from "../components/MitrePicker";
import MitreTag from "../components/MitreTag";
import SeverityBadge from "../components/SeverityBadge";
import { formatDateTime, statusLabel } from "../format";
import type { AlertItem, AlertStatus, MitreCatalog } from "../types";

const STATUSES: AlertStatus[] = ["open", "investigating", "resolved", "false_positive"];

export default function Alerts() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();

  const [filter, setFilter] = useState<AlertStatus | "">("");
  const tacticFilter = params.get("mitre_tactic_id") ?? "";
  const techniqueFilter = params.get("mitre_technique_id") ?? "";

  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [total, setTotal] = useState(0);
  const [catalog, setCatalog] = useState<MitreCatalog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [mappingAlert, setMappingAlert] = useState<AlertItem | null>(null);
  const [mitreState, setMitreState] = useState<MitrePickerState>({
    tacticId: "",
    techniqueSelection: "",
    customTechniqueId: "",
    customTechniqueName: "",
  });
  const [savingMitre, setSavingMitre] = useState(false);

  const canEdit = !["viewer", "auditor"].includes(user?.role ?? "");
  const canCreateTicket = Boolean(user);

  const load = useCallback(async () => {
    try {
      const page = await getAlerts(filter === "" ? undefined : filter, {
        tacticId: tacticFilter || undefined,
        techniqueId: techniqueFilter || undefined,
      });
      setAlerts(page.items);
      setTotal(page.total);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load alerts.");
    } finally {
      setLoading(false);
    }
  }, [filter, tacticFilter, techniqueFilter]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  useEffect(() => {
    getMitreCatalog().then(setCatalog).catch(() => undefined);
  }, []);

  async function changeStatus(id: string, status: AlertStatus) {
    try {
      await updateAlert(id, status);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update alert.");
    }
  }

  async function openTicket(alert: AlertItem) {
    try {
      const ticket = await createTicket({ alert_ids: [alert.id] });
      navigate(`/tickets/${ticket.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create the ticket.");
    }
  }

  function startMitreEdit(alert: AlertItem) {
    setMappingAlert(alert);
    setNotice(null);
    setError(null);
    setMitreState(
      initMitreState(
        catalog,
        alert.mitre_tactic_id ?? catalog?.tactics[0]?.id ?? "TA0006",
        alert.mitre_technique_id,
        alert.mitre_technique,
      ),
    );
  }

  async function saveMitre(e: FormEvent) {
    e.preventDefault();
    if (!mappingAlert) return;
    setSavingMitre(true);
    setError(null);
    try {
      const payload = resolveMitrePayload(mitreState);
      await updateAlert(mappingAlert.id, payload);
      setNotice(
        payload.mitre_technique_id
          ? `Updated MITRE mapping for "${mappingAlert.title}" (${payload.mitre_technique_id}).`
          : `Cleared MITRE mapping for "${mappingAlert.title}".`,
      );
      setMappingAlert(null);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update MITRE mapping.");
    } finally {
      setSavingMitre(false);
    }
  }

  function setTacticParam(value: string) {
    if (value) params.set("mitre_tactic_id", value);
    else params.delete("mitre_tactic_id");
    params.delete("mitre_technique_id");
    setParams(params);
  }

  function clearMitreFilters() {
    params.delete("mitre_tactic_id");
    params.delete("mitre_technique_id");
    setParams(params);
  }

  return (
    <>
      <header className="page-head">
        <h1>Alerts</h1>
        <div className="inline-field">
          <label className="inline-field">
            Status
            <select value={filter} onChange={(e) => setFilter(e.target.value as AlertStatus | "")}>
              <option value="">All</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>{statusLabel(s)}</option>
              ))}
            </select>
          </label>
          <label className="inline-field">
            MITRE
            <select
              value={tacticFilter}
              onChange={(e) => setTacticParam(e.target.value)}
              aria-label="Filter by MITRE tactic"
            >
              <option value="">All tactics</option>
              {(catalog?.tactics ?? []).map((t) => (
                <option key={t.id} value={t.id}>{t.id} {t.name}</option>
              ))}
            </select>
          </label>
          {techniqueFilter && (
            <button className="btn ghost" onClick={clearMitreFilters}>
              {techniqueFilter} &times;
            </button>
          )}
          {canEdit && (
            <Link className="btn primary" to="/alerts/new">New alert</Link>
          )}
        </div>
      </header>

      {error && <div className="error" role="alert">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {canEdit && mappingAlert && (
        <form className="panel rule-form" onSubmit={(e) => void saveMitre(e)}>
          <h2>Map MITRE ATT&amp;CK: {mappingAlert.title}</h2>
          <p className="muted small">
            Assign or update the ATT&amp;CK tactic and technique for entity{" "}
            <span className="mono">{mappingAlert.entity}</span>.
          </p>
          <MitrePicker
            catalog={catalog}
            state={mitreState}
            onChange={setMitreState}
            allowNone
            disabled={savingMitre}
          />
          <div className="form-actions">
            <button type="button" className="btn ghost" onClick={() => setMappingAlert(null)}>
              Cancel
            </button>
            <button type="submit" className="btn primary" disabled={savingMitre}>
              {savingMitre ? "Saving…" : "Save MITRE mapping"}
            </button>
          </div>
        </form>
      )}

      <div className="panel flush">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Alert</th>
                <th>MITRE ATT&amp;CK</th>
                <th>Entity</th>
                <th className="num">Events</th>
                <th>Raised</th>
                <th>Status</th>
                {(canEdit || canCreateTicket) && <th aria-label="Actions" />}
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id} className={`rail sev-rail-${alert.severity}`}>
                  <td><SeverityBadge severity={alert.severity} /></td>
                  <td>
                    <div className="alert-title">{alert.title}</div>
                    <div className="muted small">{alert.description}</div>
                  </td>
                  <td>
                    <MitreTag
                      tacticId={alert.mitre_tactic_id}
                      tactic={alert.mitre_tactic}
                      techniqueId={alert.mitre_technique_id}
                      technique={alert.mitre_technique}
                    />
                  </td>
                  <td className="mono">{alert.entity}</td>
                  <td className="num">{alert.event_count}</td>
                  <td className="nowrap">{formatDateTime(alert.created_at)}</td>
                  <td>
                    <select
                      value={alert.status}
                      disabled={!canEdit}
                      aria-label={`Status of ${alert.title}`}
                      onChange={(e) => void changeStatus(alert.id, e.target.value as AlertStatus)}
                    >
                      {STATUSES.map((s) => (
                        <option key={s} value={s}>{statusLabel(s)}</option>
                      ))}
                    </select>
                  </td>
                  {(canEdit || canCreateTicket) && (
                    <td>
                      <div className="action-row">
                        <Link
                          className="btn ghost"
                          to={`/ai?tab=triage&alert_id=${alert.id}`}
                        >
                          AI Triage
                        </Link>
                        {canEdit && (
                          <button className="btn ghost" onClick={() => startMitreEdit(alert)}>
                            {alert.mitre_technique_id ? "Edit MITRE" : "Map MITRE"}
                          </button>
                        )}
                        {canCreateTicket && (
                          <button className="btn ghost" onClick={() => void openTicket(alert)}>
                            Create ticket
                          </button>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!loading && alerts.length === 0 && (
          <p className="empty">No alerts match this filter.</p>
        )}
      </div>

      <p className="muted small">{total} {total === 1 ? "alert" : "alerts"}</p>
    </>
  );
}
