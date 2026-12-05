import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError, createAlert, createTicket, getMitreCatalog, getRules } from "../api";
import { useAuth } from "../auth";
import MitrePicker, {
  initMitreState,
  resolveMitrePayload,
  type MitrePickerState,
} from "../components/MitrePicker";
import { statusLabel } from "../format";
import type { AlertCreateInput, AlertStatus, MitreCatalog, Rule, Severity } from "../types";

const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];
const INITIAL_STATUSES: AlertStatus[] = ["open", "investigating"];

export default function CreateAlert() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const canEdit = !["viewer", "auditor"].includes(user?.role ?? "");

  const [catalog, setCatalog] = useState<MitreCatalog | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const [selectedRuleId, setSelectedRuleId] = useState("");

  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [entity, setEntity] = useState("");
  const [severity, setSeverity] = useState<Severity>("medium");
  const [status, setStatus] = useState<AlertStatus>("open");
  const [eventCount, setEventCount] = useState(1);
  const [ruleId, setRuleId] = useState("manual");

  const [mitreState, setMitreState] = useState<MitrePickerState>({
    tacticId: "",
    techniqueSelection: "",
    customTechniqueId: "",
    customTechniqueName: "",
  });

  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const nextActionRef = useRef<"alerts" | "ticket">("alerts");

  useEffect(() => {
    let active = true;
    Promise.all([getMitreCatalog(), getRules()])
      .then(([mitre, ruleList]) => {
        if (!active) return;
        setCatalog(mitre);
        setRules(ruleList.items);
      })
      .catch(() => {
        /* Form remains usable with manual fields even if catalog/rules fail to load */
      });
    return () => {
      active = false;
    };
  }, []);

  function applyRuleTemplate(id: string) {
    setSelectedRuleId(id);
    if (!id) {
      setRuleId("manual");
      return;
    }
    const rule = rules.find((r) => r.id === id);
    if (!rule) return;
    setRuleId(rule.rule_key);
    setSeverity(rule.severity);
    setMitreState(
      initMitreState(catalog, rule.mitre_tactic_id, rule.mitre_technique_id, rule.mitre_technique),
    );
    if (!title.trim()) setTitle(rule.name);
    if (!description.trim() && rule.description) setDescription(rule.description);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!canEdit) return;

    setSaving(true);
    setError(null);

    const mitrePayload = resolveMitrePayload(mitreState);
    const body: AlertCreateInput = {
      title: title.trim(),
      description: description.trim(),
      severity,
      status,
      entity: entity.trim(),
      event_count: eventCount,
      rule_id: ruleId.trim() || "manual",
      ...mitrePayload,
    };

    try {
      const created = await createAlert(body);
      if (nextActionRef.current === "ticket") {
        const ticket = await createTicket({ alert_ids: [created.id] });
        navigate(`/tickets/${ticket.id}`);
      } else {
        navigate("/alerts");
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create the alert.");
      setSaving(false);
    }
  }

  return (
    <>
      <header className="page-head">
        <h1>Create alert</h1>
        <Link className="btn ghost" to="/alerts">View all alerts</Link>
      </header>

      {!canEdit && (
        <div className="notice">
          Viewers have read-only access on alerts and cannot create alerts.
        </div>
      )}
      {error && <div className="error" role="alert">{error}</div>}

      <form className="panel rule-form" onSubmit={(e) => void handleSubmit(e)}>
        <h2>Alert details</h2>

        <div className="form-grid">
          <label className="wide">
            Pre-fill from detection rule (optional)
            <select
              value={selectedRuleId}
              disabled={!canEdit}
              onChange={(e) => applyRuleTemplate(e.target.value)}
            >
              <option value="">Manual alert (no rule template)</option>
              {rules.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({r.mitre_technique_id})
                </option>
              ))}
            </select>
          </label>

          <label className="wide">
            Title
            <input
              required
              minLength={3}
              maxLength={255}
              disabled={!canEdit}
              placeholder="e.g. Suspicious PowerShell execution on workstation"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>

          <label>
            Entity (IP, host, or user)
            <input
              required
              maxLength={255}
              disabled={!canEdit}
              placeholder="e.g. 203.0.113.9 or ws-01"
              value={entity}
              onChange={(e) => setEntity(e.target.value)}
            />
          </label>

          <label>
            Rule / source identifier
            <input
              required
              maxLength={100}
              disabled={!canEdit}
              placeholder="manual"
              value={ruleId}
              onChange={(e) => setRuleId(e.target.value)}
            />
          </label>

          <label>
            Severity
            <select
              value={severity}
              disabled={!canEdit}
              onChange={(e) => setSeverity(e.target.value as Severity)}
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </label>

          <label>
            Initial status
            <select
              value={status}
              disabled={!canEdit}
              onChange={(e) => setStatus(e.target.value as AlertStatus)}
            >
              {INITIAL_STATUSES.map((s) => (
                <option key={s} value={s}>{statusLabel(s)}</option>
              ))}
            </select>
          </label>

          <label>
            Event count
            <input
              type="number"
              min={1}
              max={1000000}
              disabled={!canEdit}
              value={eventCount}
              onChange={(e) => setEventCount(Math.max(1, Number(e.target.value) || 1))}
            />
          </label>

          <label className="wide">
            Description
            <textarea
              rows={4}
              maxLength={5000}
              disabled={!canEdit}
              placeholder="Summarize what happened, indicators observed, or affected assets…"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </label>
        </div>

        <h2 className="form-section">MITRE ATT&amp;CK mapping (optional)</h2>
        <MitrePicker
          catalog={catalog}
          state={mitreState}
          onChange={setMitreState}
          allowNone
          disabled={!canEdit || saving}
        />

        <div className="form-actions">
          <Link className="btn ghost" to="/alerts">Cancel</Link>
          <button
            type="submit"
            className="btn"
            disabled={!canEdit || saving}
            onClick={() => { nextActionRef.current = "ticket"; }}
          >
            {saving && nextActionRef.current === "ticket" ? "Creating…" : "Create & open ticket"}
          </button>
          <button
            type="submit"
            className="btn primary"
            disabled={!canEdit || saving}
            onClick={() => { nextActionRef.current = "alerts"; }}
          >
            {saving && nextActionRef.current === "alerts" ? "Creating…" : "Create alert"}
          </button>
        </div>
      </form>
    </>
  );
}
