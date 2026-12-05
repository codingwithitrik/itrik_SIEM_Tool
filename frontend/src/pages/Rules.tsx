import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { ApiError, createRule, deleteRule, getMitreCatalog, getRules, updateRule } from "../api";
import { useAuth } from "../auth";
import MitrePicker, {
  initMitreState,
  resolveMitrePayload,
  type MitrePickerState,
} from "../components/MitrePicker";
import MitreTag from "../components/MitreTag";
import SeverityBadge from "../components/SeverityBadge";
import type {
  DistinctField,
  GroupBy,
  MitreCatalog,
  Rule,
  RuleInput,
  RuleType,
  Severity,
} from "../types";

const EMPTY: Omit<RuleInput, "mitre_tactic_id" | "mitre_technique_id" | "mitre_technique_name"> = {
  name: "",
  description: "",
  rule_type: "match",
  event_type: "",
  message_contains: "",
  group_by: "src_ip",
  distinct_field: "dest_port",
  threshold: 5,
  window_seconds: 60,
  severity: "medium",
  critical_at: null,
  enabled: true,
};

function describe(rule: Rule): string {
  const filters: string[] = [];
  if (rule.event_type) filters.push(`event_type = ${rule.event_type}`);
  if (rule.message_contains) filters.push(`message contains "${rule.message_contains}"`);
  const where = filters.join(" and ") || "any event";

  if (rule.rule_type === "match") return `Every event where ${where}`;

  const window = `${rule.window_seconds}s`;
  if (rule.rule_type === "threshold") {
    return `${rule.threshold}+ events where ${where}, per ${rule.group_by}, within ${window}`;
  }
  return `${rule.threshold}+ distinct ${rule.distinct_field} per ${rule.group_by}, within ${window}`;
}

export default function Rules() {
  const { user } = useAuth();
  const isSuperAdmin = user?.role === "super_admin" || user?.role === "siem_admin";
  const isAdmin = isSuperAdmin || user?.role === "admin";
  const [params, setParams] = useSearchParams();

  const [rules, setRules] = useState<Rule[]>([]);
  const [catalog, setCatalog] = useState<MitreCatalog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [mitreState, setMitreState] = useState<MitrePickerState>({
    tacticId: "TA0006",
    techniqueSelection: "",
    customTechniqueId: "",
    customTechniqueName: "",
  });
  const [saving, setSaving] = useState(false);

  const [editingMitreRule, setEditingMitreRule] = useState<Rule | null>(null);
  const [editMitreState, setEditMitreState] = useState<MitrePickerState>({
    tacticId: "TA0006",
    techniqueSelection: "",
    customTechniqueId: "",
    customTechniqueName: "",
  });
  const [savingMitre, setSavingMitre] = useState(false);

  const load = useCallback(async () => {
    try {
      const [list, mitre] = await Promise.all([getRules(), getMitreCatalog()]);
      setRules(list.items);
      setCatalog(mitre);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load rules.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Pre-open rule creation form when arriving from the MITRE ATT&CK matrix (+ Rule)
  useEffect(() => {
    if (!isAdmin || !catalog) return;
    const tactic = params.get("tactic");
    const technique = params.get("technique");
    if (!tactic) return;

    setForm(EMPTY);
    setMitreState(initMitreState(catalog, tactic, technique));
    setEditingMitreRule(null);
    setShowForm(true);
    params.delete("tactic");
    params.delete("technique");
    setParams(params, { replace: true });
  }, [isAdmin, catalog, params, setParams]);

  function set<K extends keyof typeof EMPTY>(key: K, value: (typeof EMPTY)[K]) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  function openForm() {
    setForm(EMPTY);
    setMitreState(initMitreState(catalog, "TA0006", ""));
    setEditingMitreRule(null);
    setNotice(null);
    setShowForm(true);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);

    const mitrePayload = resolveMitrePayload(mitreState);
    const body: RuleInput = {
      ...form,
      name: form.name.trim(),
      event_type: form.event_type?.trim() || null,
      message_contains: form.message_contains?.trim() || null,
      distinct_field: form.rule_type === "distinct_count" ? form.distinct_field : null,
      critical_at: form.rule_type === "match" ? null : form.critical_at || null,
      mitre_tactic_id: mitrePayload.mitre_tactic_id ?? "TA0006",
      mitre_technique_id: mitrePayload.mitre_technique_id ?? "",
      mitre_technique_name: mitrePayload.mitre_technique_name,
    };

    try {
      const created = await createRule(body);
      setNotice(`Rule "${created.name}" created.`);
      setShowForm(false);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create the rule.");
    } finally {
      setSaving(false);
    }
  }

  function startEditMitre(rule: Rule) {
    setShowForm(false);
    setEditingMitreRule(rule);
    setNotice(null);
    setError(null);
    setEditMitreState(
      initMitreState(catalog, rule.mitre_tactic_id, rule.mitre_technique_id, rule.mitre_technique),
    );
  }

  async function saveEditMitre(e: FormEvent) {
    e.preventDefault();
    if (!editingMitreRule) return;
    setSavingMitre(true);
    setError(null);
    try {
      const payload = resolveMitrePayload(editMitreState);
      const updated = await updateRule(editingMitreRule.id, {
        mitre_tactic_id: payload.mitre_tactic_id ?? undefined,
        mitre_technique_id: payload.mitre_technique_id ?? undefined,
        mitre_technique_name: payload.mitre_technique_name,
      });
      setNotice(`Updated MITRE ATT&CK mapping for "${updated.name}" (${updated.mitre_technique_id}).`);
      setEditingMitreRule(null);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update MITRE mapping.");
    } finally {
      setSavingMitre(false);
    }
  }

  async function toggle(rule: Rule) {
    try {
      await updateRule(rule.id, { enabled: !rule.enabled });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update the rule.");
    }
  }

  async function remove(rule: Rule) {
    if (!window.confirm(`Delete the rule "${rule.name}"? Existing alerts are kept.`)) return;
    try {
      await deleteRule(rule.id);
      setNotice(`Rule "${rule.name}" deleted.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not delete the rule.");
    }
  }

  const isMatch = form.rule_type === "match";

  return (
    <>
      <header className="page-head">
        <h1>Detection rules</h1>
        {isAdmin && !showForm && (
          <button className="btn primary" onClick={openForm}>New rule</button>
        )}
      </header>

      {!isAdmin && (
        <div className="notice">
          Only a Super Admin or Admin can create or edit rules. You can view them here.
        </div>
      )}
      {error && <div className="error" role="alert">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {isAdmin && editingMitreRule && (
        <form className="panel rule-form" onSubmit={(e) => void saveEditMitre(e)}>
          <h2>Edit MITRE ATT&amp;CK mapping: {editingMitreRule.name}</h2>
          <p className="muted small">
            Future alerts raised by this rule will carry the updated ATT&amp;CK tactic and technique.
          </p>
          <MitrePicker
            catalog={catalog}
            state={editMitreState}
            onChange={setEditMitreState}
            disabled={savingMitre}
          />
          <div className="form-actions">
            <button type="button" className="btn ghost" onClick={() => setEditingMitreRule(null)}>
              Cancel
            </button>
            <button type="submit" className="btn primary" disabled={savingMitre}>
              {savingMitre ? "Saving…" : "Save MITRE mapping"}
            </button>
          </div>
        </form>
      )}

      {isAdmin && showForm && (
        <form className="panel rule-form" onSubmit={handleSubmit}>
          <h2>New detection rule</h2>

          <div className="form-grid">
            <label className="wide">
              Name
              <input required minLength={3} value={form.name} onChange={(e) => set("name", e.target.value)} />
            </label>

            <label className="wide">
              Description
              <input value={form.description} onChange={(e) => set("description", e.target.value)} />
            </label>

            <label>
              Rule type
              <select value={form.rule_type} onChange={(e) => set("rule_type", e.target.value as RuleType)}>
                <option value="match">Match: alert on every matching event</option>
                <option value="threshold">Threshold: N events within a time window</option>
                <option value="distinct_count">Distinct count: N different values within a window</option>
              </select>
            </label>

            <label>
              Severity
              <select value={form.severity} onChange={(e) => set("severity", e.target.value as Severity)}>
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </label>

            <label>
              Event type {form.rule_type === "distinct_count" ? "(optional)" : ""}
              <input
                placeholder="e.g. failed_login"
                value={form.event_type ?? ""}
                onChange={(e) => set("event_type", e.target.value)}
              />
            </label>

            <label>
              Message contains (optional)
              <input
                placeholder="e.g. sekurlsa"
                value={form.message_contains ?? ""}
                onChange={(e) => set("message_contains", e.target.value)}
              />
            </label>

            {!isMatch && (
              <>
                <label>
                  Group by
                  <select value={form.group_by} onChange={(e) => set("group_by", e.target.value as GroupBy)}>
                    <option value="src_ip">Source IP</option>
                    <option value="username">Username</option>
                    <option value="host">Host</option>
                  </select>
                </label>

                {form.rule_type === "distinct_count" && (
                  <label>
                    Count distinct
                    <select
                      value={form.distinct_field ?? "dest_port"}
                      onChange={(e) => set("distinct_field", e.target.value as DistinctField)}
                    >
                      <option value="dest_port">Destination port</option>
                      <option value="dest_ip">Destination IP</option>
                      <option value="username">Username</option>
                      <option value="host">Host</option>
                    </select>
                  </label>
                )}

                <label>
                  Threshold (2 or more)
                  <input
                    type="number"
                    min={2}
                    max={100000}
                    value={form.threshold}
                    onChange={(e) => set("threshold", Number(e.target.value))}
                  />
                </label>

                <label>
                  Window (seconds)
                  <input
                    type="number"
                    min={10}
                    max={86400}
                    value={form.window_seconds}
                    onChange={(e) => set("window_seconds", Number(e.target.value))}
                  />
                </label>

                <label>
                  Critical at (optional)
                  <input
                    type="number"
                    min={3}
                    max={100000}
                    value={form.critical_at ?? ""}
                    onChange={(e) => set("critical_at", e.target.value ? Number(e.target.value) : null)}
                  />
                </label>
              </>
            )}
          </div>

          <h2 className="form-section">MITRE ATT&amp;CK mapping</h2>
          <MitrePicker
            catalog={catalog}
            state={mitreState}
            onChange={setMitreState}
            disabled={saving}
          />

          <div className="form-actions">
            <button type="button" className="btn ghost" onClick={() => setShowForm(false)}>Cancel</button>
            <button type="submit" className="btn primary" disabled={saving}>
              {saving ? "Saving…" : "Create rule"}
            </button>
          </div>
        </form>
      )}

      <div className="panel flush">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>On</th>
                <th>Rule</th>
                <th>Logic</th>
                <th>Severity</th>
                <th>MITRE ATT&amp;CK</th>
                <th>Origin</th>
                {isAdmin && <th aria-label="Actions" />}
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id} className={rule.enabled ? "" : "rule-off"}>
                  <td>
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      disabled={!isAdmin}
                      aria-label={`${rule.enabled ? "Disable" : "Enable"} ${rule.name}`}
                      onChange={() => void toggle(rule)}
                    />
                  </td>
                  <td>
                    <div className="alert-title">{rule.name}</div>
                    <div className="muted small">{rule.description}</div>
                  </td>
                  <td className="small">{describe(rule)}</td>
                  <td>
                    <SeverityBadge severity={rule.severity} />
                    {rule.critical_at && (
                      <div className="muted small">critical at {rule.critical_at}</div>
                    )}
                  </td>
                  <td>
                    <MitreTag
                      tacticId={rule.mitre_tactic_id}
                      tactic={rule.mitre_tactic}
                      techniqueId={rule.mitre_technique_id}
                      technique={rule.mitre_technique}
                    />
                    <div className="muted small">{rule.mitre_technique}</div>
                  </td>
                  <td>{rule.builtin ? "Built-in" : "Custom"}</td>
                  {isAdmin && (
                    <td>
                      <div className="action-row">
                        <button className="btn ghost" onClick={() => startEditMitre(rule)}>
                          Edit MITRE
                        </button>
                        {isSuperAdmin && !rule.builtin && (
                          <button className="btn ghost" onClick={() => void remove(rule)}>Delete</button>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!loading && rules.length === 0 && <p className="empty">No rules yet.</p>}
      </div>

      <p className="muted small">{rules.length} {rules.length === 1 ? "rule" : "rules"}</p>
    </>
  );
}
