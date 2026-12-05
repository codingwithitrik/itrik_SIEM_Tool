import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ApiError, getMitreMatrix } from "../api";
import { useAuth } from "../auth";
import type { MitreMatrix as MitreMatrixData, MitreMatrixTactic } from "../types";

type ViewFilter = "all" | "covered" | "alerts" | "gaps";

export default function MitreMatrix() {
  const { user } = useAuth();
  const isAdmin = ["super_admin", "siem_admin", "admin"].includes(user?.role ?? "");
  const [params, setParams] = useSearchParams();
  const selectedTactic = params.get("tactic") ?? "";

  const [matrix, setMatrix] = useState<MitreMatrixData | null>(null);
  const [view, setView] = useState<ViewFilter>("all");
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      setMatrix(await getMitreMatrix());
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load MITRE ATT&CK matrix.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const summary = useMemo(() => {
    const tactics = matrix?.tactics ?? [];
    const coveredTactics = tactics.filter((t) => t.rules > 0).length;
    const allTechs = tactics.flatMap((t) => t.techniques);
    const coveredTechs = allTechs.filter((te) => te.rules > 0).length;
    const activeAlerts = tactics.reduce((sum, t) => sum + t.alerts, 0);
    const gapTactics = tactics.filter((t) => t.rules === 0).length;
    return {
      totalTactics: tactics.length,
      coveredTactics,
      totalTechs: allTechs.length,
      coveredTechs,
      activeAlerts,
      gapTactics,
    };
  }, [matrix]);

  const filteredTactics = useMemo<MitreMatrixTactic[]>(() => {
    const q = search.trim().toLowerCase();
    return (matrix?.tactics ?? [])
      .filter((t) => !selectedTactic || t.tactic_id === selectedTactic)
      .map((tactic) => {
        const tacticMatch =
          q !== "" &&
          (tactic.tactic.toLowerCase().includes(q) || tactic.tactic_id.toLowerCase().includes(q));

        const techniques = tactic.techniques.filter((te) => {
          if (view === "covered" && te.rules === 0) return false;
          if (view === "alerts" && te.alerts === 0) return false;
          if (view === "gaps" && te.rules > 0) return false;
          if (q !== "" && !tacticMatch) {
            return (
              te.technique_id.toLowerCase().includes(q) ||
              te.technique.toLowerCase().includes(q)
            );
          }
          return true;
        });

        return { ...tactic, techniques };
      })
      .filter((t) => view === "all" || t.techniques.length > 0 || (view === "gaps" && t.rules === 0));
  }, [matrix, selectedTactic, view, search]);

  return (
    <>
      <header className="page-head">
        <h1>MITRE ATT&amp;CK Mapping</h1>
        <div className="inline-field">
          <Link className="btn ghost" to="/alerts">Alerts</Link>
          <Link className="btn" to="/rules">Detection rules</Link>
        </div>
      </header>

      {error && <div className="error" role="alert">{error}</div>}

      <section className="mitre-summary">
        <div className="panel mitre-stat">
          <div className="muted small">Tactics covered</div>
          <div className="mitre-stat-val">
            {summary.coveredTactics} / {summary.totalTactics || 14}
          </div>
        </div>
        <div className="panel mitre-stat">
          <div className="muted small">Techniques covered</div>
          <div className="mitre-stat-val">
            {summary.coveredTechs} / {summary.totalTechs}
          </div>
        </div>
        <div className="panel mitre-stat">
          <div className="muted small">Active mapped alerts</div>
          <div className="mitre-stat-val">{summary.activeAlerts}</div>
        </div>
        <div className="panel mitre-stat">
          <div className="muted small">Tactic detection gaps</div>
          <div className={`mitre-stat-val${summary.gapTactics > 0 ? " gap-text" : ""}`}>
            {summary.gapTactics}
          </div>
        </div>
      </section>

      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Technique coverage filter">
          {([
            ["all", "All techniques"],
            ["covered", "Covered by rules"],
            ["alerts", "Active alerts"],
            ["gaps", "Uncovered (0 rules)"],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              className={view === key ? "seg active" : "seg"}
              onClick={() => setView(key)}
            >
              {label}
            </button>
          ))}
        </div>
        <input
          type="search"
          placeholder="Search tactic or technique (e.g. T1110, Credential)"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label="Search MITRE ATT&CK matrix"
        />
        {selectedTactic && (
          <button
            className="btn ghost"
            onClick={() => {
              params.delete("tactic");
              setParams(params);
            }}
          >
            Showing {selectedTactic} &times;
          </button>
        )}
      </div>

      {loading ? (
        <div className="panel"><p className="muted">Loading MITRE ATT&amp;CK matrix…</p></div>
      ) : filteredTactics.length === 0 ? (
        <div className="panel"><p className="empty">No techniques match this filter.</p></div>
      ) : (
        <div className="matrix-board">
          {filteredTactics.map((tactic) => (
            <section
              key={tactic.tactic_id}
              className={`matrix-col${tactic.alerts > 0 ? " hot" : ""}${tactic.rules === 0 ? " gap" : ""}`}
            >
              <header className="matrix-col-head">
                <div className="matrix-tactic-id mono">{tactic.tactic_id}</div>
                <h2 className="matrix-tactic-name">{tactic.tactic}</h2>
                <div className="matrix-col-meta small">
                  <span>{tactic.rules} {tactic.rules === 1 ? "rule" : "rules"}</span>
                  {tactic.alerts > 0 ? (
                    <Link
                      className="matrix-alert-pill"
                      to={`/alerts?mitre_tactic_id=${tactic.tactic_id}`}
                    >
                      {tactic.alerts} {tactic.alerts === 1 ? "alert" : "alerts"}
                    </Link>
                  ) : (
                    <span className="muted">0 alerts</span>
                  )}
                </div>
              </header>

              <div className="matrix-tech-list">
                {tactic.techniques.map((tech) => {
                  const url = `https://attack.mitre.org/techniques/${tech.technique_id.replace(".", "/")}/`;
                  return (
                    <div
                      key={`${tactic.tactic_id}-${tech.technique_id}`}
                      className={`matrix-tech${tech.alerts > 0 ? " has-alerts" : ""}${tech.rules > 0 ? " covered" : ""}`}
                    >
                      <div className="matrix-tech-top">
                        <a
                          href={url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="mono matrix-tech-id"
                        >
                          {tech.technique_id}
                        </a>
                        {tech.custom && <span className="matrix-custom">custom</span>}
                      </div>
                      <div className="matrix-tech-name">{tech.technique}</div>
                      <div className="matrix-tech-foot small">
                        <span className={tech.rules > 0 ? "covered-text" : "muted"}>
                          {tech.rules} {tech.rules === 1 ? "rule" : "rules"}
                        </span>
                        <div className="matrix-tech-actions">
                          {tech.alerts > 0 && (
                            <Link
                              to={`/alerts?mitre_tactic_id=${tactic.tactic_id}&mitre_technique_id=${tech.technique_id}`}
                              className="matrix-alert-pill"
                            >
                              {tech.alerts} {tech.alerts === 1 ? "alert" : "alerts"}
                            </Link>
                          )}
                          {isAdmin && (
                            <Link
                              to={`/rules?tactic=${tactic.tactic_id}&technique=${tech.technique_id}`}
                              className="matrix-map-link"
                              title="Create a detection rule mapped to this technique"
                            >
                              + Rule
                            </Link>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          ))}
        </div>
      )}
    </>
  );
}
