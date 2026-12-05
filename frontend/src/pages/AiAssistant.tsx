import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  ApiError,
  addTicketComment,
  aiChat,
  aiSuggestRule,
  aiSummarizeTicket,
  aiTriageAlert,
  createRule,
  createTicket,
  getAiStatus,
  getAlerts,
  getTickets,
  updateAlert,
} from "../api";
import { useAuth } from "../auth";
import MitreTag from "../components/MitreTag";
import SeverityBadge from "../components/SeverityBadge";
import type {
  AiChatResult,
  AiRuleSuggestion,
  AiStatus,
  AiTicketSummaryResult,
  AiTriageResult,
  AlertItem,
  Ticket,
} from "../types";

type AiTab = "chat" | "triage" | "ticket" | "rule";

interface ChatTurn {
  question: string;
  answer: AiChatResult;
}

const CHAT_PROMPTS = [
  "Summarize active critical alerts",
  "Which MITRE ATT&CK tactics have detection gaps?",
  "Check overdue tickets and SLA risks",
  "Show recent failed logins and audit activity",
];

const RULE_PROMPTS = [
  "Alert when 10 failed SSH logins happen from one IP within 60 seconds",
  "Detect Mimikatz or sekurlsa credential dumping in process_created logs",
  "Detect port scan when one IP hits 12 different destination ports in 60s",
];

export default function AiAssistant() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();

  const initialTab = (params.get("tab") as AiTab | null) ?? "chat";
  const initialAlertId = params.get("alert_id") ?? "";
  const initialTicketId = params.get("ticket_id") ?? "";

  const canEditAlerts = !["viewer", "auditor"].includes(user?.role ?? "");
  const canCreateRules = ["super_admin", "siem_admin", "admin"].includes(user?.role ?? "");

  const [tab, setTab] = useState<AiTab>(
    ["chat", "triage", "ticket", "rule"].includes(initialTab) ? initialTab : "chat",
  );
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [tickets, setTickets] = useState<Ticket[]>([]);

  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Chat state
  const [chatInput, setChatInput] = useState("");
  const [chatHistory, setChatHistory] = useState<ChatTurn[]>([]);
  const [chatBusy, setChatBusy] = useState(false);

  // Alert triage state
  const [selectedAlertId, setSelectedAlertId] = useState(initialAlertId);
  const [triage, setTriage] = useState<AiTriageResult | null>(null);
  const [triageBusy, setTriageBusy] = useState(false);

  // Ticket summary state
  const [selectedTicketId, setSelectedTicketId] = useState(initialTicketId);
  const [ticketSummary, setTicketSummary] = useState<AiTicketSummaryResult | null>(null);
  const [ticketBusy, setTicketBusy] = useState(false);

  // Rule generator state
  const [rulePrompt, setRulePrompt] = useState("");
  const [ruleDraft, setRuleDraft] = useState<AiRuleSuggestion | null>(null);
  const [ruleBusy, setRuleBusy] = useState(false);
  const [savingRule, setSavingRule] = useState(false);

  useEffect(() => {
    getAiStatus().then(setStatus).catch(() => undefined);
    getAlerts()
      .then((page) => {
        setAlerts(page.items);
        if (!initialAlertId && page.items.length > 0) {
          setSelectedAlertId(page.items[0].id);
        }
      })
      .catch(() => undefined);
    getTickets()
      .then((page) => {
        setTickets(page.items);
        if (!initialTicketId && page.items.length > 0) {
          setSelectedTicketId(page.items[0].id);
        }
      })
      .catch(() => undefined);
  }, [initialAlertId, initialTicketId]);

  useEffect(() => {
    if (initialTab === "triage" && initialAlertId) {
      setTriageBusy(true);
      aiTriageAlert(initialAlertId)
        .then(setTriage)
        .catch((err) => setError(err instanceof ApiError ? err.message : "Could not analyze alert."))
        .finally(() => setTriageBusy(false));
    } else if (initialTab === "ticket" && initialTicketId) {
      setTicketBusy(true);
      aiSummarizeTicket(initialTicketId)
        .then(setTicketSummary)
        .catch((err) => setError(err instanceof ApiError ? err.message : "Could not summarize ticket."))
        .finally(() => setTicketBusy(false));
    }
  }, [initialTab, initialAlertId, initialTicketId]);

  async function sendChat(text: string) {
    const q = text.trim();
    if (!q) return;
    setChatBusy(true);
    setError(null);
    setNotice(null);
    try {
      const answer = await aiChat(q);
      setChatHistory((prev) => [{ question: q, answer }, ...prev]);
      setChatInput("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "AI request failed.");
    } finally {
      setChatBusy(false);
    }
  }

  async function runTriage(e?: FormEvent) {
    if (e) e.preventDefault();
    if (!selectedAlertId) return;
    setTriageBusy(true);
    setError(null);
    setNotice(null);
    try {
      setTriage(await aiTriageAlert(selectedAlertId));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not analyze alert.");
    } finally {
      setTriageBusy(false);
    }
  }

  async function applySuggestedMitre() {
    if (!triage?.mitre_suggestion) return;
    setError(null);
    try {
      await updateAlert(triage.alert_id, {
        mitre_tactic_id: triage.mitre_suggestion.tactic_id,
        mitre_technique_id: triage.mitre_suggestion.technique_id,
        mitre_technique_name: triage.mitre_suggestion.technique,
      });
      setNotice(
        `Applied ${triage.mitre_suggestion.technique_id} (${triage.mitre_suggestion.tactic}) to alert.`,
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update alert MITRE mapping.");
    }
  }

  async function createTicketFromTriage() {
    if (!triage) return;
    setError(null);
    try {
      const created = await createTicket({
        alert_ids: [triage.alert_id],
        description:
          `AI Verdict: ${triage.verdict} (Risk ${triage.risk_score}/100)\n\n` +
          `${triage.summary}\n\nRecommended Actions:\n` +
          triage.recommended_actions.map((a) => `- ${a}`).join("\n"),
      });
      navigate(`/tickets/${created.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create ticket.");
    }
  }

  async function runTicketSummary(e?: FormEvent) {
    if (e) e.preventDefault();
    if (!selectedTicketId) return;
    setTicketBusy(true);
    setError(null);
    setNotice(null);
    try {
      setTicketSummary(await aiSummarizeTicket(selectedTicketId));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not summarize ticket.");
    } finally {
      setTicketBusy(false);
    }
  }

  async function postAiCommentToTicket() {
    if (!ticketSummary) return;
    setError(null);
    try {
      await addTicketComment(ticketSummary.ticket_id, ticketSummary.suggested_comment);
      setNotice(`Posted AI summary comment to ${ticketSummary.key}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not post comment.");
    }
  }

  async function runRuleSuggest(promptText?: string) {
    const p = (promptText ?? rulePrompt).trim();
    if (p.length < 4) return;
    if (promptText) setRulePrompt(promptText);
    setRuleBusy(true);
    setError(null);
    setNotice(null);
    try {
      setRuleDraft(await aiSuggestRule(p));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not generate detection rule.");
    } finally {
      setRuleBusy(false);
    }
  }

  async function saveGeneratedRule() {
    if (!ruleDraft) return;
    setSavingRule(true);
    setError(null);
    try {
      const saved = await createRule({
        ...ruleDraft.rule,
        enabled: true,
      });
      setNotice(`Saved AI rule "${saved.name}" (${saved.mitre_technique_id}).`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not save rule.");
    } finally {
      setSavingRule(false);
    }
  }

  return (
    <>
      <header className="page-head">
        <h1>AI Security Assistant</h1>
        {status && (
          <span className="badge st-in_progress">
            {status.mode === "external-llm" ? `LLM: ${status.model}` : "Built-in SOC AI"}
          </span>
        )}
      </header>

      <div className="toolbar">
        <div className="segmented" role="group" aria-label="AI tools">
          {([
            ["chat", "SOC Copilot Chat"],
            ["triage", "Alert Triage"],
            ["ticket", "Ticket Summary"],
            ["rule", "AI Rule Builder"],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              className={tab === key ? "seg active" : "seg"}
              onClick={() => { setTab(key); setError(null); setNotice(null); }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error && <div className="error" role="alert">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {tab === "chat" && (
        <section className="panel">
          <h2>Ask AI about your live SOC posture</h2>
          <p className="muted small">
            Questions are answered using your organization&apos;s live alerts, tickets, MITRE ATT&amp;CK coverage, events, and audit logs.
          </p>

          <div className="ai-chips">
            {CHAT_PROMPTS.map((q) => (
              <button
                key={q}
                type="button"
                className="btn ghost small"
                disabled={chatBusy}
                onClick={() => void sendChat(q)}
              >
                {q}
              </button>
            ))}
          </div>

          <form
            className="toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              void sendChat(chatInput);
            }}
          >
            <input
              type="search"
              placeholder="Ask e.g. 'What are my critical alerts or MITRE detection gaps?'"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
            />
            <button className="btn primary" type="submit" disabled={chatBusy || !chatInput.trim()}>
              {chatBusy ? "Thinking…" : "Ask AI"}
            </button>
          </form>

          {chatHistory.length === 0 ? (
            <p className="muted">Try one of the quick prompts above or type your own question.</p>
          ) : (
            <div className="ai-feed">
              {chatHistory.map((turn, idx) => (
                <div key={idx} className="ai-card">
                  <div className="ai-question">You: {turn.question}</div>
                  <p className="prewrap">{turn.answer.reply}</p>
                  {turn.answer.note && <p className="muted small">{turn.answer.note}</p>}
                  <div className="ai-highlights">
                    {turn.answer.highlights.map((h) => (
                      <span key={h} className="badge st-open">{h}</span>
                    ))}
                  </div>
                  {turn.answer.suggested_links.length > 0 && (
                    <div className="action-row" style={{ marginTop: 10 }}>
                      {turn.answer.suggested_links.map((lnk) => (
                        <Link key={lnk.to} to={lnk.to} className="btn ghost">
                          {lnk.label} &rarr;
                        </Link>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {tab === "triage" && (
        <section className="panel">
          <h2>AI Alert Triage &amp; Playbook</h2>
          <form className="toolbar" onSubmit={(e) => void runTriage(e)}>
            <select
              value={selectedAlertId}
              onChange={(e) => setSelectedAlertId(e.target.value)}
              aria-label="Select alert to analyze"
              style={{ flex: "1 1 320px" }}
            >
              {alerts.length === 0 && <option value="">No alerts available</option>}
              {alerts.map((a) => (
                <option key={a.id} value={a.id}>
                  [{a.severity.toUpperCase()}] {a.title} ({a.entity})
                </option>
              ))}
            </select>
            <button className="btn primary" type="submit" disabled={triageBusy || !selectedAlertId}>
              {triageBusy ? "Analyzing…" : "Analyze alert"}
            </button>
          </form>

          {triage && (
            <div className="ai-card">
              <div className="chart-head">
                <div>
                  <h3 style={{ margin: 0 }}>{triage.title}</h3>
                  <div className="muted small mono">
                    Entity: {triage.entity} · {triage.related_events_count} correlated events
                  </div>
                </div>
                <div className="action-row">
                  <SeverityBadge severity={triage.severity} />
                  <span className="badge st-in_progress">Risk {triage.risk_score}/100</span>
                  <span className="badge st-open">{triage.verdict}</span>
                </div>
              </div>

              <div className="bar-track" style={{ margin: "12px 0" }}>
                <div
                  className={`bar-fill ${
                    triage.risk_score >= 75
                      ? "sev-bg-critical"
                      : triage.risk_score >= 50
                        ? "sev-bg-high"
                        : "sev-bg-medium"
                  }`}
                  style={{ width: `${triage.risk_score}%` }}
                />
              </div>

              <p className="prewrap">{triage.summary}</p>
              {triage.note && <p className="muted small">{triage.note}</p>}

              {triage.mitre_suggestion && (
                <div style={{ margin: "14px 0" }}>
                  <div className="muted small" style={{ marginBottom: 4 }}>MITRE ATT&amp;CK mapping</div>
                  <MitreTag
                    tacticId={triage.mitre_suggestion.tactic_id}
                    tactic={triage.mitre_suggestion.tactic}
                    techniqueId={triage.mitre_suggestion.technique_id}
                    technique={triage.mitre_suggestion.technique}
                  />
                </div>
              )}

              <div style={{ marginTop: 14 }}>
                <div className="muted small" style={{ marginBottom: 6 }}>Recommended response steps</div>
                <ul className="ai-steps">
                  {triage.recommended_actions.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ul>
              </div>

              <div className="form-actions">
                {canEditAlerts && triage.mitre_suggestion && (
                  <button className="btn" type="button" onClick={() => void applySuggestedMitre()}>
                    Apply MITRE mapping
                  </button>
                )}
                <button className="btn primary" type="button" onClick={() => void createTicketFromTriage()}>
                  Create ticket from triage
                </button>
              </div>
            </div>
          )}
        </section>
      )}

      {tab === "ticket" && (
        <section className="panel">
          <h2>AI Incident Ticket Summary</h2>
          <form className="toolbar" onSubmit={(e) => void runTicketSummary(e)}>
            <select
              value={selectedTicketId}
              onChange={(e) => setSelectedTicketId(e.target.value)}
              aria-label="Select ticket to summarize"
              style={{ flex: "1 1 320px" }}
            >
              {tickets.length === 0 && <option value="">No tickets available</option>}
              {tickets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.key} — {t.title} ({t.status})
                </option>
              ))}
            </select>
            <button className="btn primary" type="submit" disabled={ticketBusy || !selectedTicketId}>
              {ticketBusy ? "Summarizing…" : "Summarize ticket"}
            </button>
          </form>

          {ticketSummary && (
            <div className="ai-card">
              <div className="chart-head">
                <div>
                  <div className="mono muted small">{ticketSummary.key}</div>
                  <h3 style={{ margin: 0 }}>{ticketSummary.title}</h3>
                </div>
                <span className={`badge ${ticketSummary.sla_status.startsWith("Overdue") ? "sev-critical" : "st-resolved"}`}>
                  {ticketSummary.sla_status}
                </span>
              </div>

              <p className="prewrap" style={{ marginTop: 10 }}>{ticketSummary.summary}</p>
              {ticketSummary.note && <p className="muted small">{ticketSummary.note}</p>}

              <div style={{ marginTop: 14 }}>
                <div className="muted small" style={{ marginBottom: 6 }}>Recommended next steps</div>
                <ul className="ai-steps">
                  {ticketSummary.next_steps.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ul>
              </div>

              <div style={{ marginTop: 14 }}>
                <div className="muted small" style={{ marginBottom: 6 }}>Draft analyst comment</div>
                <pre className="ai-code">{ticketSummary.suggested_comment}</pre>
              </div>

              <div className="form-actions">
                <Link className="btn ghost" to={`/tickets/${ticketSummary.ticket_id}`}>
                  Open ticket
                </Link>
                <button className="btn primary" type="button" onClick={() => void postAiCommentToTicket()}>
                  Post as ticket comment
                </button>
              </div>
            </div>
          )}
        </section>
      )}

      {tab === "rule" && (
        <section className="panel">
          <h2>AI Detection Rule Builder</h2>
          <p className="muted small">
            Describe the attack or behavior in plain English — AI generates a validated detection rule and MITRE ATT&amp;CK mapping.
          </p>

          <div className="ai-chips">
            {RULE_PROMPTS.map((p) => (
              <button
                key={p}
                type="button"
                className="btn ghost small"
                disabled={ruleBusy}
                onClick={() => void runRuleSuggest(p)}
              >
                {p}
              </button>
            ))}
          </div>

          <form
            className="toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              void runRuleSuggest();
            }}
          >
            <input
              type="search"
              placeholder="Describe what to detect (e.g. 'Alert if 5 failed logins in 60s')"
              value={rulePrompt}
              onChange={(e) => setRulePrompt(e.target.value)}
            />
            <button className="btn primary" type="submit" disabled={ruleBusy || rulePrompt.trim().length < 4}>
              {ruleBusy ? "Generating…" : "Generate rule"}
            </button>
          </form>

          {ruleDraft && (
            <div className="ai-card">
              <p className="prewrap">{ruleDraft.explanation}</p>
              {ruleDraft.note && <p className="muted small">{ruleDraft.note}</p>}

              <div className="form-grid" style={{ marginTop: 12 }}>
                <div>
                  <div className="muted small">Rule name</div>
                  <div className="alert-title">{ruleDraft.rule.name}</div>
                </div>
                <div>
                  <div className="muted small">Type &amp; severity</div>
                  <div className="action-row">
                    <span className="mono">{ruleDraft.rule.rule_type}</span>
                    <SeverityBadge severity={ruleDraft.rule.severity} />
                  </div>
                </div>
                <div>
                  <div className="muted small">Match criteria</div>
                  <div className="mono small">
                    event_type={ruleDraft.rule.event_type ?? "any"} · message_contains={ruleDraft.rule.message_contains ?? "none"}
                  </div>
                </div>
                <div>
                  <div className="muted small">MITRE ATT&amp;CK</div>
                  <div className="mono small">
                    {ruleDraft.rule.mitre_tactic_id} / {ruleDraft.rule.mitre_technique_id}
                  </div>
                </div>
              </div>

              <div className="form-actions">
                <Link
                  className="btn ghost"
                  to={`/rules?tactic=${ruleDraft.rule.mitre_tactic_id}&technique=${ruleDraft.rule.mitre_technique_id}`}
                >
                  Open in Rules page
                </Link>
                {canCreateRules ? (
                  <button
                    className="btn primary"
                    type="button"
                    disabled={savingRule}
                    onClick={() => void saveGeneratedRule()}
                  >
                    {savingRule ? "Saving…" : "Save as detection rule"}
                  </button>
                ) : (
                  <span className="muted small">Only Super Admin / Admin can save rules.</span>
                )}
              </div>
            </div>
          )}
        </section>
      )}
    </>
  );
}
