import { useEffect, useMemo, useState } from "react";
import { DaemonStatus, DiagnosticsSnapshot, McpStatus, mcpStatus } from "../api";
import { Icon, copyText, downloadTextFile, formatClock, formatRelative, formatUptime } from "../ui";
import { ToastTone } from "../types";

type LogSource = "daemon" | "mcp";

export function LogsView({
  status,
  diagnostics,
  initialSource = "daemon",
  onRefresh,
  onNotify,
}: {
  status: DaemonStatus | null;
  diagnostics: DiagnosticsSnapshot | null;
  initialSource?: LogSource;
  onRefresh: () => Promise<void>;
  onNotify: (message: string, tone?: ToastTone) => void;
}) {
  const [source, setSource] = useState<LogSource>(initialSource);
  const [search, setSearch] = useState("");
  const [busy, setBusy] = useState(false);
  const [mcp, setMcp] = useState<McpStatus | null>(null);

  useEffect(() => {
    setSource(initialSource);
  }, [initialSource]);

  useEffect(() => {
    let alive = true;
    const load = () => {
      void mcpStatus()
        .then((next) => {
          if (alive) setMcp(next);
        })
        .catch(() => {
          /* daemon/Tauri offline; leave previous status */
        });
    };
    load();
    const id = window.setInterval(load, 3000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  const lines = diagnostics?.recent_logs ?? [];
  const audit = mcp?.audit ?? [];
  const q = search.trim().toLowerCase();

  const filteredLines = useMemo(() => {
    if (!q) return lines;
    return lines.filter((line) => line.toLowerCase().includes(q));
  }, [lines, q]);

  const filteredAudit = useMemo(() => {
    if (!q) return audit;
    return audit.filter((entry) =>
      [
        entry.grantName || "",
        entry.clientName || "",
        entry.tool,
        entry.detail,
        entry.ok ? "ok" : "denied",
      ].some((s) => s.toLowerCase().includes(q)),
    );
  }, [audit, q]);

  const exportLogs = () => {
    const out = [
      "Ingall diagnostics",
      `daemon_version=${diagnostics?.daemon_version ?? status?.version ?? "unknown"}`,
      `api_version=${diagnostics?.api_version ?? status?.api_version ?? "unknown"}`,
      `uptime_secs=${diagnostics?.uptime_secs ?? status?.uptime_secs ?? 0}`,
      `journal_entries=${diagnostics?.db_journal_entries ?? 0}`,
      `active_flows=${diagnostics?.active_flows ?? 0}`,
      `pending_prompts=${diagnostics?.pending_prompts ?? 0}`,
      "",
      "recent_logs:",
      ...lines,
      "",
      "mcp_activity:",
      ...audit.map(
        (a) =>
          `${new Date(a.tsMs).toISOString()} grant=${a.grantName ?? "n/a"} agent=${a.clientName ?? "app"} action=${a.tool} result=${a.ok ? "ok" : "denied"} detail=${a.detail}`,
      ),
    ];
    downloadTextFile("ingall-diagnostics.txt", out.join("\n"), "text/plain;charset=utf-8");
    onNotify("Diagnostics and MCP activity exported (redacted)", "ok");
  };

  const copyVisible = async () => {
    const text =
      source === "daemon"
        ? filteredLines.join("\n")
        : filteredAudit
            .map(
              (a) =>
                `${new Date(a.tsMs).toISOString()} [${a.grantName ?? "n/a"}] ${a.clientName ?? "app"} ${a.tool} (${a.ok ? "ok" : "denied"}): ${a.detail}`,
            )
            .join("\n");
    const ok = await copyText(text);
    onNotify(
      ok
        ? `Copied ${source === "daemon" ? "daemon log" : "MCP activity"} to clipboard`
        : "Could not copy to clipboard",
      ok ? "ok" : "danger",
    );
  };

  const refresh = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const [_, nextMcp] = await Promise.all([onRefresh(), mcpStatus().catch(() => mcp)]);
      if (nextMcp) setMcp(nextMcp);
    } finally {
      setBusy(false);
    }
  };

  const copyDisabled = source === "daemon" ? filteredLines.length === 0 : filteredAudit.length === 0;
  const grants = mcp?.grants ?? [];
  const activeGrants = grants.filter((g) => g.active);
  const expiredGrants = grants.filter((g) => g.expired);
  const suspendedGrants = grants.filter((g) => !g.expired && g.suspended);
  const mcpState = grants.length === 0 ? "Off" : activeGrants.length > 0 ? "Active" : expiredGrants.length > 0 ? "Expired" : "Suspended";
  const mcpDot = grants.length === 0 ? "status-warn" : activeGrants.length > 0 ? "status-ok" : expiredGrants.length > 0 ? "status-danger" : "status-warn";
  const grantSummary = grants.length
    ? grants
        .map((g) => `${g.name}${g.expired ? " (expired)" : g.suspended ? " (suspended)" : ""}`)
        .join(", ")
    : "No MCP grants";

  return (
    <section className="view is-active" data-view="logs" aria-label="Logs">
      <div className="view-scroll logs-view">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Redacted daemon events and MCP agent activity. Logs never include packet payloads, credentials, or
              secrets.
            </p>
          </div>
          <div className="page-actions">
            <button className="btn btn-secondary" disabled={busy} onClick={() => void refresh()}>
              <Icon name="refresh" className={`icon-sm ${busy ? "spin" : ""}`} />
              <span>{busy ? "Refreshing…" : "Refresh"}</span>
            </button>
            <button className="btn btn-secondary" disabled={copyDisabled} onClick={() => void copyVisible()}>
              <Icon name="link" className="icon-sm" />
              <span>Copy view</span>
            </button>
            <button className="btn btn-primary" onClick={exportLogs}>
              <Icon name="download" className="icon-sm" />
              <span>Export diagnostics</span>
            </button>
          </div>
        </div>

        <div className="logs-stats">
          <div className="logs-stat">
            <span className="logs-stat-label">Daemon</span>
            <span className="logs-stat-value">
              <span className={`status-dot ${status ? "status-ok" : "status-danger"}`} />
              {status ? "Online" : "Offline"}
            </span>
            <span className="logs-stat-sub mono">
              {status
                ? `${status.capabilities.backend_name} · pid ${status.pid} · v${status.version}`
                : "ingalld unreachable"}
            </span>
          </div>
          <div className="logs-stat">
            <span className="logs-stat-label">MCP access</span>
            <span className="logs-stat-value">
              <span className={`status-dot ${mcpDot}`} />
              {mcpState}
              {grants.length > 0 ? (
                <span className="muted" style={{ fontSize: 11, fontWeight: 500 }}>
                  {activeGrants.length}/{grants.length} active
                </span>
              ) : null}
            </span>
            <span className="logs-stat-sub" title={grantSummary}>
              {grantSummary} · {suspendedGrants.length} suspended
            </span>
          </div>
          <div className="logs-stat">
            <span className="logs-stat-label">Daemon events</span>
            <span className="logs-stat-value mono">{lines.length}</span>
            <span className="logs-stat-sub mono">
              journal {diagnostics?.db_journal_entries ?? "n/a"} entries ·{" "}
              {formatUptime(diagnostics?.uptime_secs ?? status?.uptime_secs ?? 0)} uptime
            </span>
          </div>
          <div className="logs-stat">
            <span className="logs-stat-label">MCP activity</span>
            <span className="logs-stat-value mono">{audit.length}</span>
            <span className="logs-stat-sub">
              in-memory for this app session · {mcp?.sessions.length ?? 0} recorded session
              {(mcp?.sessions.length ?? 0) === 1 ? "" : "s"}
            </span>
          </div>
        </div>

        <section className="panel logs-panel">
          <div className="panel-head logs-panel-head">
            <div>
              <div className="panel-title">{source === "daemon" ? "Daemon activity" : "MCP agent activity"}</div>
              <div className="panel-sub">
                {source === "daemon"
                  ? `${filteredLines.length} of ${lines.length} event${lines.length === 1 ? "" : "s"} from ingalld`
                  : `${filteredAudit.length} of ${audit.length} action${audit.length === 1 ? "" : "s"} · which grant and agent ran what`}
              </div>
            </div>
            <div className="logs-toolbar">
              <div className="seg tabs" role="tablist" aria-label="Log source">
                <button
                  className={`seg-btn ${source === "daemon" ? "is-active" : ""}`}
                  onClick={() => setSource("daemon")}
                >
                  Daemon <span className="count">{lines.length}</span>
                </button>
                <button
                  className={`seg-btn ${source === "mcp" ? "is-active" : ""}`}
                  onClick={() => setSource("mcp")}
                >
                  MCP activity <span className="count">{audit.length}</span>
                </button>
              </div>
              <label className="search-box search-box-sm logs-search">
                <Icon name="search" className="icon-sm" />
                <input
                  id="logSearch"
                  type="search"
                  placeholder={source === "daemon" ? "Filter log lines…" : "Filter grant, agent, action…"}
                  autoComplete="off"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </label>
            </div>
          </div>

          {source === "daemon" ? (
            <div className="logs-viewer" role="log" aria-label="Daemon log">
              {filteredLines.length > 0 ? (
                filteredLines.map((line, i) => (
                  <div className="logs-line" key={`${i}-${line.slice(0, 24)}`}>
                    <span className="logs-line-num mono">{String(i + 1).padStart(3, "0")}</span>
                    <span className="logs-line-text mono">{line}</span>
                  </div>
                ))
              ) : (
                <div className="empty-state">
                  <strong>{lines.length ? "No lines match the filter" : "No log events yet"}</strong>
                  {lines.length
                    ? "Clear or change the search filter to see more."
                    : "Policy applies, blocks, and daemon events will appear here."}
                </div>
              )}
            </div>
          ) : (
            <div className="logs-viewer mcp-log-viewer" role="log" aria-label="MCP activity log">
              {filteredAudit.length > 0 ? (
                <table className="data-table data-table-compact mcp-log-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Grant</th>
                      <th>Agent (reported)</th>
                      <th>Action</th>
                      <th>Result</th>
                      <th>Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredAudit.map((entry, i) => (
                      <tr key={`${entry.tsMs}-${i}`}>
                        <td className="cell-mono muted nowrap">{formatClock(entry.tsMs)}</td>
                        <td className="nowrap">
                          {entry.grantName ? (
                            <span className="badge badge-muted">{entry.grantName}</span>
                          ) : (
                            <span className="muted">n/a</span>
                          )}
                        </td>
                        <td className="nowrap">{entry.clientName || "app"}</td>
                        <td className="cell-mono nowrap">{entry.tool}</td>
                        <td>
                          <span className={`badge ${entry.ok ? "badge-ok" : "badge-danger"}`}>
                            {entry.ok ? "ok" : "denied"}
                          </span>
                        </td>
                        <td>{entry.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="empty-state">
                  <strong>{audit.length ? "No MCP activity matches" : "No MCP activity recorded"}</strong>
                  {audit.length
                    ? "Clear or change the search filter to see more."
                    : "Agent connections and tool calls will appear here with the grant name, reported client, action, and outcome."}
                </div>
              )}
            </div>
          )}

          <div className="logs-footer">
            <span>
              {diagnostics
                ? `Daemon updated ${formatRelative(Date.now())} · MCP audit is in-memory and redacted`
                : "Waiting for ingalld"}
            </span>
            <button className="btn btn-xs btn-ghost" onClick={exportLogs}>
              <Icon name="download" className="icon-sm" />
              <span>Export .txt</span>
            </button>
          </div>
        </section>
      </div>
    </section>
  );
}
