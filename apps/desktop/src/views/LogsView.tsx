import { useMemo, useState } from "react";
import { DaemonStatus, DiagnosticsSnapshot } from "../api";
import { Icon, copyText, downloadTextFile, formatRelative, formatUptime } from "../ui";
import { ToastTone } from "../types";

export function LogsView({
  status,
  diagnostics,
  onRefresh,
  onNotify,
}: {
  status: DaemonStatus | null;
  diagnostics: DiagnosticsSnapshot | null;
  onRefresh: () => Promise<void>;
  onNotify: (message: string, tone?: ToastTone) => void;
}) {
  const [search, setSearch] = useState("");
  const [busy, setBusy] = useState(false);
  const lines = diagnostics?.recent_logs ?? [];
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return lines;
    return lines.filter((line) => line.toLowerCase().includes(q));
  }, [lines, search]);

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
    ];
    downloadTextFile("ingall-diagnostics.txt", out.join("\n"), "text/plain;charset=utf-8");
    onNotify("Diagnostics exported to your downloads folder (redacted)", "ok");
  };

  const copyAll = async () => {
    const ok = await copyText(lines.join("\n"));
    onNotify(ok ? "Log copied to clipboard" : "Could not copy log", ok ? "ok" : "danger");
  };

  const refresh = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="view is-active" data-view="logs" aria-label="Logs">
      <div className="view-scroll logs-view">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Redacted daemon activity from ingalld. Logs never include packet payloads, credentials, or secrets.
            </p>
          </div>
          <div className="page-actions">
            <button className="btn btn-secondary" disabled={busy} onClick={() => void refresh()}>
              <Icon name="refresh" className={`icon-sm ${busy ? "spin" : ""}`} />
              <span>{busy ? "Refreshing…" : "Refresh"}</span>
            </button>
            <button className="btn btn-secondary" disabled={!lines.length} onClick={() => void copyAll()}>
              <Icon name="link" className="icon-sm" />
              <span>Copy log</span>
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
              {status ? `${status.capabilities.backend_name} · pid ${status.pid}` : "ingalld unreachable"}
            </span>
          </div>
          <div className="logs-stat">
            <span className="logs-stat-label">Version</span>
            <span className="logs-stat-value mono">{diagnostics?.daemon_version ?? status?.version ?? "n/a"}</span>
            <span className="logs-stat-sub mono">API {diagnostics?.api_version ?? status?.api_version ?? "n/a"}</span>
          </div>
          <div className="logs-stat">
            <span className="logs-stat-label">Uptime</span>
            <span className="logs-stat-value mono">
              {formatUptime(diagnostics?.uptime_secs ?? status?.uptime_secs ?? 0)}
            </span>
            <span className="logs-stat-sub">
              {diagnostics?.pending_prompts ?? 0} pending prompt
              {(diagnostics?.pending_prompts ?? 0) === 1 ? "" : "s"}
            </span>
          </div>
          <div className="logs-stat">
            <span className="logs-stat-label">Events in buffer</span>
            <span className="logs-stat-value mono">{lines.length}</span>
            <span className="logs-stat-sub mono">
              journal {diagnostics?.db_journal_entries ?? "n/a"} entries
            </span>
          </div>
        </div>

        <section className="panel logs-panel">
          <div className="panel-head">
            <div>
              <div className="panel-title">Daemon activity</div>
              <div className="panel-sub">
                {filtered.length} of {lines.length} event{lines.length === 1 ? "" : "s"}
                {diagnostics?.recent_logs?.length
                  ? " · newest entries are appended by ingalld"
                  : ""}
              </div>
            </div>
            <label className="search-box search-box-sm logs-search">
              <Icon name="search" className="icon-sm" />
              <input
                id="logSearch"
                type="search"
                placeholder="Filter log lines…"
                autoComplete="off"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
          </div>
          <div className="logs-viewer" role="log" aria-label="Daemon log">
            {filtered.length > 0 ? (
              filtered.map((line, i) => (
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
          <div className="logs-footer">
            <span>
              {diagnostics ? `Updated ${formatRelative(Date.now())} · redacted output` : "Waiting for ingalld"}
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
