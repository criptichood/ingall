import { useEffect, useMemo, useState } from "react";
import {
  McpStatus,
  mcpDisable,
  mcpEnable,
  mcpStatus,
  mcpSuspendAccess,
  mcpSuspendSession,
} from "../api";
import { Icon, Modal, copyText, formatClock, formatRelative } from "../ui";
import { ToastTone } from "../types";

const DURATION_PRESETS: Array<[string, string]> = [
  ["900", "15 minutes"],
  ["3600", "1 hour"],
  ["28800", "8 hours"],
  ["86400", "24 hours"],
  ["604800", "7 days"],
];

function formatRemaining(ms: number): string {
  if (ms <= 0) return "expired";
  const total = Math.ceil(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function McpAccessCard({
  onNotify,
  onOpenLogs,
}: {
  onNotify: (message: string, tone?: ToastTone) => void;
  onOpenLogs?: () => void;
}) {
  const [status, setStatus] = useState<McpStatus | null>(null);
  const [grantName, setGrantName] = useState("");
  const [duration, setDuration] = useState("3600");
  const [customMinutes, setCustomMinutes] = useState("90");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmStop, setConfirmStop] = useState(false);
  const [tick, setTick] = useState(() => Date.now());

  useEffect(() => {
    let alive = true;
    const load = () => {
      void mcpStatus()
        .then((s) => {
          if (alive) setStatus(s);
        })
        .catch((err) => {
          if (alive) setError(err instanceof Error ? err.message : String(err));
        });
    };
    load();
    const id = window.setInterval(load, 2000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  useEffect(() => {
    if (!status?.active) return;
    const id = window.setInterval(() => setTick(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [status?.active]);

  const remainingMs = status?.active && status.expiresAtMs ? status.expiresAtMs - tick : 0;
  const endpoint = status?.endpoint ?? null;
  const token = status?.token ?? null;

  const cliCommand = useMemo(
    () =>
      endpoint && token
        ? `claude mcp add --transport http ingall ${endpoint} --header "Authorization: Bearer ${token}"`
        : "",
    [endpoint, token],
  );
  const jsonConfig = useMemo(
    () =>
      endpoint && token
        ? JSON.stringify(
            {
              mcpServers: {
                ingall: {
                  type: "http",
                  url: endpoint,
                  headers: { Authorization: `Bearer ${token}` },
                },
              },
            },
            null,
            2,
          )
        : "",
    [endpoint, token],
  );

  const copy = async (text: string, label: string) => {
    const ok = await copyText(text);
    onNotify(ok ? `Copied ${label}` : "Could not copy to the clipboard", ok ? "ok" : "danger");
  };

  const enable = async () => {
    if (busy) return;
    const cleanName = grantName.trim();
    if (!cleanName) {
      setError("Enter a name for this grant so you can identify which agent uses it.");
      return;
    }
    const secs = duration === "custom" ? Math.round(Number(customMinutes) * 60) : Number(duration);
    if (!Number.isFinite(secs) || secs < 60) {
      setError("Enter at least 1 minute.");
      return;
    }
    if (secs > 30 * 24 * 3600) {
      setError("Maximum grant length is 30 days.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const next = await mcpEnable(cleanName, secs);
      setStatus(next);
      onNotify(`MCP grant '${cleanName}' enabled for ${formatRemaining(secs * 1000)}`, "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onNotify(msg, "danger");
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await mcpDisable();
      setStatus(next);
      setConfirmStop(false);
      onNotify("MCP access revoked", "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
    } finally {
      setBusy(false);
    }
  };

  const toggleAccess = async (suspended: boolean) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await mcpSuspendAccess(suspended);
      setStatus(next);
      onNotify(suspended ? "MCP access suspended" : "MCP access resumed", suspended ? "warn" : "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
    } finally {
      setBusy(false);
    }
  };

  const toggleSession = async (sessionId: string, suspended: boolean) => {
    try {
      const next = await mcpSuspendSession(sessionId, suspended);
      setStatus(next);
      onNotify(suspended ? "Agent session suspended" : "Agent session resumed", "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
    }
  };

  return (
    <section className="panel settings-card mcp-card">
      <div className="panel-head">
        <div>
          <div className="panel-title">Local agent access (MCP)</div>
          <div className="panel-sub">
            Expose firewall tools to a local MCP agent over a token-protected localhost endpoint. No cloud AI
            client is embedded; your own agent decides what to ask and can only act while this grant is active.
          </div>
        </div>
        <span className={`badge ${status?.active ? "badge-ok badge-dot" : "badge-muted"}`}>
          {status?.active ? "Active" : "Off"}
        </span>
      </div>
      <div className="mcp-body">
        {!status?.active ? (
          <>
            <div className="mcp-enable-row">
              <label className="field mcp-duration-field mcp-name-field">
                <span className="field-label">Grant name (required)</span>
                <input
                  className="input"
                  type="text"
                  maxLength={64}
                  placeholder="e.g. Claude Code on laptop"
                  autoComplete="off"
                  value={grantName}
                  onChange={(e) => setGrantName(e.target.value)}
                  aria-label="MCP grant name"
                />
              </label>
              <label className="field mcp-duration-field">
                <span className="field-label">Access duration</span>
                <select
                  className="select"
                  value={duration}
                  onChange={(e) => setDuration(e.target.value)}
                  aria-label="MCP access duration"
                >
                  {DURATION_PRESETS.map(([val, label]) => (
                    <option key={val} value={val}>
                      {label}
                    </option>
                  ))}
                  <option value="custom">Custom…</option>
                </select>
              </label>
              {duration === "custom" && (
                <label className="field mcp-duration-field">
                  <span className="field-label">Minutes</span>
                  <input
                    className="input"
                    type="number"
                    min={1}
                    max={43200}
                    value={customMinutes}
                    onChange={(e) => setCustomMinutes(e.target.value)}
                  />
                </label>
              )}
              <button
                className="btn btn-primary"
                disabled={busy || !grantName.trim()}
                onClick={() => void enable()}
              >
                <Icon name="play" className="icon-sm" />
                <span>{busy ? "Enabling…" : "Enable MCP access"}</span>
              </button>
            </div>
            <div className="mcp-security-note">
              MCP can only be enabled from this page; there is no auto-enable path, CLI flag, URL handler, or
              network trigger. Binds to 127.0.0.1 only with a random in-memory bearer token, rejects browser
              origins, validates the Host header, and stops accepting connections when revoked or expired. Each
              named grant records agent sessions and tool calls in an audit log.
            </div>
          </>
        ) : (
          <>
            <div className="mcp-active-bar">
              <div className="mcp-expiry">
                <span className={`status-dot ${status.suspended ? "status-warn" : "status-ok"}`} />
                <span>
                  <strong>{status.grantName || "Unnamed grant"}</strong> ·{" "}
                  {status.suspended ? "suspended" : "active"} · expires in{" "}
                  <strong className="mono">{formatRemaining(remainingMs)}</strong>
                  {status.expiresAtMs ? ` (${new Date(status.expiresAtMs).toLocaleTimeString()})` : ""}
                </span>
              </div>
              <div className="mcp-active-actions">
                <button
                  className="btn btn-sm btn-secondary"
                  disabled={busy}
                  onClick={() => void toggleAccess(!status.suspended)}
                >
                  <Icon name={status.suspended ? "play" : "pause"} className="icon-sm" />
                  <span>{status.suspended ? "Resume access" : "Suspend access"}</span>
                </button>
                <button className="btn btn-sm btn-danger-soft" disabled={busy} onClick={() => setConfirmStop(true)}>
                  <Icon name="lock" className="icon-sm" />
                  <span>Stop and revoke token</span>
                </button>
              </div>
            </div>
            {status.suspended && (
              <div className="notice notice-warn">
                <Icon name="pause" className="icon-sm" />
                <div>
                  Access is suspended. Existing sessions and new initialization attempts are rejected until you
                  resume or revoke this grant.
                </div>
              </div>
            )}

            <div className="mcp-cred-grid">
              <div className="mcp-cred">
                <span className="mcp-cred-label">Endpoint</span>
                <code className="mcp-cred-value">{endpoint}</code>
                <button
                  type="button"
                  className="icon-btn"
                  title="Copy endpoint"
                  aria-label="Copy MCP endpoint"
                  onClick={() => endpoint && void copy(endpoint, "endpoint")}
                >
                  <Icon name="link" className="icon-sm" />
                </button>
              </div>
              <div className="mcp-cred">
                <span className="mcp-cred-label">Bearer token</span>
                <code className="mcp-cred-value">{token}</code>
                <button
                  type="button"
                  className="icon-btn"
                  title="Copy token"
                  aria-label="Copy MCP token"
                  onClick={() => token && void copy(token, "token")}
                >
                  <Icon name="link" className="icon-sm" />
                </button>
              </div>
            </div>

            <div className="mcp-config-block">
              <div className="section-label-row">
                <span className="mcp-cred-label">Connect Claude Code</span>
                <button className="btn btn-xs btn-ghost" onClick={() => void copy(cliCommand, "CLI command")}>
                  Copy command
                </button>
              </div>
              <pre className="mcp-code">{cliCommand}</pre>
              <div className="section-label-row" style={{ marginTop: 8 }}>
                <span className="mcp-cred-label">Generic MCP JSON config</span>
                <button className="btn btn-xs btn-ghost" onClick={() => void copy(jsonConfig, "JSON config")}>
                  Copy JSON
                </button>
              </div>
              <pre className="mcp-code">{jsonConfig}</pre>
            </div>

            <div className="mcp-lists">
              <div className="mcp-list-block">
                <div className="section-label-row">
                  <span className="mcp-cred-label">Connected agent sessions</span>
                  <span className="muted">{status.sessions.length}</span>
                </div>
                <div className="mcp-list-note">
                  Client names are reported by the connecting agent; compare them with the grant name above.
                </div>
                {status.sessions.length === 0 ? (
                  <div className="mcp-empty">No agent has initialized against this token yet.</div>
                ) : (
                  <div className="mcp-session-list">
                    {status.sessions.map((s) => (
                      <div className={`mcp-session ${s.suspended ? "is-suspended" : ""}`} key={s.sessionId}>
                        <div className="mcp-session-main">
                          <div className="mcp-session-name">
                            {s.clientName}
                            {s.clientVersion ? <span className="muted"> {s.clientVersion}</span> : null}
                            {s.suspended && <span className="badge badge-warn">Suspended</span>}
                          </div>
                          <div className="mcp-session-meta mono">
                            {s.callCount} call{s.callCount === 1 ? "" : "s"}
                            {s.lastTool ? ` · last: ${s.lastTool}` : ""} · seen {formatRelative(s.lastSeenMs)}
                          </div>
                        </div>
                        <button
                          className="btn btn-xs btn-secondary"
                          onClick={() => void toggleSession(s.sessionId, !s.suspended)}
                        >
                          {s.suspended ? "Resume" : "Suspend"}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div className="mcp-list-block">
                <div className="section-label-row">
                  <span className="mcp-cred-label">Recent activity</span>
                  {onOpenLogs ? (
                    <button className="btn btn-xs btn-ghost" onClick={onOpenLogs}>
                      Open full log
                    </button>
                  ) : (
                    <span className="muted">in-memory</span>
                  )}
                </div>
                {status.audit.length === 0 ? (
                  <div className="mcp-empty">No MCP activity recorded yet.</div>
                ) : (
                  <div className="mcp-audit-list">
                    {status.audit.slice(0, 8).map((a, i) => (
                      <div className="mcp-audit-row" key={`${a.tsMs}-${i}`}>
                        <span className="mono muted">{formatClock(a.tsMs)}</span>
                        <span className={`badge ${a.ok ? "badge-ok" : "badge-danger"}`}>
                          {a.ok ? "ok" : "denied"}
                        </span>
                        <span className="mcp-audit-tool">
                          {a.grantName ? `[${a.grantName}] ` : ""}
                          {a.clientName ? `${a.clientName} · ` : ""}
                          {a.tool}
                        </span>
                        <span className="mcp-audit-detail">{a.detail}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </>
        )}
        {error && <div className="notice notice-danger">{error}</div>}
      </div>

      {confirmStop && (
        <Modal
          title="Stop MCP access?"
          sub="The bearer token is revoked immediately and the local listener closes. Any agent using this token will lose access until you enable a new grant."
          icon="lock"
          tone="danger"
          onClose={() => setConfirmStop(false)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setConfirmStop(false)}>
                Cancel
              </button>
              <button className="btn btn-danger" disabled={busy} onClick={() => void stop()}>
                {busy ? "Stopping…" : "Stop and revoke"}
              </button>
            </>
          }
        />
      )}
    </section>
  );
}
