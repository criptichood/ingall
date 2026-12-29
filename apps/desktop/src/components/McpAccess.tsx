import { useEffect, useMemo, useState } from "react";
import {
  McpGrant,
  McpStatus,
  mcpCreateGrant,
  mcpExtendGrant,
  mcpRemoveGrant,
  mcpStatus,
  mcpSuspendGrant,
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

const EXTEND_PRESETS: Array<[string, string]> = [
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

function resolveSecs(preset: string, customMinutes: string): number | null {
  const secs = preset === "custom" ? Math.round(Number(customMinutes) * 60) : Number(preset);
  if (!Number.isFinite(secs) || secs < 60 || secs > 30 * 24 * 3600) return null;
  return secs;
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
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [extendTarget, setExtendTarget] = useState<McpGrant | null>(null);
  const [extendPreset, setExtendPreset] = useState("3600");
  const [extendCustom, setExtendCustom] = useState("60");
  const [extendError, setExtendError] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<McpGrant | null>(null);
  const [tick, setTick] = useState(() => Date.now());

  useEffect(() => {
    let alive = true;
    const load = () => {
      void mcpStatus()
        .then((next) => {
          if (alive) setStatus(next);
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
    const id = window.setInterval(() => setTick(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const grants = useMemo(
    () =>
      [...(status?.grants ?? [])].sort((a, b) => {
        const rank = (g: McpGrant) => (g.active ? 0 : g.suspended ? 1 : g.expired ? 2 : 3);
        return rank(a) - rank(b) || a.createdAtMs - b.createdAtMs;
      }),
    [status?.grants],
  );
  const sessions = status?.sessions ?? [];
  const audit = status?.audit ?? [];
  const activeCount = grants.filter((g) => g.active).length;
  const existingNames = useMemo(
    () => new Set(grants.map((g) => g.name.trim().toLowerCase())),
    [grants],
  );
  const duplicateName = existingNames.has(grantName.trim().toLowerCase()) && grantName.trim().length > 0;

  const remainingMs = (g: McpGrant) => (g.expired ? 0 : g.expiresAtMs - tick);
  const endpointFor = (g: McpGrant) =>
    g.endpoint ?? (status?.port ? `http://127.0.0.1:${status.port}/mcp` : null);
  const cliCommand = (g: McpGrant) => {
    const endpoint = endpointFor(g);
    return endpoint
      ? `claude mcp add --transport http ingall-${g.name.replace(/[^a-zA-Z0-9_-]+/g, "-").toLowerCase()} ${endpoint} --header "Authorization: Bearer ${g.token}"`
      : "";
  };
  const jsonConfig = (g: McpGrant) => {
    const endpoint = endpointFor(g);
    if (!endpoint) return "";
    return JSON.stringify(
      {
        mcpServers: {
          [`ingall-${g.name.replace(/[^a-zA-Z0-9_-]+/g, "-").toLowerCase()}`]: {
            type: "http",
            url: endpoint,
            headers: { Authorization: `Bearer ${g.token}` },
          },
        },
      },
      null,
      2,
    );
  };

  const copy = async (text: string, label: string) => {
    const ok = await copyText(text);
    onNotify(ok ? `Copied ${label}` : "Could not copy to the clipboard", ok ? "ok" : "danger");
  };

  const createGrant = async () => {
    if (busy) return;
    const cleanName = grantName.trim();
    if (!cleanName) {
      setError("Enter a name for this grant so you can identify which agent uses it.");
      return;
    }
    if (duplicateName) {
      setError(`A grant named '${cleanName}' already exists. Choose another name.`);
      return;
    }
    const secs = resolveSecs(duration, customMinutes);
    if (!secs) {
      setError("Duration must be between 1 minute and 30 days.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const next = await mcpCreateGrant(cleanName, secs);
      setStatus(next);
      const created = next.grants.find((g) => g.name.toLowerCase() === cleanName.toLowerCase());
      const nextRevealed: Record<string, boolean> = {};
      next.grants.forEach((g) => {
        nextRevealed[g.grantId] = created ? g.grantId === created.grantId : false;
      });
      setRevealed(nextRevealed);
      setGrantName("");
      onNotify(`MCP grant '${cleanName}' created for ${formatRemaining(secs * 1000)}`, "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onNotify(msg, "danger");
    } finally {
      setBusy(false);
    }
  };

  const toggleGrantSuspend = async (g: McpGrant) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await mcpSuspendGrant(g.grantId, !g.suspended);
      setStatus(next);
      onNotify(
        !g.suspended ? `Grant '${g.name}' suspended` : `Grant '${g.name}' resumed`,
        !g.suspended ? "warn" : "ok",
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
    } finally {
      setBusy(false);
    }
  };

  const extendGrant = async () => {
    if (!extendTarget || busy) return;
    const secs = resolveSecs(extendPreset, extendCustom);
    if (!secs) {
      setExtendError("Extension must be between 1 minute and 30 days.");
      return;
    }
    setBusy(true);
    setExtendError(null);
    try {
      const next = await mcpExtendGrant(extendTarget.grantId, secs);
      setStatus(next);
      onNotify(
        `Extended grant '${extendTarget.name}' by ${formatRemaining(secs * 1000)}`,
        "ok",
      );
      setExtendTarget(null);
    } catch (err) {
      setExtendError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const removeGrant = async () => {
    if (!removeTarget || busy) return;
    setBusy(true);
    setError(null);
    try {
      const target = removeTarget;
      const next = await mcpRemoveGrant(target.grantId);
      setStatus(next);
      setRevealed((prev) => {
        const copyMap = { ...prev };
        delete copyMap[target.grantId];
        return copyMap;
      });
      setRemoveTarget(null);
      onNotify(`Grant '${target.name}' removed and token revoked`, "ok");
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

  const grantSessions = (grantId: string) => sessions.filter((s) => s.grantId === grantId);

  return (
    <section className="panel settings-card mcp-card">
      <div className="panel-head">
        <div>
          <div className="panel-title">MCP grants</div>
          <div className="panel-sub">
            Create one named grant per agent. Each grant has its own token, expiry, and suspend/remove
            controls, and can be extended without changing the token.
          </div>
        </div>
        <span className={`badge ${grants.length ? "badge-ok badge-dot" : "badge-muted"}`}>
          {grants.length
            ? `${activeCount} active · ${grants.length} grant${grants.length === 1 ? "" : "s"}`
            : "Off"}
        </span>
      </div>
      <div className="mcp-body">
        <div className="mcp-create-box">
          <div className="mcp-enable-row">
            <label className="field mcp-duration-field mcp-name-field">
              <span className="field-label">Grant name (required)</span>
              <input
                className="input"
                type="text"
                maxLength={64}
                placeholder="e.g. OpenCode, Antigravity, Claude Code"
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
              <label className="field mcp-duration-field mcp-custom-field">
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
              disabled={busy || !grantName.trim() || duplicateName}
              onClick={() => void createGrant()}
            >
              <Icon name="plus" className="icon-sm" />
              <span>{busy ? "Creating…" : "Create grant"}</span>
            </button>
          </div>
          {duplicateName && (
            <div className="field-hint" style={{ color: "var(--warn)" }}>
              A grant with this name already exists. Choose a different name.
            </div>
          )}
          <div className="mcp-security-note">
            MCP is off unless at least one grant exists. Can only be created here; no auto-enable path, CLI flag,
            URL handler, or network trigger. Listener binds 127.0.0.1 only. Tokens are random, held in memory,
            required on every request, and rejected on browser origins or non-local Host headers. Expiry suspends
            access for that grant without deleting its token; extend it to resume with the same configuration.
          </div>
        </div>

        <div className="mcp-grant-summary">
          <span className="mono muted">
            Listener: {status?.port ? `127.0.0.1:${status.port}` : "stopped"}
          </span>
          <span className="muted">
            {grants.length} / 20 grants · {sessions.length} session{sessions.length === 1 ? "" : "s"} ·{" "}
            {audit.length} activity event{audit.length === 1 ? "" : "s"}
          </span>
        </div>

        {grants.length === 0 ? (
          <div className="mcp-empty mcp-empty-box">
            No MCP grants yet. Create a named grant above, copy its configuration while revealed, then click
            Done to hide the credentials.
          </div>
        ) : (
          <div className="mcp-grant-list">
            {grants.map((g) => {
              const endpoint = endpointFor(g);
              const cmd = cliCommand(g);
              const cfg = jsonConfig(g);
              const isRevealed = Boolean(revealed[g.grantId]);
              const gSessions = grantSessions(g.grantId);
              return (
                <div
                  key={g.grantId}
                  className={`mcp-grant-card ${g.active ? "is-active" : g.expired ? "is-expired" : "is-suspended"}`}
                >
                  <div className="mcp-grant-head">
                    <div className="mcp-grant-title">
                      <span
                        className={`status-dot ${
                          g.active ? "status-ok" : g.expired ? "status-danger" : "status-warn"
                        }`}
                      />
                      <span className="mcp-grant-name">{g.name}</span>
                      <span
                        className={`badge ${
                          g.active
                            ? "badge-ok badge-dot"
                            : g.expired
                              ? "badge-danger"
                              : "badge-warn"
                        }`}
                      >
                        {g.active ? "Active" : g.expired ? "Expired" : "Suspended"}
                      </span>
                      <span className="muted mcp-grant-sessions">
                        {gSessions.length} session{gSessions.length === 1 ? "" : "s"}
                      </span>
                    </div>
                    <div className="mcp-grant-actions">
                      <button
                        className="btn btn-xs btn-secondary"
                        onClick={() => {
                          setExtendPreset("3600");
                          setExtendCustom("60");
                          setExtendError(null);
                          setExtendTarget(g);
                        }}
                      >
                        <Icon name="clock" className="icon-sm" />
                        <span>Extend time</span>
                      </button>
                      {!g.expired && (
                        <button
                          className="btn btn-xs btn-secondary"
                          disabled={busy}
                          onClick={() => void toggleGrantSuspend(g)}
                        >
                          <Icon name={g.suspended ? "play" : "pause"} className="icon-sm" />
                          <span>{g.suspended ? "Resume" : "Suspend"}</span>
                        </button>
                      )}
                      <button
                        className="btn btn-xs btn-danger-soft"
                        onClick={() => setRemoveTarget(g)}
                      >
                        <Icon name="trash" className="icon-sm" />
                        <span>Remove</span>
                      </button>
                    </div>
                  </div>

                  <div className="mcp-grant-meta">
                    {g.active ? (
                      <>
                        Expires in <strong className="mono">{formatRemaining(remainingMs(g))}</strong> (
                        {new Date(g.expiresAtMs).toLocaleTimeString()})
                      </>
                    ) : g.expired ? (
                      <>
                        Expired {formatRelative(g.expiresAtMs)}. Token and configuration are kept; extend time to
                        resume access without reconfiguring the agent.
                      </>
                    ) : (
                      <>
                        Suspended by you. Expires in{" "}
                        <strong className="mono">{formatRemaining(remainingMs(g))}</strong> when resumed.
                      </>
                    )}
                  </div>

                  {g.active && isRevealed && (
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
                        <code className="mcp-cred-value">{g.token}</code>
                        <button
                          type="button"
                          className="icon-btn"
                          title="Copy token"
                          aria-label="Copy MCP token"
                          onClick={() => void copy(g.token, "token")}
                        >
                          <Icon name="link" className="icon-sm" />
                        </button>
                      </div>
                    </div>
                  )}

                  {!g.active ? (
                    <div className="mcp-cred-hidden">
                      <div className="mcp-cred-hidden-copy">
                        <Icon name="lock" className="icon-sm" />
                        <div>
                          <strong>Credentials locked while {g.expired ? "expired" : "suspended"}</strong>
                          <span>
                            Extend or resume this grant to reveal the endpoint, token, and copyable config.
                          </span>
                        </div>
                      </div>
                    </div>
                  ) : isRevealed ? (
                    <div className="mcp-config-block">
                      <div className="section-label-row">
                        <span className="mcp-cred-label">Connect Claude Code</span>
                        <button className="btn btn-xs btn-ghost" onClick={() => void copy(cmd, "CLI command")}>
                          Copy command
                        </button>
                      </div>
                      <pre className="mcp-code">{cmd}</pre>
                      <div className="section-label-row" style={{ marginTop: 8 }}>
                        <span className="mcp-cred-label">Generic MCP JSON config</span>
                        <button className="btn btn-xs btn-ghost" onClick={() => void copy(cfg, "JSON config")}>
                          Copy JSON
                        </button>
                      </div>
                      <pre className="mcp-code">{cfg}</pre>
                      <div className="mcp-cred-done">
                        <span className="muted">Copy what you need, then hide credentials.</span>
                        <button
                          className="btn btn-sm btn-secondary"
                          onClick={() =>
                            setRevealed((prev) => ({ ...prev, [g.grantId]: false }))
                          }
                        >
                          <Icon name="check" className="icon-sm" />
                          <span>Done, hide credentials</span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="mcp-cred-hidden">
                      <div className="mcp-cred-hidden-copy">
                        <Icon name="lock" className="icon-sm" />
                        <div>
                          <strong>Credentials hidden</strong>
                          <span>
                            Endpoint, token, and copyable config are concealed for privacy.
                          </span>
                        </div>
                      </div>
                      <button
                        className="btn btn-sm btn-secondary"
                        onClick={() =>
                          setRevealed((prev) => ({ ...prev, [g.grantId]: true }))
                        }
                      >
                        <Icon name="eye" className="icon-sm" />
                        <span>Reveal</span>
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        <div className="mcp-lists">
          <div className="mcp-list-block">
            <div className="section-label-row">
              <span className="mcp-cred-label">Connected agent sessions</span>
              <span className="muted">{sessions.length}</span>
            </div>
            <div className="mcp-list-note">
              Client names are reported by the connecting agent. Grant names are chosen by you.
            </div>
            {sessions.length === 0 ? (
              <div className="mcp-empty">No agent has initialized against any grant yet.</div>
            ) : (
              <div className="mcp-session-list">
                {sessions.map((s) => (
                  <div className={`mcp-session ${s.suspended ? "is-suspended" : ""}`} key={s.sessionId}>
                    <div className="mcp-session-main">
                      <div className="mcp-session-name">
                        <span className="badge badge-muted">{s.grantName}</span>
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
            {audit.length === 0 ? (
              <div className="mcp-empty">No MCP activity recorded yet.</div>
            ) : (
              <div className="mcp-audit-list">
                {audit.slice(0, 8).map((a, i) => (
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
        {error && <div className="notice notice-danger">{error}</div>}
      </div>

      {extendTarget && (
        <Modal
          title={`Extend grant “${extendTarget.name}”`}
          sub="Adds time to this grant only and keeps the same token, name, and sessions. If the grant already expired, access resumes immediately."
          icon="clock"
          tone="accent"
          onClose={() => {
            if (!busy) setExtendTarget(null);
          }}
          footer={
            <>
              <button
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => setExtendTarget(null)}
              >
                Cancel
              </button>
              <button className="btn btn-primary" disabled={busy} onClick={() => void extendGrant()}>
                {busy ? "Extending…" : "Extend grant"}
              </button>
            </>
          }
        >
          <div className="mcp-extend-form">
            <label className="field">
              <span className="field-label">Add time</span>
              <select
                className="select"
                value={extendPreset}
                onChange={(e) => setExtendPreset(e.target.value)}
                aria-label="Extension duration"
              >
                {EXTEND_PRESETS.map(([val, label]) => (
                  <option key={val} value={val}>
                    {label}
                  </option>
                ))}
                <option value="custom">Custom…</option>
              </select>
            </label>
            {extendPreset === "custom" && (
              <label className="field">
                <span className="field-label">Minutes</span>
                <input
                  className="input"
                  type="number"
                  min={1}
                  max={43200}
                  value={extendCustom}
                  onChange={(e) => setExtendCustom(e.target.value)}
                />
              </label>
            )}
            <div className="mcp-extend-note">
              Current status:{" "}
              {extendTarget.expired
                ? "expired"
                : extendTarget.suspended
                  ? `suspended, expires ${new Date(extendTarget.expiresAtMs).toLocaleString()}`
                  : `active, expires ${new Date(extendTarget.expiresAtMs).toLocaleString()}`}
            </div>
            {extendError && <div className="notice notice-danger">{extendError}</div>}
          </div>
        </Modal>
      )}

      {removeTarget && (
        <Modal
          title={`Remove grant “${removeTarget.name}”?`}
          sub="This revokes that grant's token immediately and disconnects its sessions. Other grants and the audit history are kept."
          icon="alert"
          tone="danger"
          onClose={() => {
            if (!busy) setRemoveTarget(null);
          }}
          footer={
            <>
              <button
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => setRemoveTarget(null)}
              >
                Cancel
              </button>
              <button className="btn btn-danger" disabled={busy} onClick={() => void removeGrant()}>
                {busy ? "Removing…" : "Remove grant"}
              </button>
            </>
          }
        />
      )}
    </section>
  );
}
