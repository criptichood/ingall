import { useEffect, useState } from "react";
import {
  DaemonSettings,
  DaemonStatus,
  DiagnosticsSnapshot,
  NativeFirewallStatus,
  RuleAction,
} from "../api";
import { Icon, Modal, downloadTextFile, formatUptime } from "../ui";
import { ToastTone } from "../types";
import { McpAccessCard } from "../components/McpAccess";

const NATIVE_MODE_COPY: Record<DaemonSettings["native_firewall_mode"], string> = {
  observe: "Read-only inventory of native firewall rules. Ingall never changes them.",
  coexist:
    "Ingall owns only its tagged rules and journals them. Native, VPN, and Docker rules are left untouched. Recommended.",
  manage:
    "Ingall becomes the single policy owner for the firewall. Existing rules are snapshotted and can be rolled back. Use with care.",
};

export function SettingsView({
  status,
  settings,
  nativeFw,
  diagnostics,
  theme,
  showRates,
  onThemeChange,
  onShowRatesChange,
  onSaveSettings,
  onClearAlerts,
  onRefresh,
  onNotify,
  onInstallProtection,
}: {
  status: DaemonStatus | null;
  settings: DaemonSettings | null;
  nativeFw: NativeFirewallStatus | null;
  diagnostics: DiagnosticsSnapshot | null;
  theme: "dark" | "light";
  showRates: boolean;
  onThemeChange: (t: "dark" | "light") => void;
  onShowRatesChange: (v: boolean) => void;
  onSaveSettings: (s: DaemonSettings) => Promise<void>;
  onClearAlerts: () => Promise<void>;
  onRefresh: () => Promise<void>;
  onNotify: (message: string, tone?: ToastTone) => void;
  /** macOS: open the bundled Installer package to (re)install the root daemon. */
  onInstallProtection?: () => Promise<void>;
}) {
  const [base, setBase] = useState<DaemonSettings | null>(settings);
  const [draft, setDraft] = useState<DaemonSettings | null>(settings);
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [showLogs, setShowLogs] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setBase((prevBase) => {
      setDraft((prevDraft) => {
        if (!prevBase || !prevDraft || JSON.stringify(prevDraft) === JSON.stringify(prevBase)) {
          return settings;
        }
        return prevDraft;
      });
      return settings;
    });
  }, [settings]);

  if (!settings || !draft) {
    return (
      <section className="view is-active" data-view="settings" aria-label="Settings">
        <div className="view-scroll">
          <div className="panel">
            <div className="empty-state">
              <strong>Daemon offline</strong>
              Start <code>ingalld</code> to view and edit settings.
            </div>
          </div>
        </div>
      </section>
    );
  }

  const dirty = base !== null && JSON.stringify(draft) !== JSON.stringify(base);
  const update = (patch: Partial<DaemonSettings>) => setDraft((prev) => (prev ? { ...prev, ...patch } : prev));

  const save = async () => {
    if (!dirty || busy) return;
    setBusy(true);
    try {
      await onSaveSettings(draft);
      setBase(draft);
      onNotify("Settings saved", "ok");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setBusy(false);
    }
  };

  const discard = () => setDraft(base ? { ...base } : null);

  const caps = status?.capabilities;

  const capRow = (label: string, ok: boolean, yesText = "Supported", noText = "Unavailable") => (
    <div className="capability-row">
      <span>{label}</span>
      <span className={ok ? "is-yes" : "is-no"}>
        <Icon name={ok ? "check" : "x"} className="icon-sm" />
        {ok ? yesText : noText}
      </span>
    </div>
  );

  const retentionOptions = Array.from(
    new Set([7, 30, 90, 365, Number(draft.retention_days) || 30]),
  ).sort((a, b) => a - b);

  const exportDiagnostics = () => {
    const lines = [
      `Ingall diagnostics`,
      `daemon_version=${diagnostics?.daemon_version ?? status?.version ?? "unknown"}`,
      `api_version=${diagnostics?.api_version ?? status?.api_version ?? "unknown"}`,
      `uptime_secs=${diagnostics?.uptime_secs ?? status?.uptime_secs ?? 0}`,
      `journal_entries=${diagnostics?.db_journal_entries ?? 0}`,
      `active_flows=${diagnostics?.active_flows ?? 0}`,
      `pending_prompts=${diagnostics?.pending_prompts ?? 0}`,
      ``,
      `recent_logs:`,
      ...(diagnostics?.recent_logs ?? []),
    ];
    downloadTextFile("ingall-diagnostics.txt", lines.join("\n"), "text/plain;charset=utf-8");
    onNotify("Diagnostics exported to your downloads folder (redacted)", "ok");
  };

  return (
    <section className="view is-active" data-view="settings" aria-label="Settings">
      <div className="view-scroll">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Global behavior, appearance, native firewall coexistence, and data retention.
            </p>
          </div>
          <div className="page-actions">
            <button className="btn btn-ghost" onClick={() => void onRefresh()}>
              <Icon name="refresh" className="icon-sm" />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        <div className="settings-grid">
          {/* ---- Protection ---- */}
          <section className="settings-card">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name="shield" />
              </span>
              <div>
                <div className="settings-card-title">Protection</div>
                <div className="settings-card-sub">Defaults that apply to every app</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="setting-row">
                <div>
                  <div className="setting-label">Default action for unmatched traffic</div>
                  <div className="setting-desc">
                    Used when no rule matches a connection. “Ask” times out to block.
                  </div>
                </div>
                <div className="setting-control">
                  <select
                    className="select"
                    aria-label="Default action for unmatched traffic"
                    value={draft.default_policy}
                    onChange={(e) => update({ default_policy: e.target.value as RuleAction })}
                  >
                    <option value="ask">Ask</option>
                    <option value="allow">Allow</option>
                    <option value="block">Block</option>
                  </select>
                </div>
              </div>
              <div className="setting-row">
                <div>
                  <div className="setting-label">Mode</div>
                  <div className="setting-desc">
                    Panic mode is controlled from the header and always requires confirmation.
                  </div>
                </div>
                <div className="setting-control">
                  <span className={`badge ${draft.panic_mode ? "badge-danger" : "badge-ok"} badge-dot`}>
                    {draft.panic_mode ? "Panic mode" : "Normal"}
                  </span>
                </div>
              </div>
            </div>
          </section>

          {/* ---- Appearance ---- */}
          <section className="settings-card">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name={theme === "dark" ? "moon" : "sun"} />
              </span>
              <div>
                <div className="settings-card-title">Appearance</div>
                <div className="settings-card-sub">How Ingall looks on this screen</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="setting-row">
                <div>
                  <div className="setting-label">Theme</div>
                  <div className="setting-desc">
                    Dark is designed for dim rooms and long sessions. Light follows the system appearance.
                  </div>
                </div>
                <div className="setting-control">
                  <div className="seg" role="radiogroup" aria-label="Theme">
                    <button
                      type="button"
                      className={`seg-btn ${theme === "dark" ? "is-active" : ""}`}
                      onClick={() => onThemeChange("dark")}
                    >
                      Dark
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${theme === "light" ? "is-active" : ""}`}
                      onClick={() => onThemeChange("light")}
                    >
                      Light
                    </button>
                  </div>
                </div>
              </div>
              <div className="setting-row">
                <div>
                  <div className="setting-label">Show live rates in the header</div>
                  <div className="setting-desc">Display download and upload speed in the top bar.</div>
                </div>
                <div className="setting-control">
                  <label className="switch switch-accent">
                    <input
                      type="checkbox"
                      checked={showRates}
                      onChange={(e) => onShowRatesChange(e.target.checked)}
                      aria-label="Show live rates in the header"
                    />
                    <span className="switch-track" />
                  </label>
                </div>
              </div>
            </div>
          </section>

          {/* ---- Enforcement ---- */}
          <section className="settings-card">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name="lock" />
              </span>
              <div>
                <div className="settings-card-title">Enforcement</div>
                <div className="settings-card-sub">Panic mode and backend capabilities</div>
              </div>
            </div>
            <div className="settings-card-body">
              {status?.capabilities.os === "macos" && onInstallProtection && (
                <div className="setting-row">
                  <div>
                    <div className="setting-label">Background protection (root daemon)</div>
                    <div className="setting-desc">
                      {status.capabilities.live_packet_enforcement
                        ? `Active: ${status.capabilities.backend_name}. Re-run the bundled Installer package to update or repair the privileged daemon (asks for your administrator password).`
                        : `Not enforcing (${status.capabilities.backend_name}). Install or repair the privileged daemon through the macOS Installer.`}
                    </div>
                  </div>
                  <div className="setting-control">
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      onClick={() => void onInstallProtection()}
                    >
                      <Icon name="shield" className="icon-sm" />
                      <span>Update / repair protection…</span>
                    </button>
                  </div>
                </div>
              )}
              <div className="setting-row">
                <div>
                  <div className="setting-label">Panic mode keeps loopback IPC</div>
                  <div className="setting-desc">Allow 127.0.0.1 and ::1 so local tools keep working during a panic.</div>
                </div>
                <div className="setting-control">
                  <label className="switch switch-accent">
                    <input
                      type="checkbox"
                      checked={draft.panic_allow_loopback}
                      onChange={(e) => update({ panic_allow_loopback: e.target.checked })}
                      aria-label="Exempt loopback IPC during panic mode"
                    />
                    <span className="switch-track" />
                  </label>
                </div>
              </div>
              <div className="setting-row">
                <div>
                  <div className="setting-label">Panic mode keeps DHCP / NDP</div>
                  <div className="setting-desc">Leave network configuration alive while blocking everything else.</div>
                </div>
                <div className="setting-control">
                  <label className="switch switch-accent">
                    <input
                      type="checkbox"
                      checked={draft.panic_allow_dhcp_ndp}
                      onChange={(e) => update({ panic_allow_dhcp_ndp: e.target.checked })}
                      aria-label="Exempt DHCP / NDP during panic mode"
                    />
                    <span className="switch-track" />
                  </label>
                </div>
              </div>
              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">This backend can do</div>
                  <div className="setting-desc">
                    Reported by <code>ingalld</code> at startup
                    {status ? ` (${status.capabilities.backend_name} on ${status.capabilities.os})` : ""}: read-only.
                  </div>
                </div>
                <div className="capability-list">
                  {capRow(
                    "TCP / UDP · IPv4 / IPv6",
                    Boolean(caps && caps.tcp_v4 && caps.tcp_v6 && caps.udp_v4 && caps.udp_v6),
                  )}
                  {capRow(
                    "Inbound and outbound directions",
                    Boolean(caps && caps.direction_inbound && caps.direction_outbound),
                  )}
                  {capRow("Existing-flow revoke", Boolean(caps?.existing_flow_revoke))}
                  {capRow("Per-app byte accounting", Boolean(caps?.byte_accounting))}
                  {capRow("Process attribution", Boolean(caps?.process_attribution))}
                  {capRow("Native firewall observe", Boolean(caps?.native_firewall_observe))}
                  {capRow("Native firewall coexist", Boolean(caps?.native_firewall_coexist))}
                  {capRow("Listening-port observe", Boolean(caps?.listening_ports_observe))}
                  {capRow(
                    "Live kernel packet enforcement",
                    Boolean(status?.capabilities.live_packet_enforcement),
                    "Active",
                    "Observe & bridge mode",
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* ---- Prompts ---- */}
          <section className="settings-card">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name="bell" />
              </span>
              <div>
                <div className="settings-card-title">Prompts &amp; notifications</div>
                <div className="settings-card-sub">What happens when an app asks for access</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">Prompt timeout</div>
                  <div className="setting-desc">
                    If you do not answer, the connection is blocked after this many seconds.
                  </div>
                </div>
                <div className="range-row">
                  <input
                    className="range"
                    type="range"
                    min={5}
                    max={120}
                    step={5}
                    value={draft.prompt_timeout_secs}
                    onChange={(e) => update({ prompt_timeout_secs: Number(e.target.value) })}
                    aria-label="Prompt timeout seconds"
                  />
                  <span className="range-value">{draft.prompt_timeout_secs}s</span>
                </div>
              </div>
              <div className="setting-row">
                <div>
                  <div className="setting-label">Pending prompts</div>
                  <div className="setting-desc">
                    {diagnostics?.pending_prompts
                      ? `${diagnostics.pending_prompts} prompt(s) waiting for an answer right now.`
                      : "No prompts are waiting for an answer."}
                  </div>
                </div>
                <div className="setting-control">
                  <span
                    className={`badge ${diagnostics?.pending_prompts ? "badge-warn" : "badge-muted"} badge-dot`}
                  >
                    {diagnostics?.pending_prompts ?? 0} pending
                  </span>
                </div>
              </div>
            </div>
          </section>

          {/* ---- Native firewall ---- */}
          <section className="settings-card">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name="globe" />
              </span>
              <div>
                <div className="settings-card-title">Native firewall</div>
                <div className="settings-card-sub">Coexistence with the OS firewall and PF</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">Integration mode</div>
                  <div className="setting-desc">{NATIVE_MODE_COPY[draft.native_firewall_mode]}</div>
                </div>
                <div className="seg" role="radiogroup" aria-label="Native firewall mode">
                  {(["observe", "coexist", "manage"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={`seg-btn ${draft.native_firewall_mode === m ? "is-active" : ""}`}
                      onClick={() => update({ native_firewall_mode: m })}
                    >
                      {m.charAt(0).toUpperCase() + m.slice(1)}
                    </button>
                  ))}
                </div>
              </div>

              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">Observed native state</div>
                  <div className="setting-desc">
                    Read-only inventory. Ingall never edits rules it does not own.
                  </div>
                </div>
                {nativeFw ? (
                  <>
                    <div className="capability-list">
                      <div className="capability-row">
                        <span>Application Firewall (ALF)</span>
                        <span className={nativeFw.alf_enabled === false ? "is-no" : "is-yes"}>
                          <Icon name={nativeFw.alf_enabled === false ? "x" : "check"} className="icon-sm" />
                          {nativeFw.alf_enabled === null
                            ? "Unknown"
                            : nativeFw.alf_enabled
                              ? "On"
                              : "Off"}
                        </span>
                      </div>
                      <div className="capability-row">
                        <span>PF firewall</span>
                        <span className={nativeFw.pf_accessible ? "is-yes" : "is-no"}>
                          <Icon name={nativeFw.pf_accessible ? "check" : "x"} className="icon-sm" />
                          {nativeFw.pf_accessible ? "Accessible" : "Not accessible"}
                        </span>
                      </div>
                      <div className="capability-row">
                        <span>Network Extension</span>
                        <span className={nativeFw.extension_activated ? "is-yes" : "is-no"}>
                          <Icon name={nativeFw.extension_activated ? "check" : "x"} className="icon-sm" />
                          {nativeFw.extension_activated ? "Activated" : "Not activated"}
                        </span>
                      </div>
                    </div>
                    {nativeFw.notes.length > 0 && (
                      <div className="inspector-note">{nativeFw.notes.join(" · ")}</div>
                    )}
                  </>
                ) : (
                  <div className="inspector-note">Native firewall inventory is unavailable while ingalld is offline.</div>
                )}
              </div>

              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">Native rules</div>
                  <div className="setting-desc">
                    {nativeFw
                      ? `${nativeFw.rules.length} rules observed · ${nativeFw.rules.filter((r) => r.ingall_owned).length} owned by Ingall`
                      : "Waiting for ingalld…"}
                  </div>
                </div>
                <div className="native-rule-list">
                  {(nativeFw?.rules ?? []).map((r, i) => (
                    <div className="native-rule" key={i}>
                      <div style={{ minWidth: 0 }}>
                        <div className="cell-title" title={r.target}>
                          {r.target}
                        </div>
                        <div className="cell-sub" title={`${r.source} · ${r.owner}`}>
                          {r.source} · {r.owner} · {r.action}
                        </div>
                      </div>
                      {r.ingall_owned ? (
                        <span className="badge badge-accent">Ingall-owned</span>
                      ) : (
                        <span className="badge badge-muted">Native</span>
                      )}
                    </div>
                  ))}
                  {nativeFw && nativeFw.rules.length === 0 && (
                    <div className="inspector-note">No native rules were reported.</div>
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* ---- Data & retention ---- */}
          <section className="settings-card">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name="chart" />
              </span>
              <div>
                <div className="settings-card-title">Data &amp; retention</div>
                <div className="settings-card-sub">What is stored locally, and for how long</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="setting-row">
                <div>
                  <div className="setting-label">Keep history for</div>
                  <div className="setting-desc">
                    Blocked events and usage rollups older than this are deleted.
                  </div>
                </div>
                <div className="setting-control">
                  <select
                    className="select"
                    aria-label="History retention"
                    value={String(draft.retention_days)}
                    onChange={(e) => update({ retention_days: Number(e.target.value) })}
                  >
                    {retentionOptions.map((d) => (
                      <option key={d} value={String(d)}>
                        {d === 365 ? "1 year" : `${d} days`}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="setting-row">
                <div>
                  <div className="setting-label">Blocked alert history</div>
                  <div className="setting-desc">
                    Clear every recorded blocked event. Rules and app permissions are kept.
                  </div>
                </div>
                <div className="setting-control">
                  <button className="btn btn-sm btn-danger-soft" onClick={() => setConfirmClear(true)}>
                    <Icon name="trash" className="icon-sm" />
                    <span>Clear alerts</span>
                  </button>
                </div>
              </div>
              <div className="setting-row">
                <div>
                  <div className="setting-label">Local database</div>
                  <div className="setting-desc mono" style={{ fontSize: 10.5 }}>
                    ingalld SQLite (WAL) · journal {diagnostics?.db_journal_entries ?? "n/a"} entries
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* ---- Diagnostics ---- */}
          <section className="settings-card">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name="terminal" />
              </span>
              <div>
                <div className="settings-card-title">Diagnostics &amp; about</div>
                <div className="settings-card-sub">Version, daemon health, and redacted logs</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="setting-row">
                <div>
                  <div className="setting-label">
                    Ingall {status?.version ?? "n/a"} · API {status?.api_version ?? "n/a"}
                  </div>
                  <div className="setting-desc">
                    {status
                      ? `Backend ${status.capabilities.backend_name} (${status.capabilities.os}) · uptime ${formatUptime(
                          status.uptime_secs,
                        )} · ${diagnostics?.active_flows ?? "n/a"} active flows`
                      : "ingalld is not reachable."}
                  </div>
                </div>
                <div className="setting-control">
                  <span className={`badge ${status ? "badge-ok" : "badge-danger"} badge-dot`}>
                    {status ? "Daemon online" : "Daemon offline"}
                  </span>
                </div>
              </div>
              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">Recent daemon log</div>
                  <div className="setting-desc">Redacted: no payloads or secrets are logged.</div>
                </div>
                <div className="settings-log">
                  {(diagnostics?.recent_logs ?? []).slice(0, 5).join("\n") ||
                    "No diagnostic events recorded yet."}
                </div>
                <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                  <button
                    className="btn btn-sm btn-secondary"
                    disabled={!diagnostics?.recent_logs?.length}
                    onClick={() => setShowLogs(true)}
                  >
                    <Icon name="terminal" className="icon-sm" />
                    <span>View full log</span>
                  </button>
                  <button className="btn btn-sm btn-ghost" onClick={exportDiagnostics}>
                    <Icon name="download" className="icon-sm" />
                    <span>Export diagnostics</span>
                  </button>
                </div>
              </div>
            </div>
          </section>

          <McpAccessCard onNotify={onNotify} />
        </div>

        <div className="settings-footer" hidden={!dirty}>
          <div className="settings-footer-note">
            <span className="dirty-dot" />
            <span>You have unsaved changes</span>
          </div>
          <div className="settings-footer-actions">
            <button className="btn btn-secondary" onClick={discard} disabled={busy}>
              Discard
            </button>
            <button className="btn btn-primary" onClick={() => void save()} disabled={busy}>
              <Icon name="check" className="icon-sm" />
              <span>{busy ? "Saving…" : "Save changes"}</span>
            </button>
          </div>
        </div>
      </div>

      {confirmClear && (
        <Modal
          title="Clear all blocked alerts?"
          sub="This permanently deletes every recorded blocked event and resets the 24-hour counter. Rules and app permissions are kept."
          icon="alert"
          tone="danger"
          onClose={() => setConfirmClear(false)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setConfirmClear(false)}>
                Cancel
              </button>
              <button
                className="btn btn-danger"
                onClick={async () => {
                  await onClearAlerts();
                  setConfirmClear(false);
                }}
              >
                Clear alerts
              </button>
            </>
          }
        />
      )}

      {showLogs && (
        <Modal
          title="Diagnostic logs"
          sub="Redacted daemon output · ingested from ingalld get_diagnostics"
          icon="terminal"
          tone="accent"
          wide
          onClose={() => setShowLogs(false)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setShowLogs(false)}>
                Close
              </button>
              <button className="btn btn-primary" onClick={exportDiagnostics}>
                <Icon name="download" className="icon-sm" />
                <span>Export diagnostics</span>
              </button>
            </>
          }
        >
          <div className="settings-log" style={{ maxHeight: 280 }}>
            {(diagnostics?.recent_logs ?? []).join("\n") || "No diagnostic events recorded yet."}
          </div>
        </Modal>
      )}
    </section>
  );
}
