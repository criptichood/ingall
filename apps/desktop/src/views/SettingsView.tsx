import { useEffect, useState } from "react";
import {
  DaemonSettings,
  DaemonStatus,
  DiagnosticsSnapshot,
  NativeFirewallStatus,
  RuleAction,
} from "../api";
import { Icon, Modal, formatUptime } from "../ui";
import { ToastTone } from "../types";

const NATIVE_MODE_COPY: Record<DaemonSettings["native_firewall_mode"], string> = {
  observe: "Read-only inventory. Ingall never changes native firewall rules.",
  coexist:
    "Ingall manages only its own tagged rules. Native, VPN, and Docker rules stay untouched. Recommended.",
  manage:
    "Ingall becomes the single policy owner. Existing rules are snapshotted and can be rolled back.",
};

const NATIVE_MODES: Array<{
  id: DaemonSettings["native_firewall_mode"];
  label: string;
  hint: string;
}> = [
  { id: "observe", label: "Observe", hint: "Read only" },
  { id: "coexist", label: "Coexist", hint: "Tagged rules only" },
  { id: "manage", label: "Manage", hint: "Single owner" },
];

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
  onOpenLogs,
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
  onOpenLogs?: () => void;
}) {
  const [base, setBase] = useState<DaemonSettings | null>(settings);
  const [draft, setDraft] = useState<DaemonSettings | null>(settings);
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);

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
  const update = (patch: Partial<DaemonSettings>) =>
    setDraft((prev) => (prev ? { ...prev, ...patch } : prev));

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

  const refresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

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

  const nativeChip = (label: string, state: "on" | "off" | "unknown", onText: string, offText: string) => (
    <span className={`native-chip is-${state}`}>
      <Icon name={state === "on" ? "check" : state === "unknown" ? "info" : "x"} className="icon-sm" />
      <span>
        {label}: <strong>{state === "unknown" ? "Unknown" : state === "on" ? onText : offText}</strong>
      </span>
    </span>
  );

  return (
    <section className="view is-active" data-view="settings" aria-label="Settings">
      <div className="view-scroll">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Core defaults, protection behavior, native firewall coexistence, and local data controls.
            </p>
          </div>
          <div className="page-actions">
            <button className="btn btn-ghost" disabled={refreshing} onClick={() => void refresh()}>
              <Icon name="refresh" className={`icon-sm ${refreshing ? "spin" : ""}`} />
              <span>{refreshing ? "Refreshing…" : "Refresh"}</span>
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
                    Used when no rule matches a connection. An unanswered Ask becomes Block.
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
                  <div className="setting-label">Current mode</div>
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
                  <div className="setting-desc">Choose the dark console or the light interface.</div>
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
                <div className="settings-card-sub">Privileged helper, panic exceptions, and backend capability details</div>
              </div>
            </div>
            <div className="settings-card-body">
              {status?.capabilities.os === "macos" && onInstallProtection && (
                <div className="setting-row">
                  <div>
                    <div className="setting-label">Background protection</div>
                    <div className="setting-desc">
                      {status.capabilities.live_packet_enforcement
                        ? "Root daemon is active. Re-run the bundled Installer package to update or repair it."
                        : "Not enforcing yet. Install or repair the privileged daemon through the macOS Installer."}
                    </div>
                  </div>
                  <div className="setting-control">
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      onClick={() => void onInstallProtection()}
                    >
                      <Icon name="shield" className="icon-sm" />
                      <span>Update / repair…</span>
                    </button>
                  </div>
                </div>
              )}
              <div className="setting-row">
                <div>
                  <div className="setting-label">Panic mode keeps loopback IPC</div>
                  <div className="setting-desc">Allow 127.0.0.1 and ::1 so local tools keep working during panic.</div>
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

              <details className="settings-disclosure">
                <summary>
                  <span className="disclosure-title">
                    <Icon name="sliders" className="icon-sm" />
                    <span>Capabilities</span>
                  </span>
                  <span className="disclosure-meta mono">
                    {caps
                      ? `${caps.backend_name} · ${caps.live_packet_enforcement ? "enforcing" : "observe only"}`
                      : "Unavailable"}
                  </span>
                  <Icon name="chevron-down" className="icon-sm disclosure-chevron" />
                </summary>
                <div className="capability-list capability-grid">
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
                    Boolean(caps?.live_packet_enforcement),
                    "Active",
                    "Observe only",
                  )}
                </div>
              </details>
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
                <div className="settings-card-sub">How Ingall coexists with the OS firewall and PF</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">Integration mode</div>
                  <div className="setting-desc">Select how Ingall shares control with existing firewall rules.</div>
                </div>
                <div className="mode-tabs" role="radiogroup" aria-label="Native firewall mode">
                  {NATIVE_MODES.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      role="radio"
                      aria-checked={draft.native_firewall_mode === m.id}
                      className={`mode-tab ${draft.native_firewall_mode === m.id ? "is-active" : ""}`}
                      onClick={() => update({ native_firewall_mode: m.id })}
                    >
                      <span className="mode-tab-label">{m.label}</span>
                      <span className="mode-tab-hint">{m.hint}</span>
                    </button>
                  ))}
                </div>
                <div className="mode-copy">{NATIVE_MODE_COPY[draft.native_firewall_mode]}</div>
              </div>

              <div className="setting-row is-stacked">
                <div>
                  <div className="setting-label">Observed system state</div>
                  <div className="setting-desc">
                    Read-only status reported by ingalld. Existing native rules are left untouched.
                  </div>
                </div>
                {nativeFw ? (
                  <div className="native-chips">
                    {nativeChip(
                      "Application Firewall",
                      nativeFw.alf_enabled === null ? "unknown" : nativeFw.alf_enabled ? "on" : "off",
                      "On",
                      "Off",
                    )}
                    {nativeChip("PF", nativeFw.pf_accessible ? "on" : "off", "Accessible", "Not accessible")}
                    {nativeChip(
                      "Network Extension",
                      nativeFw.extension_activated ? "on" : "off",
                      "Activated",
                      "Not activated",
                    )}
                  </div>
                ) : (
                  <div className="inspector-note">System firewall status is unavailable while ingalld is offline.</div>
                )}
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
                  <div className="setting-desc">Blocked events and usage rollups older than this are deleted.</div>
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
                  <div className="setting-desc">Clear every recorded blocked event. Rules and app permissions are kept.</div>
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

          {/* ---- About / diagnostics ---- */}
          <section className="settings-card settings-card-wide">
            <div className="settings-card-head">
              <span className="settings-card-icon">
                <Icon name="terminal" />
              </span>
              <div>
                <div className="settings-card-title">Diagnostics &amp; about</div>
                <div className="settings-card-sub">Version, daemon health, and log access</div>
              </div>
            </div>
            <div className="settings-card-body">
              <div className="about-grid">
                <div className="about-item">
                  <span className="about-label">Ingall</span>
                  <span className="about-value mono">{status?.version ?? "n/a"}</span>
                  <span className="about-sub mono">API {status?.api_version ?? "n/a"}</span>
                </div>
                <div className="about-item">
                  <span className="about-label">Backend</span>
                  <span className="about-value mono">{caps?.backend_name ?? "n/a"}</span>
                  <span className="about-sub">
                    {status ? status.capabilities.os : "unknown OS"}
                    {caps ? (caps.live_packet_enforcement ? " · enforcing" : " · observe only") : ""}
                  </span>
                </div>
                <div className="about-item">
                  <span className="about-label">Daemon uptime</span>
                  <span className="about-value mono">
                    {formatUptime(status?.uptime_secs ?? diagnostics?.uptime_secs ?? 0)}
                  </span>
                  <span className="about-sub">
                    {diagnostics?.active_flows ?? 0} active flows · {diagnostics?.pending_prompts ?? 0} pending prompts
                  </span>
                </div>
                <div className="about-item">
                  <span className="about-label">Local journal</span>
                  <span className="about-value mono">{diagnostics?.db_journal_entries ?? "n/a"}</span>
                  <span className="about-sub">{draft.retention_days}-day history retention</span>
                </div>
                <div className="about-actions">
                  <span className={`badge ${status ? "badge-ok" : "badge-danger"} badge-dot`}>
                    {status ? "Daemon online" : "Daemon offline"}
                  </span>
                  {onOpenLogs && (
                    <button className="btn btn-sm btn-secondary" onClick={onOpenLogs}>
                      <Icon name="terminal" className="icon-sm" />
                      <span>Open logs</span>
                    </button>
                  )}
                </div>
              </div>
            </div>
          </section>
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
    </section>
  );
}
