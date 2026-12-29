import { useMemo, useState } from "react";
import { BlockedEvent, Rule } from "../api";
import {
  Icon,
  Modal,
  AppIcon,
  alertCategoryLabel,
  countryFlag,
  countryName,
  directionLabel,
  downloadTextFile,
  formatClock,
  formatRelative,
  ruleTarget,
  scopeLabel,
  severityMeta,
} from "../ui";

function alertKey(a: BlockedEvent, idx: number): string {
  return `${a.id ?? "a"}-${a.ts_ms}-${a.dest_ip}-${a.dest_port}-${idx}`;
}

export function AlertsView({
  alerts,
  rules,
  search,
  onSearchChange,
  onOpenRule,
  onCreateRuleForHost,
  onClearAlerts,
  onNotify,
}: {
  alerts: BlockedEvent[];
  rules: Rule[];
  search: string;
  onSearchChange: (v: string) => void;
  onOpenRule: (rule: Rule) => void;
  onCreateRuleForHost: (host: string, appName: string) => void;
  onClearAlerts: () => Promise<void>;
  onNotify: (message: string, tone?: "ok" | "danger" | "warn" | "info") => void;
}) {
  const [tab, setTab] = useState<"all" | "high" | "prompt" | "other">("all");
  const [range, setRange] = useState<"24h" | "7d" | "all">("7d");
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [busy, setBusy] = useState(false);

  const ruleById = useMemo(() => {
    const map = new Map<string, Rule>();
    rules.forEach((r) => map.set(r.id, r));
    return map;
  }, [rules]);

  const ruleLabel = (a: BlockedEvent): string => {
    if (a.rule_id && ruleById.has(a.rule_id)) return ruleById.get(a.rule_id)!.name;
    if (a.rule_id === "system:prompt-timeout") return "Default: Ask (timed out)";
    return a.rule_id || "Default policy";
  };

  // Age filter: old blocks drop out of the default view automatically; the
  // full history (bounded by the daemon's retention setting) stays available.
  const ranged = useMemo(() => {
    if (range === "all") return alerts;
    const now = Date.now();
    const cutoff = range === "24h" ? now - 86_400_000 : now - 7 * 86_400_000;
    return alerts.filter((a) => a.ts_ms >= cutoff);
  }, [alerts, range]);

  const counts = useMemo(
    () => ({
      all: ranged.length,
      high: ranged.filter((a) => severityMeta(a.severity).group === "critical").length,
      prompt: ranged.filter((a) => a.rule_id === "system:prompt-timeout").length,
      other: ranged.filter(
        (a) => a.rule_id !== "system:prompt-timeout" && severityMeta(a.severity).group !== "critical",
      ).length,
    }),
    [ranged],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return ranged
      .filter((a) => {
        if (tab === "high") return severityMeta(a.severity).group === "critical";
        if (tab === "prompt") return a.rule_id === "system:prompt-timeout";
        if (tab === "other")
          return a.rule_id !== "system:prompt-timeout" && severityMeta(a.severity).group !== "critical";
        return true;
      })
      .filter((a) => {
        if (!q) return true;
        return [
          a.app_name,
          a.dest_host || "",
          a.dest_ip,
          String(a.dest_port),
          ruleLabel(a),
          a.rule_id || "",
        ].some((s) => s.toLowerCase().includes(q));
      });
  }, [ranged, tab, search, ruleById]);

  const selected =
    filtered.find((a, idx) => alertKey(a, idx) === selectedKey) ?? filtered[0] ?? null;

  const reasonFor = (a: BlockedEvent): string => {
    if (a.rule_id === "system:prompt-timeout") {
      return "The permission prompt expired before it was answered. Unanswered prompts are blocked by default.";
    }
    const rule = a.rule_id ? ruleById.get(a.rule_id) : null;
    if (rule) {
      return `Blocked by rule “${rule.name}”: ${scopeLabel(rule.scope)} “${ruleTarget(
        rule,
      )}”, ${directionLabel(rule.direction).toLowerCase()}, priority ${rule.priority}. Existing flows are re-evaluated when rules change.`;
    }
    if (a.rule_snapshot_json) {
      return "Blocked by a policy rule that has since been changed or removed. A snapshot was kept with this event.";
    }
    return "Blocked by the active firewall policy.";
  };

  const exportCsv = () => {
    const lines = [
      "time,app_name,pid,app_id,dest_host,dest_ip,dest_port,proto,country,rule,dedup_count,severity",
    ];
    filtered.forEach((a) => {
      lines.push(
        [
          new Date(a.ts_ms).toISOString(),
          `"${a.app_name.replace(/"/g, '""')}"`,
          a.pid,
          a.app_id || "",
          a.dest_host || "",
          a.dest_ip,
          a.dest_port,
          a.proto,
          a.country || "",
          `"${ruleLabel(a).replace(/"/g, '""')}"`,
          a.dedup_count,
          a.severity,
        ].join(","),
      );
    });
    downloadTextFile("ingall-blocked-alerts.csv", lines.join("\n"));
    onNotify(`Exported ${filtered.length} blocked alert${filtered.length === 1 ? "" : "s"} to CSV`, "ok");
  };

  const clearAlerts = async () => {
    setBusy(true);
    try {
      await onClearAlerts();
      setConfirmClear(false);
      setSelectedKey(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="view is-active" data-view="alerts" aria-label="Blocked alerts">
      <div className="split">
        <div className="main-panel">
          <div className="page-head page-head-compact">
            <div>
              <p className="page-sub" style={{ marginTop: 0 }}>
                Every dropped connection, with the rule that caused it and a one-click way to change your mind.
              </p>
            </div>
          </div>

          <div className="toolbar-row-plain">
            <div className="seg tabs" role="tablist" aria-label="Filter alerts">
              <button
                className={`seg-btn ${tab === "all" ? "is-active" : ""}`}
                onClick={() => setTab("all")}
              >
                All <span className="count">{counts.all}</span>
              </button>
              <button
                className={`seg-btn ${tab === "high" ? "is-active" : ""}`}
                onClick={() => setTab("high")}
              >
                High severity <span className="count">{counts.high}</span>
              </button>
              <button
                className={`seg-btn ${tab === "prompt" ? "is-active" : ""}`}
                onClick={() => setTab("prompt")}
              >
                Prompt denied <span className="count">{counts.prompt}</span>
              </button>
              <button
                className={`seg-btn ${tab === "other" ? "is-active" : ""}`}
                onClick={() => setTab("other")}
              >
                Other <span className="count">{counts.other}</span>
              </button>
            </div>
            <div className="toolbar-row-plain" style={{ flex: 1, justifyContent: "flex-end" }}>
              <div className="seg" role="tablist" aria-label="Alert age">
                {(
                  [
                    ["24h", "24h"],
                    ["7d", "7d"],
                    ["all", "All time"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    className={`seg-btn ${range === key ? "is-active" : ""}`}
                    title={key === "all" ? "Show the full retained history" : `Blocked alerts from the last ${label}`}
                    onClick={() => setRange(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <label className="search-box search-box-sm">
                <Icon name="search" className="icon-sm" />
                <input
                  id="alertSearch"
                  type="search"
                  placeholder="Search app, domain, IP, rule…"
                  autoComplete="off"
                  value={search}
                  onChange={(e) => onSearchChange(e.target.value)}
                />
              </label>
              <button className="btn btn-ghost btn-sm" onClick={exportCsv} title="Export visible alerts as CSV">
                <Icon name="download" className="icon-sm" />
                <span>Export</span>
              </button>
              <button
                className="btn btn-ghost btn-sm btn-danger-text"
                onClick={() => setConfirmClear(true)}
                disabled={alerts.length === 0}
                title="Clear all recorded alerts"
              >
                <Icon name="trash" className="icon-sm" />
                <span>Clear</span>
              </button>
            </div>
          </div>

          <div className="table-card">
            <div className="table-wrap">
              <table className="data-table data-table-compact data-table-tight">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Application</th>
                    <th>Destination</th>
                    <th>Rule</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((a, idx) => {
                    const key = alertKey(a, idx);
                    const rule = a.rule_id ? ruleById.get(a.rule_id) : null;
                    const host = a.dest_host || a.dest_ip;
                    return (
                      <tr
                        key={key}
                        className={`is-clickable ${selected && alertKey(selected, filtered.indexOf(selected)) === key ? "is-selected" : ""} ${
                          severityMeta(a.severity).group === "critical" ? "is-blocked" : "is-warn-row"
                        }`}
                        onClick={() => setSelectedKey(key)}
                      >
                        <td className="cell-mono text-danger">{formatClock(a.ts_ms)}</td>
                        <td>
                          <div className="table-cell-app" style={{ gap: 8 }}>
                            <AppIcon name={a.app_name} path={a.binary_path} size="is-sm" />
                            <div className="cell-copy">
                              <div className="cell-title" style={{ maxWidth: 110 }}>
                                {a.app_name}
                              </div>
                              <div className="cell-sub mono">PID {a.pid}</div>
                            </div>
                          </div>
                        </td>
                        <td>
                          <div className="cell-mono ellipsis" style={{ maxWidth: 150 }} title={host}>
                            {host}
                          </div>
                          <div className="cell-sub mono">
                            {a.dest_ip}:{a.dest_port} · {a.proto.toUpperCase()} {countryFlag(a.country)}
                          </div>
                        </td>
                        <td>
                          <div
                            className="cell-sub"
                            style={{ maxWidth: 130, fontSize: 11.5, color: "var(--text-2)" }}
                            title={ruleLabel(a)}
                          >
                            {ruleLabel(a)}
                          </div>
                          <div className="cell-sub mono">
                            {a.dedup_count} hit{a.dedup_count === 1 ? "" : "s"} · {a.direction}
                          </div>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {rule ? (
                            <button className="btn btn-xs btn-secondary" onClick={() => onOpenRule(rule)}>
                              Rule
                            </button>
                          ) : (
                            <button
                              className="btn btn-xs btn-secondary"
                              onClick={() => onCreateRuleForHost(host, a.app_name)}
                            >
                              New rule
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">
                          <strong>No blocked alerts</strong>
                          {alerts.length === 0
                            ? "Nothing has been blocked yet. Add a rule or isolate an app to test enforcement."
                            : "Nothing matches this filter. Adjust your search or category."}
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <aside className="inspector" aria-label="Alert details">
          {selected ? (
            (() => {
              const rule = selected.rule_id ? ruleById.get(selected.rule_id) : null;
              const sev = severityMeta(selected.severity);
              return (
                <>
                  <div className="inspector-head inspector-head-stacked">
                    <div className="inspector-head-top">
                      <div className="inspector-head-main">
                        <AppIcon name={selected.app_name} path={selected.binary_path} size="is-lg" />
                        <div style={{ minWidth: 0 }}>
                          <div className="inspector-title">{selected.app_name}</div>
                        </div>
                      </div>
                      <span className="badge badge-danger badge-dot">Blocked</span>
                    </div>
                    <div className="inspector-sub mono">
                      {selected.dest_host || selected.dest_ip}:{selected.dest_port}
                    </div>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Event details</div>
                    <div className="kv">
                      <div className="kv-row">
                        <span className="kv-key">Time</span>
                        <span className="kv-val mono">
                          {formatClock(selected.ts_ms)} · {formatRelative(selected.ts_ms)}
                        </span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Category</span>
                        <span className="kv-val">{alertCategoryLabel(selected.rule_id)}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Severity</span>
                        <span className="kv-val">
                          <span className={`badge ${sev.cls}`}>{sev.label}</span>
                        </span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Destination</span>
                        <span className="kv-val mono">{selected.dest_host || "n/a"}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Address</span>
                        <span className="kv-val mono">
                          {selected.dest_ip}:{selected.dest_port} ({selected.proto.toUpperCase()})
                        </span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Country</span>
                        <span className="kv-val">
                          {countryFlag(selected.country)} {countryName(selected.country)}
                        </span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Direction</span>
                        <span className="kv-val">{directionLabel(selected.direction)}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Process ID</span>
                        <span className="kv-val mono">{selected.pid}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Binary</span>
                        <span className="kv-val mono">{selected.binary_path || "n/a"}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Rule triggered</span>
                        <span className="kv-val">{ruleLabel(selected)}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Coalesced hits</span>
                        <span className="kv-val mono text-danger">{selected.dedup_count}</span>
                      </div>
                    </div>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Why this was blocked</div>
                    <div className="notice notice-danger">
                      <Icon name="info" className="icon-sm" />
                      <div>{reasonFor(selected)}</div>
                    </div>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Remediation</div>
                    <div className="inspector-actions">
                      {rule ? (
                        <button className="btn btn-secondary btn-block" onClick={() => onOpenRule(rule)}>
                          <Icon name="sliders" className="icon-sm" />
                          <span>Open rule in Rules</span>
                        </button>
                      ) : (
                        <button
                          className="btn btn-secondary btn-block"
                          onClick={() =>
                            onCreateRuleForHost(
                              selected.dest_host || selected.dest_ip,
                              selected.app_name,
                            )
                          }
                        >
                          <Icon name="plus" className="icon-sm" />
                          <span>Create rule for {selected.dest_host || selected.dest_ip}</span>
                        </button>
                      )}
                      <button
                        className="btn btn-ghost btn-block"
                        onClick={() =>
                          onNotify(
                            `${selected.app_name} · PID ${selected.pid} · ${selected.binary_path || "binary path unknown"}`,
                            "info",
                          )
                        }
                      >
                        <Icon name="terminal" className="icon-sm" />
                        <span>Show process details</span>
                      </button>
                    </div>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-note">
                      Alerts keep a snapshot of the rule that caused them, so the explanation still works if the rule
                      is later edited or deleted.
                    </div>
                  </div>
                </>
              );
            })()
          ) : (
            <div className="empty-state">
              <strong>No alert selected</strong>
              Pick a blocked event to see why it was dropped.
            </div>
          )}
        </aside>
      </div>

      {confirmClear && (
        <Modal
          title="Clear all blocked alerts?"
          sub="This permanently deletes every recorded blocked event and resets the 24-hour counter. Usage history is not affected."
          icon="alert"
          tone="danger"
          onClose={() => setConfirmClear(false)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setConfirmClear(false)}>
                Cancel
              </button>
              <button className="btn btn-danger" disabled={busy} onClick={() => void clearAlerts()}>
                {busy ? "Clearing…" : "Clear alerts"}
              </button>
            </>
          }
        />
      )}
    </section>
  );
}
