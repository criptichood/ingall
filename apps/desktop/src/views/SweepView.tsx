import { useMemo, useState } from "react";
import { ThreatFinding } from "../api";
import { Icon, Modal, formatClock, formatRelative, severityMeta } from "../ui";

const CATEGORY_LABELS: Record<string, string> = {
  exposed_port: "Exposed port",
  signature_mismatch: "Signature mismatch",
  beacon_pattern: "Beacon pattern",
  bypass_guard: "Bypass guard",
};

/** Extract unique port numbers from a finding's title/detail (`:5173`). */
function portsOfFinding(f: ThreatFinding): number[] {
  const text = `${f.title} ${f.detail}`;
  const found = new Set<number>();
  for (const m of text.matchAll(/:([1-9][0-9]{1,4})\b/g)) {
    const n = Number(m[1]);
    if (n > 0 && n <= 65535) found.add(n);
  }
  return Array.from(found).sort((a, b) => a - b);
}

/**
 * Defense-in-depth for sweep data: drop exposed-port findings that are really
 * loopback/link-local (older daemons flagged fe80:: listeners) and merge
 * multiple exposed-port findings of the same process into one row listing the
 * ports, so the list shows what app owns which ports.
 */
function normalizeSweepFindings(list: ThreatFinding[]): ThreatFinding[] {
  const out: ThreatFinding[] = [];
  const exposedGroups = new Map<string, ThreatFinding[]>();
  for (const f of list) {
    if (f.category !== "exposed_port") {
      out.push(f);
      continue;
    }
    const lower = `${f.title} ${f.detail}`.toLowerCase();
    if (/fe80:|127\.0\.0\.1|::1|\blocalhost\b|link-local|169\.254\./.test(lower)) continue;
    const key = `${f.app_name}|${f.pid ?? ""}`;
    const arr = exposedGroups.get(key) || [];
    arr.push(f);
    exposedGroups.set(key, arr);
  }
  for (const arr of exposedGroups.values()) {
    if (arr.length === 1 && !/:\d+.*:\d+/.test(arr[0].title)) {
      out.push(arr[0]);
      continue;
    }
    const ports = new Set<number>();
    arr.forEach((f) => portsOfFinding(f).forEach((p) => ports.add(p)));
    const pid = arr[0].pid;
    const app = arr[0].app_name || "Process";
    out.push({
      ...arr[0],
      id: `exposed-${app}-${pid ?? "x"}`,
      title: `${app} is listening on ${ports.size || arr.length} network-reachable port${(ports.size || arr.length) === 1 ? "" : "s"}${ports.size ? `: ${Array.from(ports).slice(0, 6).map((p) => `:${p}`).join(", ")}` : ""}`,
      detail: Array.from(new Set(arr.map((f) => f.detail))).join(" "),
      remediation: arr[0].remediation,
      pid,
    });
  }
  return out;
}

export function SweepView({
  findings,
  busy,
  onRunSweep,
  blockedCount = 0,
  onClearAlerts,
  onRestrictPort,
}: {
  findings: ThreatFinding[];
  busy: boolean;
  onRunSweep: () => Promise<void>;
  blockedCount?: number;
  onClearAlerts?: () => Promise<void>;
  onRestrictPort?: (port: number) => Promise<void>;
}) {
  const [tab, setTab] = useState<"all" | "critical" | "other">("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [restricting, setRestricting] = useState<number | null>(null);
  const items = useMemo(() => normalizeSweepFindings(findings), [findings]);

  const clearHistory = async () => {
    if (!onClearAlerts || clearing) return;
    setClearing(true);
    try {
      await onClearAlerts();
      setConfirmClear(false);
      setSelectedId(null);
    } finally {
      setClearing(false);
    }
  };

  const criticalCount = items.filter((f) => severityMeta(f.severity).group === "critical").length;
  const otherCount = items.length - criticalCount;

  const filtered = useMemo(() => {
    return items
      .filter((f) => {
        if (tab === "critical") return severityMeta(f.severity).group === "critical";
        if (tab === "other") return severityMeta(f.severity).group !== "critical";
        return true;
      })
      .sort((a, b) => b.ts_ms - a.ts_ms);
  }, [items, tab]);

  const selected = filtered.find((f) => f.id === selectedId) ?? filtered[0] ?? null;
  const latestTs = items.length ? Math.max(...items.map((f) => f.ts_ms)) : null;

  return (
    <section className="view is-active" data-view="sweep" aria-label="Threat sweep">
      <div className="split">
        <div className="main-panel">
          <div className="page-head page-head-compact">
            <div>
              <p className="page-sub" style={{ marginTop: 0 }}>
                Deterministic checks for isolation bypasses, beacons, and exposed services. AI explanations stay off
                unless you opt in.
              </p>
            </div>
            <div className="page-actions">
              {onClearAlerts && (
                <button
                  className="btn btn-ghost btn-danger-text"
                  disabled={blockedCount === 0 || clearing}
                  title="Clear blocked-alert history (sweep findings derived from blocked attempts disappear too)"
                  onClick={() => setConfirmClear(true)}
                >
                  <Icon name="trash" className="icon-sm" />
                  <span>Clear history{blockedCount ? ` (${blockedCount})` : ""}</span>
                </button>
              )}
              <button className="btn btn-primary" disabled={busy} onClick={() => void onRunSweep()}>
                <Icon name="radar" className={`icon-sm ${busy ? "spin" : ""}`} />
                <span>{busy ? "Scanning…" : "Run sweep"}</span>
              </button>
            </div>
          </div>

          <div
            className={`sweep-summary ${criticalCount ? "" : "is-clean"}`}
            role="status"
            aria-live="polite"
          >
            <span
              className="prompt-icon"
              style={{
                background: criticalCount ? "var(--danger-soft)" : "var(--ok-soft)",
                color: criticalCount ? "var(--danger)" : "var(--ok)",
                borderColor: criticalCount ? "var(--danger-border)" : "var(--ok-border)",
              }}
            >
              <Icon name={criticalCount ? "alert" : "check"} />
            </span>
            <div className="sweep-summary-copy">
              <strong>
                {criticalCount
                  ? `${criticalCount} critical finding${criticalCount === 1 ? "" : "s"} found`
                  : "No critical findings found"}
              </strong>{" "}
              — {items.length} finding{items.length === 1 ? "" : "s"} in total
              <div className="sweep-summary-meta">
                {latestTs ? `Last sweep: ${formatRelative(latestTs)}` : "Sweep has not returned findings yet"} ·
                deterministic checks only
              </div>
            </div>
            <div className="sweep-chips">
              <span className="badge badge-danger badge-dot">{criticalCount} critical</span>
              <span className="badge badge-warn badge-dot">{otherCount} other</span>
            </div>
          </div>

          <div className="toolbar">
            <div className="seg tabs" role="tablist" aria-label="Filter findings">
              <button
                className={`seg-btn ${tab === "all" ? "is-active" : ""}`}
                onClick={() => setTab("all")}
              >
                All <span className="count">{findings.length}</span>
              </button>
              <button
                className={`seg-btn ${tab === "critical" ? "is-active" : ""}`}
                onClick={() => setTab("critical")}
              >
                Critical <span className="count">{criticalCount}</span>
              </button>
              <button
                className={`seg-btn ${tab === "other" ? "is-active" : ""}`}
                onClick={() => setTab("other")}
              >
                Other <span className="count">{otherCount}</span>
              </button>
            </div>
          </div>

          <div className="table-card">
            <div className="table-wrap">
              <table className="data-table data-table-tight">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Category</th>
                    <th>App / process</th>
                    <th>Detected</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((f) => {
                    const sev = severityMeta(f.severity);
                    return (
                      <tr
                        key={f.id}
                        className={`is-clickable ${selected?.id === f.id ? "is-selected" : ""} ${
                          sev.group === "critical" ? "is-blocked" : "is-warn-row"
                        }`}
                        onClick={() => setSelectedId(f.id)}
                      >
                        <td>
                          <span className={`badge ${sev.cls}`}>{sev.label}</span>
                        </td>
                        <td>
                          <div className="cell-title" style={{ maxWidth: 260 }} title={f.title}>
                            {f.title}
                          </div>
                          <div className="cell-sub ellipsis" style={{ maxWidth: 260 }}>
                            {f.detail}
                          </div>
                        </td>
                        <td>
                          <span className="chip">{CATEGORY_LABELS[f.category] || f.category}</span>
                        </td>
                        <td>
                          <div className="cell-title" style={{ fontWeight: 500, maxWidth: 150 }}>
                            {f.app_name}
                          </div>
                          <div className="cell-sub mono">{f.pid != null ? `PID ${f.pid}` : "—"}</div>
                        </td>
                        <td className="cell-mono muted nowrap">{formatClock(f.ts_ms)}</td>
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">
                          <strong>No findings in this category</strong>
                          Try another tab or run the sweep again.
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <aside className="inspector" aria-label="Finding inspector">
          {selected ? (
            (() => {
              const sev = severityMeta(selected.severity);
              return (
                <>
                  <div className="inspector-head">
                    <div className="inspector-head-main">
                      <div style={{ minWidth: 0 }}>
                        <div className="inspector-title">{selected.title}</div>
                        <div className="inspector-sub">{selected.app_name}</div>
                      </div>
                    </div>
                    <span className={`badge ${sev.cls}`}>{sev.label}</span>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Finding details</div>
                    <div className="kv">
                      <div className="kv-row">
                        <span className="kv-key">Category</span>
                        <span className="kv-val">{CATEGORY_LABELS[selected.category] || selected.category}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Application</span>
                        <span className="kv-val">{selected.app_name}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Process ID</span>
                        <span className="kv-val mono">{selected.pid ?? "—"}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Detected</span>
                        <span className="kv-val mono">
                          {formatClock(selected.ts_ms)} · {formatRelative(selected.ts_ms)}
                        </span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Finding ID</span>
                        <span className="kv-val mono">{selected.id}</span>
                      </div>
                    </div>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">What the sweep saw</div>
                    <div className="notice notice-info">
                      <Icon name="info" className="icon-sm" />
                      <div>{selected.detail}</div>
                    </div>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Recommended action</div>
                    <div
                      className={`notice ${
                        sev.group === "critical" ? "notice-danger" : "notice-warn"
                      }`}
                    >
                      <Icon name="shield" className="icon-sm" />
                      <div>{selected.remediation}</div>
                    </div>
                    <div className="inspector-note">
                      Remediation is intentionally manual: the sweep never changes policy or blocks traffic on its
                      own.
                    </div>
                    {selected.category === "exposed_port" && onRestrictPort && (
                      <div className="inspector-actions" style={{ marginTop: 10 }}>
                        {portsOfFinding(selected)
                          .slice(0, 6)
                          .map((port) => (
                            <button
                              key={port}
                              className="btn btn-secondary btn-block"
                              disabled={restricting !== null}
                              onClick={async () => {
                                setRestricting(port);
                                try {
                                  await onRestrictPort(port);
                                } finally {
                                  setRestricting(null);
                                }
                              }}
                            >
                              <Icon name="lock" className="icon-sm" />
                              <span>
                                {restricting === port
                                  ? `Restricting :${port}…`
                                  : `Restrict :${port} to localhost`}
                              </span>
                            </button>
                          ))}
                      </div>
                    )}
                  </div>
                </>
              );
            })()
          ) : (
            <div className="empty-state">
              <strong>No findings</strong>
              All deterministic checks are clean.
            </div>
          )}
        </aside>
      </div>

      {confirmClear && (
        <Modal
          title="Clear blocked history?"
          sub={`Deletes ${blockedCount} recorded blocked event${blockedCount === 1 ? "" : "s"}. Sweep findings derived from blocked attempts disappear; rules, app isolation and open-port findings are kept.`}
          icon="alert"
          tone="danger"
          onClose={() => setConfirmClear(false)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setConfirmClear(false)}>
                Cancel
              </button>
              <button className="btn btn-danger" disabled={clearing} onClick={() => void clearHistory()}>
                {clearing ? "Clearing…" : "Clear history"}
              </button>
            </>
          }
        />
      )}
    </section>
  );
}
