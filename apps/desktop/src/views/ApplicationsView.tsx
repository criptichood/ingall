import { useMemo, useState } from "react";
import { AppIdentity, BlockedEvent } from "../api";
import { Icon, AppIcon, statusBadgeForApp, formatClock, formatRelative } from "../ui";

export function ApplicationsView({
  apps,
  alerts,
  selectedAppId,
  onSelectApp,
  onToggleIsolation,
  onViewAlerts,
}: {
  apps: AppIdentity[];
  alerts: BlockedEvent[];
  selectedAppId: string | null;
  onSelectApp: (appId: string) => void;
  onToggleIsolation: (app: AppIdentity) => Promise<void>;
  onViewAlerts: (appName: string) => void;
}) {
  const [tab, setTab] = useState<"all" | "allowed" | "isolated">("all");
  const [search, setSearch] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);

  const allowedCount = apps.filter((a) => !a.isolated).length;
  const isolatedCount = apps.filter((a) => a.isolated).length;

  const alertsByApp = useMemo(() => {
    const map = new Map<string, BlockedEvent[]>();
    for (const a of alerts) {
      const keys = [a.app_name, a.app_id].filter(Boolean) as string[];
      keys.forEach((k) => {
        const list = map.get(k) || [];
        list.push(a);
        map.set(k, list);
      });
    }
    return map;
  }, [alerts]);

  const appAlerts = (app: AppIdentity): BlockedEvent[] => {
    const byName = alertsByApp.get(app.display_name) || [];
    const byId = app.app_id ? alertsByApp.get(app.app_id) || [] : [];
    const seen = new Set<string>();
    return [...byName, ...byId].filter((a) => {
      const key = `${a.id ?? ""}-${a.ts_ms}-${a.dest_ip}-${a.dest_port}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps
      .filter((a) => {
        if (tab === "allowed" && a.isolated) return false;
        if (tab === "isolated" && !a.isolated) return false;
        if (!q) return true;
        return [a.display_name, a.bundle_id || "", a.canonical_path, a.signer || ""].some((s) =>
          s.toLowerCase().includes(q),
        );
      })
      .sort((a, b) => {
        if (a.isolated !== b.isolated) return a.isolated ? -1 : 1;
        return a.display_name.localeCompare(b.display_name);
      });
  }, [apps, tab, search]);

  const selected =
    filtered.find((a) => a.app_id === selectedAppId) ?? filtered[0] ?? null;
  const selectedAlerts = selected ? appAlerts(selected) : [];

  const toggle = async (app: AppIdentity) => {
    if (busyId) return;
    setBusyId(app.app_id);
    try {
      await onToggleIsolation(app);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section className="view is-active" data-view="firewall" aria-label="Applications">
      <div className="split">
        <div className="main-panel">
          <div className="page-head page-head-compact">
            <div>
              <p className="page-sub" style={{ marginTop: 0 }}>
                Allow or isolate per app. Isolation covers the app, its helpers, and child processes.
              </p>
            </div>
          </div>

          <div className="toolbar">
            <div className="seg tabs" role="tablist" aria-label="Filter applications">
              <button
                className={`seg-btn ${tab === "all" ? "is-active" : ""}`}
                onClick={() => setTab("all")}
              >
                All <span className="count">{apps.length}</span>
              </button>
              <button
                className={`seg-btn ${tab === "allowed" ? "is-active" : ""}`}
                onClick={() => setTab("allowed")}
              >
                Allowed <span className="count">{allowedCount}</span>
              </button>
              <button
                className={`seg-btn ${tab === "isolated" ? "is-active" : ""}`}
                onClick={() => setTab("isolated")}
              >
                Isolated <span className="count">{isolatedCount}</span>
              </button>
            </div>
            <label className="search-box">
              <Icon name="search" className="icon-sm" />
              <input
                id="fwSearch"
                type="search"
                placeholder="Search apps, bundle IDs, paths…"
                autoComplete="off"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
          </div>

          <div className="table-card">
            <div className="table-wrap">
              <table className="data-table" style={{ tableLayout: "fixed" }}>
                <colgroup>
                  <col style={{ width: "38%" }} />
                  <col style={{ width: "24%" }} />
                  <col style={{ width: "15%" }} />
                  <col style={{ width: "12%" }} />
                  <col style={{ width: "11%" }} />
                </colgroup>
                <thead>
                  <tr>
                    <th>Application</th>
                    <th>Signer</th>
                    <th>Status</th>
                    <th>Blocked</th>
                    <th className="th-right">Access</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((app) => {
                    const badge = statusBadgeForApp(app.isolated);
                    const appBlocked = appAlerts(app).reduce((n, a) => n + a.dedup_count, 0);
                    return (
                      <tr
                        key={app.app_id}
                        className={`is-clickable ${app.app_id === selected?.app_id ? "is-selected" : ""} ${
                          app.isolated ? "is-blocked" : ""
                        }`}
                        onClick={() => onSelectApp(app.app_id)}
                      >
                        <td>
                          <div className="table-cell-app">
                            <AppIcon name={app.display_name} path={app.canonical_path} />
                            <div className="cell-copy">
                              <div className="cell-title">{app.display_name}</div>
                              <div className="cell-sub mono">{app.bundle_id || app.canonical_path}</div>
                            </div>
                          </div>
                        </td>
                        <td>
                          <div className="cell-title" style={{ fontWeight: 500 }}>
                            {app.signer || "Unsigned"}
                          </div>
                          <div className={`cell-sub ${app.signature_mismatch ? "text-danger" : ""}`}>
                            {app.signature_mismatch
                              ? "Signature mismatch"
                              : app.signer
                                ? "Signature verified"
                                : "Not verified"}
                          </div>
                        </td>
                        <td>
                          <span className={`badge ${badge.cls}`}>{badge.label}</span>
                        </td>
                        <td>
                          <span className={`cell-mono ${appBlocked ? "text-danger" : "muted"}`}>
                            {appBlocked}
                          </span>
                        </td>
                        <td className="text-right" onClick={(e) => e.stopPropagation()}>
                          <label
                            className={`switch ${app.isolated ? "" : "switch-ok"}`}
                            title={app.isolated ? "Restore network access" : "Isolate this application"}
                          >
                            <input
                              type="checkbox"
                              checked={!app.isolated}
                              disabled={busyId === app.app_id}
                              onChange={() => void toggle(app)}
                              aria-label={`${app.isolated ? "Restore network access for" : "Isolate"} ${
                                app.display_name
                              }`}
                            />
                            <span className="switch-track" />
                          </label>
                        </td>
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">
                          <strong>No applications found</strong>
                          Try a different search or filter.
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <aside className="inspector" aria-label="Application inspector">
          {selected ? (
            <>
              <div className="inspector-head">
                <div className="inspector-head-main">
                  <AppIcon name={selected.display_name} path={selected.canonical_path} size="is-lg" />
                  <div style={{ minWidth: 0 }}>
                    <div className="inspector-title">{selected.display_name}</div>
                    <div className="inspector-sub">{selected.signer || "Unsigned binary"}</div>
                  </div>
                </div>
                <span className={`badge ${statusBadgeForApp(selected.isolated).cls}`}>
                  {statusBadgeForApp(selected.isolated).label}
                </span>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Identity</div>
                <div className="kv">
                  <div className="kv-row">
                    <span className="kv-key">App ID</span>
                    <span className="kv-val mono">{selected.app_id}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Bundle ID</span>
                    <span className="kv-val mono">{selected.bundle_id || "n/a"}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Executable</span>
                    <span className="kv-val mono">{selected.canonical_path}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Signer</span>
                    <span className={`kv-val ${selected.signature_mismatch ? "text-danger" : ""}`}>
                      {selected.signer || "Unsigned"}
                      {selected.signature_mismatch ? " (mismatch)" : ""}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Last seen</span>
                    <span className="kv-val">{formatRelative(selected.last_seen_ts * 1000)}</span>
                  </div>
                </div>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Network access</div>
                <div className="option-list" role="radiogroup" aria-label={`Network access for ${selected.display_name}`}>
                  <label className={`option-card ${!selected.isolated ? "is-selected" : ""}`}>
                    <input
                      type="radio"
                      name="app-mode"
                      value="allow"
                      checked={!selected.isolated}
                      disabled={Boolean(busyId)}
                      onChange={() => void toggle(selected)}
                    />
                    <div>
                      <div className="option-title">Allow</div>
                      <div className="option-sub">
                        Connections are permitted unless a rule blocks them.
                      </div>
                    </div>
                  </label>
                  <label className={`option-card is-danger ${selected.isolated ? "is-selected" : ""}`}>
                    <input
                      type="radio"
                      name="app-mode"
                      value="isolate"
                      checked={selected.isolated}
                      disabled={Boolean(busyId)}
                      onChange={() => void toggle(selected)}
                    />
                    <div>
                      <div className="option-title">Isolate</div>
                      <div className="option-sub">
                        Block all network traffic for this app, its helpers, and child processes.
                      </div>
                    </div>
                  </label>
                </div>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Actions</div>
                <div className="inspector-actions">
                  <button
                    className={`btn ${selected.isolated ? "btn-ok" : "btn-danger-soft"} btn-block`}
                    disabled={Boolean(busyId)}
                    onClick={() => void toggle(selected)}
                  >
                    <Icon name={selected.isolated ? "unlock" : "lock"} className="icon-sm" />
                    <span>
                      {busyId === selected.app_id
                        ? "Applying…"
                        : selected.isolated
                          ? "Restore network access"
                          : "Isolate app & helpers"}
                    </span>
                  </button>
                </div>
                <div className="inspector-note">
                  {selected.isolated
                    ? "Existing connections are terminated and new ones are dropped before anything leaves this computer."
                    : "Isolation covers the app bundle, its helpers, and child processes it launches."}
                </div>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Recent blocked connections</div>
                <div className="activity-list">
                  {selectedAlerts.slice(0, 3).map((a, idx) => (
                    <div className="activity-row" key={`${a.id ?? "a"}-${idx}`}>
                      <div className="row" style={{ minWidth: 0 }}>
                        <span className="status-dot status-danger" />
                        <span className="mono ellipsis" title={a.dest_host || a.dest_ip}>
                          {a.dest_host || a.dest_ip}
                          {a.dest_port ? `:${a.dest_port}` : ""}
                        </span>
                      </div>
                      <span className="muted mono nowrap">
                        {formatClock(a.ts_ms)} · {a.dedup_count}×
                      </span>
                    </div>
                  ))}
                  {selectedAlerts.length === 0 && (
                    <div className="inspector-note">No blocked connections recorded for this app.</div>
                  )}
                </div>
                <button
                  className="btn btn-ghost btn-sm"
                  onClick={() => onViewAlerts(selected.display_name)}
                >
                  <span>View alerts for this app</span>
                  <Icon name="arrow-right" className="icon-sm" />
                </button>
              </div>
            </>
          ) : (
            <div className="empty-state">
              <strong>No application selected</strong>
              Pick an application to inspect its identity and permissions.
            </div>
          )}
        </aside>
      </div>
    </section>
  );
}
