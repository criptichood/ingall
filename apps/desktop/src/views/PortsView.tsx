import { useMemo, useState } from "react";
import { ListeningPort, Rule } from "../api";
import { Icon, directionText, scopeLabel } from "../ui";

function portKey(p: ListeningPort): string {
  return `${p.protocol}-${p.bind_addr}-${p.port}-${p.pid}`;
}

export function PortsView({
  ports,
  rules,
  onLockPort,
}: {
  ports: ListeningPort[];
  rules: Rule[];
  onLockPort: (p: ListeningPort) => Promise<void>;
}) {
  const [tab, setTab] = useState<"all" | "exposed" | "local">("all");
  const [search, setSearch] = useState("");
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const matchingRule = (p: ListeningPort) =>
    rules.find(
      (r) =>
        r.enabled &&
        r.scope === "listening_port" &&
        r.direction !== "outbound" &&
        r.match_criteria.port === p.port,
    );

  const exposedCount = ports.filter((p) => p.exposed).length;
  const localCount = ports.length - exposedCount;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return ports
      .filter((p) => {
        if (tab === "exposed" && !p.exposed) return false;
        if (tab === "local" && p.exposed) return false;
        if (!q) return true;
        return [String(p.port), p.protocol, p.bind_addr, p.process_name, String(p.pid)].some((s) =>
          s.toLowerCase().includes(q),
        );
      })
      .sort((a, b) => Number(b.exposed) - Number(a.exposed) || a.port - b.port);
  }, [ports, tab, search]);

  const selected =
    filtered.find((p) => portKey(p) === selectedKey) ?? filtered[0] ?? null;

  const lock = async (p: ListeningPort) => {
    const key = portKey(p);
    if (busyKey) return;
    setBusyKey(key);
    try {
      await onLockPort(p);
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <section className="view is-active" data-view="ports" aria-label="Open ports">
      <div className="split">
        <div className="main-panel">
          <div className="page-head page-head-compact">
            <div>
              <p className="page-sub" style={{ marginTop: 0 }}>
                Services listening on this machine. Exposed means reachable from other devices on the network.
              </p>
            </div>
          </div>

          <div className="kpi-grid kpi-grid-3">
            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">Listening ports</span>
                <span className="kpi-icon">
                  <Icon name="ports" />
                </span>
              </div>
              <div className="kpi-value">{ports.length}</div>
              <div className="kpi-meta">Across {new Set(ports.map((p) => p.pid)).size} processes</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">Exposed ports</span>
                <span className={`kpi-icon ${exposedCount ? "is-danger" : "is-ok"}`}>
                  <Icon name="globe" />
                </span>
              </div>
              <div className={`kpi-value ${exposedCount ? "text-danger" : "text-ok"}`}>{exposedCount}</div>
              <div className="kpi-meta">Reachable on your local network</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">Localhost only</span>
                <span className="kpi-icon is-ok">
                  <Icon name="lock" />
                </span>
              </div>
              <div className="kpi-value">{localCount}</div>
              <div className="kpi-meta">Not reachable from other machines</div>
            </div>
          </div>

          <div className="toolbar">
            <div className="seg tabs" role="tablist" aria-label="Filter ports">
              <button
                className={`seg-btn ${tab === "all" ? "is-active" : ""}`}
                onClick={() => setTab("all")}
              >
                All <span className="count">{ports.length}</span>
              </button>
              <button
                className={`seg-btn ${tab === "exposed" ? "is-active" : ""}`}
                onClick={() => setTab("exposed")}
              >
                Exposed <span className="count">{exposedCount}</span>
              </button>
              <button
                className={`seg-btn ${tab === "local" ? "is-active" : ""}`}
                onClick={() => setTab("local")}
              >
                Localhost only <span className="count">{localCount}</span>
              </button>
            </div>
            <label className="search-box">
              <Icon name="search" className="icon-sm" />
              <input
                id="portsSearch"
                type="search"
                placeholder="Search port, process, address…"
                autoComplete="off"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
          </div>

          <div className="table-card">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>Bind address</th>
                    <th>Process</th>
                    <th>Exposure</th>
                    <th className="th-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((p) => {
                    const rule = matchingRule(p);
                    const key = portKey(p);
                    return (
                      <tr
                        key={key}
                        className={`is-clickable ${key === selectedKey || (!selectedKey && selected === p) ? "is-selected" : ""} ${
                          p.exposed ? "is-blocked" : ""
                        }`}
                        onClick={() => setSelectedKey(key)}
                      >
                        <td className="cell-mono" style={{ color: "var(--text-1)", fontWeight: 600 }}>
                          :{p.port}
                        </td>
                        <td>
                          <span className="chip">{p.protocol.toUpperCase()}</span>
                        </td>
                        <td className="cell-mono">{p.bind_addr}</td>
                        <td>
                          <div className="cell-title">{p.process_name}</div>
                          <div className="cell-sub mono">PID {p.pid}</div>
                        </td>
                        <td>
                          {rule ? (
                            <span className="badge badge-ok badge-dot">Rule active</span>
                          ) : p.exposed ? (
                            <span className="badge badge-danger badge-dot">Exposed</span>
                          ) : (
                            <span className="badge badge-ok">Localhost only</span>
                          )}
                        </td>
                        <td className="text-right" onClick={(e) => e.stopPropagation()}>
                          {p.exposed && !rule ? (
                            <button
                              className="btn btn-xs btn-danger-soft"
                              disabled={busyKey === key}
                              onClick={() => void lock(p)}
                            >
                              <Icon name="lock" className="icon-sm" />
                              <span>Restrict</span>
                            </button>
                          ) : (
                            <span className="muted" style={{ fontSize: 11 }}>
                              n/a
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={6}>
                        <div className="empty-state">
                          <strong>No ports match</strong>
                          Try a different filter.
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <aside className="inspector" aria-label="Port inspector">
          {selected ? (
            (() => {
              const rule = matchingRule(selected);
              const key = portKey(selected);
              return (
                <>
                  <div className="inspector-head">
                    <div className="inspector-head-main">
                      <span
                        className="app-monogram is-lg"
                        style={{ background: "linear-gradient(135deg,#64748b,#1e293b)" }}
                      >
                        :{selected.port}
                      </span>
                      <div style={{ minWidth: 0 }}>
                        <div className="inspector-title">{selected.process_name}</div>
                        <div className="inspector-sub">
                          {selected.bind_addr}:{selected.port} · {selected.protocol.toUpperCase()}
                        </div>
                      </div>
                    </div>
                    {rule ? (
                      <span className="badge badge-ok">Rule active</span>
                    ) : selected.exposed ? (
                      <span className="badge badge-danger badge-dot">Exposed</span>
                    ) : (
                      <span className="badge badge-ok badge-dot">Local</span>
                    )}
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Socket details</div>
                    <div className="kv">
                      <div className="kv-row">
                        <span className="kv-key">Bind address</span>
                        <span className="kv-val mono">
                          {selected.bind_addr}:{selected.port}
                        </span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Protocol</span>
                        <span className="kv-val mono">{selected.protocol.toUpperCase()}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Process</span>
                        <span className="kv-val">{selected.process_name}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">Process ID</span>
                        <span className="kv-val mono">{selected.pid}</span>
                      </div>
                    </div>
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Exposure</div>
                    {selected.exposed ? (
                      <div className="notice notice-warn">
                        <Icon name="alert" className="icon-sm" />
                        <div>
                          <strong>Reachable from your local network.</strong> Any device that can route to this device
                          can connect to port {selected.port}.
                        </div>
                      </div>
                    ) : (
                      <div className="notice notice-ok">
                        <Icon name="check" className="icon-sm" />
                        <div>
                          <strong>Not reachable from other machines.</strong> Bound to {selected.bind_addr}, so only
                          this device can connect.
                        </div>
                      </div>
                    )}
                    {rule ? (
                      <div className="notice notice-ok">
                        <Icon name="shield" className="icon-sm" />
                        <div>
                          <strong>Inbound rule active:</strong> {rule.name}
                          <div className="mono" style={{ marginTop: 3, fontSize: 10.5 }}>
                            {scopeLabel(rule.scope)} · {directionText(rule.direction)} · priority {rule.priority}
                          </div>
                        </div>
                      </div>
                    ) : (
                      <div className="inspector-note">No inbound rule matches this port yet.</div>
                    )}
                  </div>

                  <div className="inspector-section">
                    <div className="inspector-section-title">Actions</div>
                    <div className="inspector-actions">
                      {selected.exposed && !rule ? (
                        <button
                          className="btn btn-danger-soft btn-block"
                          disabled={busyKey === key}
                          onClick={() => void lock(selected)}
                        >
                          <Icon name="lock" className="icon-sm" />
                          <span>{busyKey === key ? "Applying rule…" : "Restrict to localhost"}</span>
                        </button>
                      ) : (
                        <button
                          className="btn btn-secondary btn-block"
                          disabled
                        >
                          <Icon name={rule ? "shield" : "check"} className="icon-sm" />
                          <span>{rule ? "Inbound rule active" : "Already localhost only"}</span>
                        </button>
                      )}
                    </div>
                    <div className="inspector-note">
                      Restricting a port adds an inbound listener rule. Exposure scanning is informational; the rule
                      is what blocks connections.
                    </div>
                  </div>
                </>
              );
            })()
          ) : (
            <div className="empty-state">
              <strong>No port selected</strong>
              Choose a listening port to inspect it.
            </div>
          )}
        </aside>
      </div>
    </section>
  );
}
