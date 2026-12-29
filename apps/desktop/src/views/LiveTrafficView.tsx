import { useEffect, useMemo, useState } from "react";
import { ActiveFlow, AppIdentity, ThroughputSample, formatBytes } from "../api";
import { ChartBand, LiveStackedChart } from "../components/WaveChart";
import {
  Icon,
  AppIcon,
  appBandColor,
  appGradient,
  appIconPath,
  fetchAppIcon,
  formatClock,
  initials,
} from "../ui";

const RANGE_MS: Record<string, number> = {
  "1m": 60e3,
  "5m": 300e3,
  "15m": 900e3,
  "1h": 3600e3,
};

export function LiveTrafficView({
  flows,
  throughput,
  apps,
  live,
}: {
  flows: ActiveFlow[];
  throughput: ThroughputSample[];
  apps: AppIdentity[];
  live: boolean;
}) {
  const [range, setRange] = useState<"1m" | "5m" | "15m" | "1h">("5m");
  const [dir, setDir] = useState<"all" | "inbound" | "outbound">("all");
  const [showBlocked, setShowBlocked] = useState(true);
  const [search, setSearch] = useState("");
  const [hidden, setHidden] = useState<string[]>([]);

  const dirFlows = useMemo(
    () => flows.filter((f) => dir === "all" || f.direction === dir),
    [flows, dir],
  );

  const searchedFlows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return dirFlows
      .filter((f) => {
        if (!q) return true;
        return [f.app_name, f.dest_host || "", f.dest_ip, f.protocol, String(f.dest_port)].some(
          (s) => s.toLowerCase().includes(q),
        );
      })
      .sort((a, b) => b.last_seen_ts_ms - a.last_seen_ts_ms);
  }, [dirFlows, search]);

  const appRanking = useMemo(() => {
    const map = new Map<
      string,
      {
        name: string;
        appId: string | null;
        bytesIn: number;
        bytesOut: number;
        total: number;
        flowCount: number;
        dests: Set<string>;
      }
    >();
    // Rank using the selected direction; for the chart shares use the direction sum.
    for (const f of dirFlows) {
      const cur =
        map.get(f.app_name) || {
          name: f.app_name,
          appId: f.app_id,
          bytesIn: 0,
          bytesOut: 0,
          total: 0,
          flowCount: 0,
          dests: new Set<string>(),
        };
      cur.appId = cur.appId ?? f.app_id;
      cur.bytesIn += f.bytes_in;
      cur.bytesOut += f.bytes_out;
      cur.flowCount += 1;
      cur.dests.add(f.dest_host || f.dest_ip);
      cur.total =
        dir === "inbound"
          ? cur.bytesIn
          : dir === "outbound"
            ? cur.bytesOut
            : cur.bytesIn + cur.bytesOut;
      map.set(f.app_name, cur);
    }
    return Array.from(map.values()).sort((a, b) => b.total - a.total);
  }, [dirFlows, dir]);

  const totalBytes = appRanking.reduce((n, a) => n + a.total, 0) || 1;
  const q = search.trim().toLowerCase();
  const topApps = appRanking.slice(0, 5);

  // Resolve real app icons for the top talkers (used on the chart pins).
  const [iconByPath, setIconByPath] = useState<Record<string, string | null>>({});
  useEffect(() => {
    let alive = true;
    const paths = new Set<string>();
    topApps.forEach((a) => {
      const p = appIconPath(apps, a.appId, a.name);
      if (p) paths.add(p);
    });
    paths.forEach((p) => {
      if (iconByPath[p]) return;
      void fetchAppIcon(p).then((src) => {
        if (!alive || !src) return;
        setIconByPath((prev) => (prev[p] === src ? prev : { ...prev, [p]: src }));
      });
    });
    return () => {
      alive = false;
    };
  }, [topApps, apps, iconByPath]);

  // Latest daemon sample drives the legend shares so they match the plotted
  // per-app throughput (the share reflects the live rate, not flow totals).
  const latestPerApp = useMemo(() => {
    const last = throughput[throughput.length - 1];
    const total = last
      ? dir === "inbound"
        ? last.bytes_in_per_sec
        : dir === "outbound"
          ? last.bytes_out_per_sec
          : last.bytes_in_per_sec + last.bytes_out_per_sec
      : 0;
    const byName = new Map<string, number>();
    (last?.per_app ?? []).forEach((p) => {
      const v =
        dir === "inbound"
          ? p.bytes_in_per_sec
          : dir === "outbound"
            ? p.bytes_out_per_sec
            : p.bytes_in_per_sec + p.bytes_out_per_sec;
      byName.set(p.app_name.trim().toLowerCase(), (byName.get(p.app_name.trim().toLowerCase()) ?? 0) + v);
    });
    return { total, byName };
  }, [throughput, dir]);

  const bands: ChartBand[] = useMemo(() => {
    const { total: liveTotal, byName } = latestPerApp;
    const shareOf = (name: string, fallback: number) => {
      if (liveTotal <= 0) return fallback;
      return (byName.get(name.trim().toLowerCase()) ?? 0) / liveTotal;
    };
    const list: ChartBand[] = topApps
      .filter((a) => !q || a.name.toLowerCase().includes(q))
      .map((a, idx) => {
        const path = appIconPath(apps, a.appId, a.name);
        return {
          id: a.name,
          name: a.name,
          color: appBandColor(a.name, idx),
          share: shareOf(a.name, a.total / totalBytes),
          hidden: hidden.includes(a.name),
          gradient: appGradient(a.name),
          iconText: initials(a.name),
          iconSrc: path ? iconByPath[path] ?? null : null,
        };
      });
    // The "Other apps" band carries whatever throughput the named bands do
    // not account for, computed per sample inside the chart from `per_app`.
    if (!q && topApps.length > 0) {
      const listed = topApps.reduce((acc, a) => acc + shareOf(a.name, a.total / totalBytes), 0);
      list.push({
        id: "__other",
        name: "Other apps",
        color: "#64748b",
        share: liveTotal > 0 ? Math.max(0, 1 - listed) : 0,
        hidden: hidden.includes("__other"),
        isOther: true,
      });
    }
    return list;
  }, [topApps, totalBytes, hidden, q, apps, iconByPath, latestPerApp]);

  const rangeMs = RANGE_MS[range] || RANGE_MS["5m"];

  const toggleBand = (id: string) => {
    setHidden((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const dirLabel = dir === "all" ? "All traffic" : dir === "inbound" ? "Inbound" : "Outbound";

  return (
    <section className="view is-active" data-view="monitor" aria-label="Live traffic">
      <div className="view-scroll">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Flow metadata only — Ingall never captures or inspects packet payloads.
            </p>
          </div>
          <div className="page-actions">
            <div className="seg" role="tablist" aria-label="Time range">
              {(["1m", "5m", "15m", "1h"] as const).map((r) => (
                <button
                  key={r}
                  className={`seg-btn ${range === r ? "is-active" : ""}`}
                  onClick={() => setRange(r)}
                >
                  {r}
                </button>
              ))}
            </div>
          </div>
        </div>

        <section className="panel panel-chart">
          <div className="panel-head">
            <div>
              <div className="panel-title">Bandwidth by application</div>
              <div className="panel-sub">
                {dirLabel} · per-app throughput from ingalld · last {range}
              </div>
            </div>
            <div className="toolbar toolbar-inline">
              <div className="seg" role="tablist" aria-label="Direction">
                {(["all", "inbound", "outbound"] as const).map((v) => (
                  <button
                    key={v}
                    className={`seg-btn ${dir === v ? "is-active" : ""}`}
                    onClick={() => setDir(v)}
                  >
                    {v === "all" ? "All" : v === "inbound" ? "Inbound" : "Outbound"}
                  </button>
                ))}
              </div>
              <label className="check-chip" title="Overlay blocked attempts on the chart">
                <input
                  type="checkbox"
                  checked={showBlocked}
                  onChange={(e) => setShowBlocked(e.target.checked)}
                />
                <span>Blocked overlay</span>
              </label>
              <label className="search-box search-box-sm">
                <Icon name="search" className="icon-sm" />
                <input
                  id="monSearch"
                  type="search"
                  placeholder="Filter apps…"
                  autoComplete="off"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </label>
            </div>
          </div>

          <div className="chart-wrap chart-wrap-mon">
            <LiveStackedChart
              samples={throughput}
              bands={bands}
              direction={dir}
              showBlocked={showBlocked}
              live={live}
              rangeMs={rangeMs}
            />
          </div>

          <div className="chart-legend">
            {bands.length > 0 ? (
              bands.map((b) => (
                <button
                  key={b.id}
                  className={`legend-item legend-toggle ${b.hidden ? "is-off" : ""}`}
                  aria-pressed={!b.hidden}
                  title={`${b.hidden ? "Show" : "Hide"} ${b.name} on the graph`}
                  onClick={() => toggleBand(b.id)}
                >
                  <i className="legend-swatch" style={{ background: b.color }} />
                  {b.name}{" "}
                  <span className="legend-value">{(b.share * 100).toFixed(0)}%</span>
                </button>
              ))
            ) : (
              <span className="legend-item">
                <i className="legend-swatch swatch-accent" />
                All traffic (no active app flows yet)
              </span>
            )}
            {showBlocked && (
              <span className="legend-item">
                <i className="legend-swatch swatch-danger" />
                Blocked attempts
              </span>
            )}
          </div>
        </section>

        <div className="monitor-grid">
          <section className="panel">
            <div className="panel-head">
              <div>
                <div className="panel-title">Top talkers</div>
                <div className="panel-sub">
                  Ranked by {dir === "all" ? "total" : dir} bytes in active flows
                </div>
              </div>
            </div>
            <div className="rank-list">
              {appRanking
                .filter((a) => !q || a.name.toLowerCase().includes(q))
                .slice(0, 8)
                .map((a, idx) => {
                  const max = appRanking[0]?.total || 1;
                  return (
                    <div className="rank-row" key={a.name}>
                      <span className="rank-num">{idx + 1}</span>
                      <AppIcon name={a.name} path={appIconPath(apps, a.appId, a.name)} />
                      <div className="rank-main">
                        <div className="rank-name">{a.name}</div>
                        <div className="rank-sub mono">
                          {a.flowCount} flow{a.flowCount === 1 ? "" : "s"} · {a.dests.size} destination
                          {a.dests.size === 1 ? "" : "s"}
                        </div>
                        <div className="meter">
                          <div
                            className="meter-fill"
                            style={{
                              width: `${Math.max(2, Math.min(100, (a.total / max) * 100))}%`,
                              background: appBandColor(a.name, idx),
                            }}
                          />
                        </div>
                      </div>
                      <div className="rank-value">
                        <div className="text-accent">↓ {formatBytes(a.bytesIn)}</div>
                        <div className="text-ok">↑ {formatBytes(a.bytesOut)}</div>
                      </div>
                    </div>
                  );
                })}
              {appRanking.length === 0 && (
                <div className="empty-state">
                  <strong>No active flows</strong>
                  ingalld has not reported any active connections yet.
                </div>
              )}
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <div>
                <div className="panel-title">Live flow stream</div>
                <div className="panel-sub">
                  {searchedFlows.length} flow{searchedFlows.length === 1 ? "" : "s"} · metadata only, no payload
                  capture
                </div>
              </div>
            </div>
            <div className="table-wrap table-wrap-flat">
              <table className="data-table data-table-compact">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Application</th>
                    <th>Destination</th>
                    <th>Transfer</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {searchedFlows.slice(0, 24).map((f) => {
                    const dest = f.dest_host || f.dest_ip;
                    return (
                      <tr key={f.flow_id}>
                        <td className="cell-mono muted">{formatClock(f.last_seen_ts_ms)}</td>
                        <td>
                          <div className="table-cell-app" style={{ gap: 8 }}>
                            <AppIcon name={f.app_name} path={appIconPath(apps, f.app_id, f.app_name)} size="is-sm" />
                            <div className="cell-title" style={{ maxWidth: 96 }}>
                              {f.app_name}
                            </div>
                          </div>
                        </td>
                        <td>
                          <div
                            className="cell-mono ellipsis"
                            style={{ maxWidth: 150 }}
                            title={dest}
                          >
                            {dest}
                          </div>
                          <div className="cell-sub mono">
                            {f.protocol.toUpperCase()} :{f.dest_port}
                            {f.direction === "inbound" ? " · inbound" : ""}
                          </div>
                        </td>
                        <td className="cell-mono">
                          ↓ {formatBytes(f.bytes_in)} · ↑ {formatBytes(f.bytes_out)}
                        </td>
                        <td>
                          {f.direction === "inbound" ? (
                            <span className="badge badge-accent">Inbound</span>
                          ) : (
                            <span className="badge badge-ok">Allowed</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  {searchedFlows.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">
                          <strong>No flows match</strong>
                          Try a different filter or search.
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>
    </section>
  );
}
