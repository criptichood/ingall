import { useEffect, useMemo, useRef, useState } from "react";
import {
  ActiveFlow,
  AppIdentity,
  BlockedEvent,
  Direction,
  IpGeo,
  LocalLocation,
  Rule,
  formatBytes,
  lookupIps,
} from "../api";
import { CountryStat, WorldMap, nodeStatusOf } from "../components/WorldMap";
import { countryEntry } from "../components/worldData";
import { analyzeConnection } from "../connectionPrivacy";
import { Icon, AppIcon, Modal, appIconPath, countryFlag, countryName } from "../ui";

export function DestinationsView({
  flows,
  alerts,
  rules,
  apps,
  local,
  onRefreshLocation,
  onSetTimezone,
  locationBusy = false,
  locationUpdatedAt = null,
  onAddGeoRule,
  onToggleRule,
}: {
  flows: ActiveFlow[];
  alerts: BlockedEvent[];
  rules: Rule[];
  apps: AppIdentity[];
  local: LocalLocation | null;
  onRefreshLocation?: () => Promise<void>;
  onSetTimezone?: (timezone: string) => Promise<void>;
  locationBusy?: boolean;
  locationUpdatedAt?: number | null;
  onAddGeoRule: (country: string, direction: Direction) => Promise<void>;
  onToggleRule: (rule: Rule) => Promise<void>;
}) {
  const [mode, setMode] = useState<"world" | "list" | "heatmap">("world");
  const [filter, setFilter] = useState<"all" | "blocked" | "untrusted">("all");
  const [search, setSearch] = useState("");
  const [dir, setDir] = useState<"all" | "inbound" | "outbound">("all");
  const [blockDir, setBlockDir] = useState<Direction>("outbound");
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [busyCode, setBusyCode] = useState<string | null>(null);
  const [tzDialog, setTzDialog] = useState<{ target: string; restore: boolean } | null>(null);
  const [tzBusy, setTzBusy] = useState(false);
  const [tzError, setTzError] = useState<string | null>(null);
  const [previousTimezone, setPreviousTimezone] = useState<string | null>(null);
  const assessment = useMemo(() => analyzeConnection(local), [local]);
  const exitTimezone = local?.timezone ?? null;
  const canAlignTimezone = Boolean(assessment?.timezoneMismatch && exitTimezone && onSetTimezone);
  const canRestoreTimezone = Boolean(
    previousTimezone && local?.systemTimezone && local.systemTimezone !== previousTimezone && onSetTimezone,
  );

  const applyTimezone = async () => {
    if (!tzDialog || !onSetTimezone || tzBusy) return;
    setTzBusy(true);
    setTzError(null);
    try {
      const before = local?.systemTimezone ?? null;
      await onSetTimezone(tzDialog.target);
      if (!tzDialog.restore && before && before !== tzDialog.target) setPreviousTimezone(before);
      if (tzDialog.restore) setPreviousTimezone(null);
      setTzDialog(null);
    } catch (err) {
      setTzError(err instanceof Error ? err.message : String(err));
    } finally {
      setTzBusy(false);
    }
  };

  const countryBlockRules = useMemo(
    () =>
      rules.filter(
        (r) =>
          r.scope === "country" &&
          r.action === "block" &&
          Boolean(r.match_criteria.country),
      ),
    [rules],
  );

  const enabledBlockRuleFor = (code: string) =>
    countryBlockRules.find(
      (r) => r.enabled && String(r.match_criteria.country).toUpperCase() === code.toUpperCase(),
    );

  const blockedCountries = useMemo(
    () =>
      new Set(
        countryBlockRules
          .filter((r) => r.enabled)
          .map((r) => String(r.match_criteria.country).toUpperCase()),
      ),
    [countryBlockRules],
  );

  const stats = useMemo(() => {
    const map = new Map<string, CountryStat>();
    const get = (code: string) => {
      let cur = map.get(code);
      if (!cur) {
        cur = { code, allowed: 0, blocked: 0, bytes: 0, apps: [] };
        map.set(code, cur);
      }
      return cur;
    };
    for (const f of flows) {
      if (!f.country) continue;
      if (dir !== "all" && f.direction !== dir) continue;
      const cur = get(f.country.toUpperCase());
      cur.allowed += 1;
      cur.bytes += f.bytes_in + f.bytes_out;
      if (!cur.apps.includes(f.app_name)) cur.apps.push(f.app_name);
    }
    for (const a of alerts) {
      if (!a.country) continue;
      if (dir !== "all" && a.direction !== dir) continue;
      const cur = get(a.country.toUpperCase());
      cur.blocked += a.dedup_count;
      if (!cur.apps.includes(a.app_name)) cur.apps.push(a.app_name);
    }
    blockedCountries.forEach((code) => get(code));
    return map;
  }, [flows, alerts, dir, blockedCountries]);

  // Active flow direction per country, used to animate the map links
  // (outbound = this device → destination, inbound = reversed).
  const flowDir = useMemo(() => {
    const out: Record<string, "in" | "out" | "both"> = {};
    for (const f of flows) {
      if (!f.country) continue;
      if (dir !== "all" && f.direction !== dir) continue;
      const code = f.country.toUpperCase();
      const d = f.direction === "inbound" ? "in" : "out";
      const cur = out[code];
      out[code] = !cur ? d : cur === d ? cur : "both";
    }
    return out;
  }, [flows, dir]);

  const q = search.trim().toLowerCase();

  const visibleFlows = useMemo(() => {
    return flows
      .filter((f) => dir === "all" || f.direction === dir)
      .filter((f) => {
        if (!q) return true;
        return [f.app_name, f.dest_host || "", f.dest_ip, f.country || "", f.protocol].some((s) =>
          s.toLowerCase().includes(q),
        );
      })
      .sort((a, b) => b.last_seen_ts_ms - a.last_seen_ts_ms);
  }, [flows, dir, q]);

  const countryCodes = useMemo(() => {
    const codes = new Set<string>();
    stats.forEach((_, code) => codes.add(code));
    blockedCountries.forEach((c) => codes.add(c));
    return Array.from(codes).sort((a, b) => {
      const ab = blockedCountries.has(a) ? 1 : 0;
      const bb = blockedCountries.has(b) ? 1 : 0;
      if (ab !== bb) return bb - ab;
      return (stats.get(b)?.bytes || 0) - (stats.get(a)?.bytes || 0);
    });
  }, [stats, blockedCountries]);

  const blockedFlowCount = stateBlockedCount(stats);
  const selectedStat = selectedNode ? stats.get(selectedNode) : null;

  const selectedFlows = useMemo(() => {
    if (!selectedNode) return [];
    return flows
      .filter((f) => (f.country || "").toUpperCase() === selectedNode)
      .sort((a, b) => b.last_seen_ts_ms - a.last_seen_ts_ms);
  }, [flows, selectedNode]);

  // ASN / organisation enrichment for the selected country's destination IPs.
  const [ipGeo, setIpGeo] = useState<Record<string, IpGeo>>({});
  const geoAskedRef = useRef<Set<string>>(new Set());
  useEffect(() => {
    if (!selectedNode) return;
    const missing = Array.from(new Set(selectedFlows.map((f) => f.dest_ip))).filter(
      (ip) => !geoAskedRef.current.has(ip),
    );
    if (!missing.length) return;
    missing.forEach((ip) => geoAskedRef.current.add(ip));
    let alive = true;
    void lookupIps(missing).then((list) => {
      if (!alive || !list.length) return;
      setIpGeo((prev) => {
        const next = { ...prev };
        list.forEach((g) => {
          next[g.ip] = g;
        });
        return next;
      });
    });
    return () => {
      alive = false;
    };
  }, [selectedFlows, selectedNode]);

  const block = async (code: string) => {
    if (busyCode) return;
    setBusyCode(code);
    try {
      await onAddGeoRule(code, blockDir);
    } finally {
      setBusyCode(null);
    }
  };
  const unblock = async (rule: Rule) => {
    if (busyCode) return;
    setBusyCode(String(rule.match_criteria.country || ""));
    try {
      await onToggleRule(rule);
    } finally {
      setBusyCode(null);
    }
  };

  return (
    <section className="view is-active" data-view="map" aria-label="Destinations">
      <div className="view-scroll">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Where your traffic goes, and which countries or networks are blocked. Domain and GeoIP matching is
              best-effort.
            </p>
          </div>
          <div className="page-actions">
            {onRefreshLocation && (
              <button
                className="btn btn-secondary btn-sm"
                disabled={locationBusy}
                title="Look up the current public egress IP so VPN or network changes update this device's location"
                onClick={() => void onRefreshLocation()}
              >
                <Icon name="refresh" className={`icon-sm ${locationBusy ? "spin" : ""}`} />
                <span>{locationBusy ? "Refreshing location…" : "Refresh location"}</span>
              </button>
            )}
            <div className="seg" role="tablist" aria-label="Map mode">
              {(["world", "list", "heatmap"] as const).map((m) => (
                <button
                  key={m}
                  className={`seg-btn ${mode === m ? "is-active" : ""}`}
                  onClick={() => setMode(m)}
                >
                  {m === "world" ? "World" : m === "list" ? "List" : "Heatmap"}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="notice notice-warn privacy-notice">
          <Icon name="shield" className="icon-sm" />
          <div>
            <strong>VPN and proxy notice:</strong> changing your IP does not guarantee anonymity. Browser
            fingerprinting, logged-in accounts (such as Google), cookies, WebRTC, timezone differences, and DNS can
            still identify you. Ingall inspects local routing, proxies, DNS, and egress metadata, but it cannot
            verify a provider&apos;s logging policy or vouch for the integrity of a VPN or SOCKS service.
          </div>
          {assessment && (
            <span className={`privacy-pill is-${assessment.grade}`}>
              {assessment.kindLabel} · {assessment.score}/100
            </span>
          )}
        </div>

        <section className="panel panel-map">
          <div className="toolbar toolbar-map" style={{ marginBottom: 12 }}>
            <div className="pill-filter" role="tablist" aria-label="Filter destinations">
              <button
                className={`pill ${filter === "all" ? "is-active" : ""}`}
                onClick={() => setFilter("all")}
              >
                All connections
              </button>
              <button
                className={`pill ${filter === "blocked" ? "is-active" : ""}`}
                onClick={() => setFilter("blocked")}
              >
                Blocked <span className="count">{blockedFlowCount}</span>
              </button>
              <button
                className={`pill ${filter === "untrusted" ? "is-active" : ""}`}
                onClick={() => setFilter("untrusted")}
              >
                Blocked countries <span className="count">{blockedCountries.size}</span>
              </button>
            </div>
            <div className="toolbar toolbar-inline" style={{ flexWrap: "wrap" }}>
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
              <label className="row" style={{ gap: 6, fontSize: 11.5, color: "var(--text-3)" }}>
                <span>Block as</span>
                <select
                  className="select"
                  style={{ height: 28, fontSize: 12 }}
                  value={blockDir}
                  onChange={(e) => setBlockDir(e.target.value as Direction)}
                  aria-label="Direction for new country block rules"
                >
                  <option value="outbound">Outbound</option>
                  <option value="inbound">Inbound</option>
                  <option value="both">Both</option>
                </select>
              </label>
              <label className="search-box search-box-sm">
                <Icon name="search" className="icon-sm" />
                <input
                  id="mapSearch"
                  type="search"
                  placeholder="Search IP, domain, country…"
                  autoComplete="off"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </label>
            </div>
          </div>

          <div className="map-stage">
            {mode === "world" && (
              <WorldMap
                stats={stats}
                blockedCountries={blockedCountries}
                selected={selectedNode}
                onSelect={(code) => setSelectedNode((prev) => (prev === code ? null : code))}
                filter={filter}
                query={search}
                local={local}
                flowDir={flowDir}
              />
            )}

            {mode === "list" && (
              <div className="map-list-wrap">
                <table className="data-table data-table-compact">
                  <thead>
                    <tr>
                      <th>Country</th>
                      <th>Destination</th>
                      <th>Transferred</th>
                      <th>Application</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleFlows.map((f) => (
                      <tr
                        key={f.flow_id}
                        className={`is-clickable ${f.country === selectedNode ? "is-selected" : ""}`}
                        onClick={() => setSelectedNode(f.country)}
                      >
                        <td>
                          <span className="flag" style={{ fontSize: 15 }}>
                            {countryFlag(f.country)}
                          </span>{" "}
                          {countryName(f.country)}
                        </td>
                        <td className="cell-mono">
                          {f.dest_host || f.dest_ip}:{f.dest_port}
                        </td>
                        <td className="cell-mono">{formatBytes(f.bytes_in + f.bytes_out)}</td>
                        <td>{f.app_name}</td>
                        <td>
                          <span className="badge badge-ok">Allowed</span>
                        </td>
                      </tr>
                    ))}
                    {visibleFlows.length === 0 && (
                      <tr>
                        <td colSpan={5}>
                          <div className="empty-state">No connections match this filter.</div>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}

            {mode === "heatmap" && (
              <div className="heat-grid">
                {countryCodes
                  .filter((code) => {
                    if (filter === "untrusted") return blockedCountries.has(code);
                    const a = stats.get(code);
                    if (filter === "blocked") return Boolean(a && (a.blocked > 0 || blockedCountries.has(code)));
                    if (!q) return true;
                    return code.toLowerCase().includes(q) || countryName(code).toLowerCase().includes(q);
                  })
                  .map((code) => {
                    const a = stats.get(code) || { code, allowed: 0, blocked: 0, bytes: 0, apps: [] };
                    const ruleBlocked = blockedCountries.has(code);
                    const blocked = ruleBlocked || (a.blocked > 0 && a.allowed === 0);
                    const mixed = !ruleBlocked && a.blocked > 0 && a.allowed > 0;
                    const max = Math.max(1, ...Array.from(stats.values()).map((s) => s.bytes));
                    return (
                      <button
                        key={code}
                        className={`heat-tile ${blocked ? "is-blocked" : mixed ? "is-mixed" : ""}`}
                        onClick={() => setSelectedNode(code)}
                      >
                        <span className="heat-flag">{countryFlag(code)}</span>
                        <span className="heat-name">{countryName(code)}</span>
                        <span className="heat-cc">
                          {code} · {a.allowed} conn{a.allowed === 1 ? "" : "s"}
                          {a.blocked ? ` · ${a.blocked} blocked` : ""}
                        </span>
                        <span className="heat-val">
                          {blocked ? "Blocked" : mixed ? `Mixed · ${formatBytes(a.bytes)}` : formatBytes(a.bytes)}
                        </span>
                        <span className="heat-bar">
                          <i
                            style={{
                              width: `${
                                blocked ? 100 : Math.max(4, (a.bytes / max) * 100)
                              }%`,
                            }}
                          />
                        </span>
                      </button>
                    );
                  })}
              </div>
            )}
          </div>

          {mode === "world" && selectedNode && (
            <div className="map-detail">
              {(() => {
                const entry = countryEntry(selectedNode);
                const a = selectedStat || { code: selectedNode, allowed: 0, blocked: 0, bytes: 0, apps: [] };
                const status = nodeStatusOf(selectedNode, stats, blockedCountries);
                const statusMeta =
                  status === "mixed"
                    ? { label: "Mixed", cls: "badge-warn" }
                    : status === "blocked"
                      ? { label: "Blocked", cls: "badge-danger" }
                      : status === "active"
                        ? { label: "Allowed", cls: "badge-ok" }
                        : { label: "No activity", cls: "badge-muted" };
                const rule = enabledBlockRuleFor(selectedNode);
                return (
                  <>
                    <div className="map-detail-head">
                      <div className="map-detail-title">
                        <span className="flag">{countryFlag(selectedNode)}</span>
                        <strong>{entry?.name ?? countryName(selectedNode)}</strong>
                        <span className="muted mono">{selectedNode}</span>
                        <span className={`badge ${statusMeta.cls}`}>{statusMeta.label}</span>
                      </div>
                      <div className="map-detail-actions">
                        {rule ? (
                          <button
                            className="btn btn-xs btn-ghost"
                            disabled={busyCode === selectedNode}
                            onClick={() => void unblock(rule)}
                          >
                            Unblock
                          </button>
                        ) : (
                          <button
                            className="btn btn-xs btn-danger-soft"
                            disabled={busyCode === selectedNode}
                            onClick={() => void block(selectedNode)}
                          >
                            Block {selectedNode}
                          </button>
                        )}
                        <button
                          className="icon-btn"
                          aria-label="Close country details"
                          title="Close"
                          onClick={() => setSelectedNode(null)}
                        >
                          <Icon name="x" className="icon-sm" />
                        </button>
                      </div>
                    </div>
                    <div className="map-detail-stats">
                      <span>
                        Active connections <b className="mono">{a.allowed}</b>
                      </span>
                      <span>
                        Blocked attempts <b className="mono text-danger">{a.blocked}</b>
                      </span>
                      <span>
                        Transferred <b className="mono">{formatBytes(a.bytes)}</b>
                      </span>
                      <span>
                        Apps <b>{a.apps.length ? a.apps.slice(0, 4).join(", ") : "n/a"}</b>
                      </span>
                    </div>
                    {selectedFlows.length > 0 ? (
                      <div className="table-wrap table-wrap-flat map-detail-table">
                        <table className="data-table data-table-compact">
                          <thead>
                            <tr>
                              <th>Application</th>
                              <th>Destination IP</th>
                              <th>Network</th>
                              <th>Port</th>
                              <th>Transferred</th>
                            </tr>
                          </thead>
                          <tbody>
                            {selectedFlows.map((f) => {
                              const geo = ipGeo[f.dest_ip];
                              return (
                                <tr key={f.flow_id}>
                                  <td>
                                    <div className="table-cell-app" style={{ gap: 8 }}>
                                      <AppIcon
                                        name={f.app_name}
                                        path={appIconPath(apps, f.app_id, f.app_name)}
                                        size="is-sm"
                                      />
                                      <div className="cell-title" style={{ maxWidth: 120 }}>
                                        {f.app_name}
                                      </div>
                                    </div>
                                  </td>
                                  <td className="cell-mono">
                                    {f.dest_ip}
                                    {geo?.countryCode && geo.countryCode !== selectedNode && (
                                      <span className="cell-sub"> · {geo.countryCode}</span>
                                    )}
                                  </td>
                                  <td>
                                    <div className="cell-title" style={{ fontWeight: 500, maxWidth: 200 }}>
                                      {geo?.asOrg ?? "n/a"}
                                    </div>
                                    <div className="cell-sub mono">
                                      {geo?.asn ? `AS${geo.asn}` : "Unknown network"}
                                    </div>
                                  </td>
                                  <td className="cell-mono">
                                    {f.protocol.toUpperCase()} :{f.dest_port}
                                  </td>
                                  <td className="cell-mono">
                                    ↓ {formatBytes(f.bytes_in)} · ↑ {formatBytes(f.bytes_out)}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="map-detail-empty">
                        No active connections to {entry?.name ?? countryName(selectedNode)} right now.
                        {a.blocked > 0 ? ` ${a.blocked} blocked attempt${a.blocked === 1 ? "" : "s"} recorded.` : ""}
                      </div>
                    )}
                  </>
                );
              })()}
            </div>
          )}

          <div className="map-legend">
            <span className="legend-item map-me-legend">
              <Icon name="locate" className="icon-sm" />
              {local ? (
                <>
                  This device{local.egressIp ? ` (${local.egressIp})` : ""} at{" "}
                  {`${local.city ? `${local.city}, ` : ""}${
                    local.countryCode ? countryName(local.countryCode) : "Unknown"
                  } (${local.timezone})`}
                  {local.source === "network" ? " via public IP lookup" : " via system timezone"}
                  {locationUpdatedAt ? ` · updated ${new Date(locationUpdatedAt).toLocaleTimeString()}` : ""}
                </>
              ) : (
                <>This device location unavailable</>
              )}
              {assessment && (
                <span className={`badge privacy-legend-badge is-${assessment.grade}`}>
                  {assessment.gradeLabel} · {assessment.score}/100
                </span>
              )}
            </span>
            <span className="legend-item">
              <i className="legend-dot dot-accent" />
              Allowed traffic
            </span>
            <span className="legend-item">
              <i className="legend-dot dot-danger" />
              Blocked attempt
            </span>
            <span className="legend-item">
              <i className="legend-dot dot-warn" />
              Mixed / isolated
            </span>
            <span className="legend-item">
              <i className="legend-dot dot-muted" />
              No activity
            </span>
          </div>
        </section>

        {assessment && (
          <section className="panel privacy-panel">
            <div className="panel-head">
              <div>
                <div className="panel-title">Connection integrity</div>
                <div className="panel-sub">
                  A local heuristic for how easily destinations, providers, or observers can identify or backtrack
                  this connection.
                </div>
              </div>
              <div className="privacy-panel-actions">
                {onRefreshLocation && (
                  <button
                    className="btn btn-secondary btn-sm"
                    disabled={locationBusy}
                    title="Re-run the egress lookup and local network posture checks"
                    onClick={() => void onRefreshLocation()}
                  >
                    <Icon name="refresh" className={`icon-sm ${locationBusy ? "spin" : ""}`} />
                    <span>{locationBusy ? "Checking…" : "Check again"}</span>
                  </button>
                )}
                <div className={`privacy-score is-${assessment.grade}`}>
                  <span className="privacy-score-num">{assessment.score}</span>
                  <span className="privacy-score-meta">
                    <strong>{assessment.gradeLabel}</strong>
                    <span>/100 · {assessment.kindLabel}</span>
                  </span>
                </div>
              </div>
            </div>
            <div className="privacy-layout">
              <div className="privacy-signals">
                {assessment.signals.map((sig) => (
                  <div className={`privacy-signal is-${sig.status}`} key={sig.id}>
                    <div className="privacy-signal-head">
                      <span>{sig.label}</span>
                      <i className="privacy-dot" />
                    </div>
                    <div className="privacy-signal-val">{sig.value}</div>
                    <div className="privacy-signal-detail">{sig.detail}</div>
                    {sig.id === "timezone" && (canAlignTimezone || canRestoreTimezone) && (
                      <div className="privacy-signal-actions">
                        {canAlignTimezone && exitTimezone && (
                          <button
                            type="button"
                            className="btn btn-xs btn-secondary"
                            onClick={() => {
                              setTzError(null);
                              setTzDialog({ target: exitTimezone, restore: false });
                            }}
                          >
                            <Icon name="clock" className="icon-sm" />
                            <span>Align timezone to {exitTimezone}</span>
                          </button>
                        )}
                        {canRestoreTimezone && previousTimezone && (
                          <button
                            type="button"
                            className="btn btn-xs btn-ghost"
                            onClick={() => {
                              setTzError(null);
                              setTzDialog({ target: previousTimezone, restore: true });
                            }}
                          >
                            Restore {previousTimezone}
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <div className="privacy-side">
                <div className="privacy-side-block">
                  <div className="privacy-side-title">What this cannot see</div>
                  <p>
                    Browser fingerprinting, cookies, logged-in accounts, WebRTC leaks inside a browser, device
                    identifiers, and the provider&apos;s logging or security practices are outside what a local
                    firewall can inspect. A VPN or SOCKS endpoint can be honest, logged, or malicious.
                  </p>
                </div>
                <div className="privacy-side-block">
                  <div className="privacy-side-title">How the rating works</div>
                  <p>
                    The score weighs whether the egress is masked, whether the default route or system proxy is
                    tunneled, timezone alignment, DNS resolver placement, and IPv4/IPv6 path consistency. Treat it
                    as guidance, not a guarantee of anonymity.
                  </p>
                </div>
                {assessment.warnings.length > 0 && (
                  <div className="privacy-side-block privacy-side-warn">
                    <div className="privacy-side-title">Signals to review</div>
                    <ul>
                      {assessment.signals
                        .filter((sig) => sig.status === "warn" || sig.status === "danger")
                        .map((sig) => (
                          <li key={sig.id}>
                            <strong>{sig.label}:</strong> {sig.value}
                          </li>
                        ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          </section>
        )}

        <div className="dash-grid dash-grid-map">
          <section className="panel">
            <div className="panel-head">
              <div>
                <div className="panel-title">Countries &amp; networks</div>
                <div className="panel-sub">Block or unblock a country for the selected direction</div>
              </div>
            </div>
            <div className="country-list">
              {countryCodes.map((code) => {
                const a = stats.get(code) || { code, allowed: 0, blocked: 0, bytes: 0, apps: [] };
                const rule = enabledBlockRuleFor(code);
                return (
                  <div className="country-row" key={code}>
                    <span className="flag">{countryFlag(code)}</span>
                    <div className="mini-main">
                      <div className="mini-title">
                        {countryName(code)}{" "}
                        <span className="muted mono" style={{ fontWeight: 500 }}>
                          {code}
                        </span>
                      </div>
                      <div className="mini-sub">
                        {rule
                          ? "Geo-block rule enabled"
                          : `${a.allowed} connection${a.allowed === 1 ? "" : "s"}${
                              a.blocked ? ` · ${a.blocked} blocked attempt${a.blocked === 1 ? "" : "s"}` : ""
                            }${a.apps[0] ? " · " + a.apps[0] : ""}`}
                      </div>
                    </div>
                    <div className="mini-right" style={{ marginRight: 6 }}>
                      <span className={`mini-value mono ${rule ? "text-danger" : ""}`}>
                        {rule ? "Blocked" : formatBytes(a.bytes)}
                      </span>
                    </div>
                    {rule ? (
                      <button
                        className="btn btn-xs btn-ghost"
                        disabled={busyCode === code}
                        onClick={() => void unblock(rule)}
                      >
                        Unblock
                      </button>
                    ) : (
                      <button
                        className="btn btn-xs btn-danger-soft"
                        disabled={busyCode === code}
                        onClick={() => void block(code)}
                      >
                        Block
                      </button>
                    )}
                  </div>
                );
              })}
              {countryCodes.length === 0 && (
                <div className="empty-state">
                  <strong>No destination data yet</strong>
                  Active flows and blocked alerts will appear here.
                </div>
              )}
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <div>
                <div className="panel-title">Active connections</div>
                <div className="panel-sub">
                  {visibleFlows.length} connection{visibleFlows.length === 1 ? "" : "s"} · click a row to locate it on
                  the map
                </div>
              </div>
            </div>
            <div className="table-wrap table-wrap-flat">
              <table className="data-table data-table-compact">
                <thead>
                  <tr>
                    <th>App</th>
                    <th>Destination</th>
                    <th>Country</th>
                    <th>Proto</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleFlows.map((f) => (
                    <tr
                      key={f.flow_id}
                      className={`is-clickable ${f.country === selectedNode ? "is-selected" : ""}`}
                      onClick={() => setSelectedNode(f.country)}
                    >
                      <td>
                        <div className="table-cell-app" style={{ gap: 8 }}>
                          <AppIcon name={f.app_name} path={appIconPath(apps, f.app_id, f.app_name)} size="is-sm" />
                          <div className="cell-title" style={{ maxWidth: 120 }}>
                            {f.app_name}
                          </div>
                        </div>
                      </td>
                      <td>
                        <div
                          className="cell-mono ellipsis"
                          style={{ maxWidth: 150 }}
                          title={f.dest_host || f.dest_ip}
                        >
                          {f.dest_host || f.dest_ip}
                        </div>
                        <div className="cell-sub mono">
                          {f.dest_ip}:{f.dest_port}
                        </div>
                      </td>
                      <td className="nowrap">
                        <span className="flag" style={{ fontSize: 14 }}>
                          {countryFlag(f.country)}
                        </span>{" "}
                        {f.country || "LAN"}
                      </td>
                      <td className="cell-mono">
                        {f.protocol.toUpperCase()} {f.dest_port}
                      </td>
                      <td>
                        {f.direction === "inbound" ? (
                          <span className="badge badge-accent">Inbound</span>
                        ) : (
                          <span className="badge badge-ok">Allowed</span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {visibleFlows.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">No connections match this filter.</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>

      {tzDialog && (
        <Modal
          title={tzDialog.restore ? "Restore previous timezone?" : "Align system timezone?"}
          sub={
            tzDialog.restore
              ? `Change the system timezone back to ${tzDialog.target}.`
              : `Match the system timezone to the active connection timezone (${tzDialog.target}).`
          }
          icon="clock"
          tone="accent"
          onClose={() => {
            if (!tzBusy) setTzDialog(null);
          }}
          footer={
            <>
              <button
                className="btn btn-secondary"
                disabled={tzBusy}
                onClick={() => setTzDialog(null)}
              >
                Cancel
              </button>
              <button className="btn btn-primary" disabled={tzBusy} onClick={() => void applyTimezone()}>
                {tzBusy ? "Updating…" : tzDialog.restore ? "Restore timezone" : "Align timezone"}
              </button>
            </>
          }
        >
          <div className="notice notice-warn">
            <Icon name="alert" className="icon-sm" />
            <div>
              {tzDialog.restore
                ? "This restores the system timezone recorded before alignment. Administrator approval may be required."
                : "This changes the macOS system timezone through an administrator prompt. It helps clock and IP timezones match while the VPN connection is active. Restore your original timezone when the VPN is disconnected if needed."}
            </div>
          </div>
          <div className="tz-change-row">
            <span className="kv-key">System timezone</span>
            <span className="mono">
              {local?.systemTimezone || "unknown"} → {tzDialog.target}
            </span>
          </div>
          {tzError && (
            <div className="notice notice-danger" style={{ marginTop: 10 }}>
              <Icon name="alert" className="icon-sm" />
              <div>{tzError}</div>
            </div>
          )}
        </Modal>
      )}
    </section>
  );
}

function stateBlockedCount(stats: Map<string, CountryStat>): number {
  let n = 0;
  stats.forEach((s) => (n += s.blocked));
  return n;
}
