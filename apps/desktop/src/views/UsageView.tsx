import React, { useEffect, useMemo, useState } from "react";
import { ActiveFlow, AppIdentity, UsageHourly, formatBytes, revealPath } from "../api";
import {
  Icon,
  Modal,
  AppIcon,
  appIconPath,
  clamp,
  copyText,
  countryFlag,
  downloadTextFile,
  fetchAppIconPalette,
  statusBadgeForApp,
  type IconPalette,
} from "../ui";

const RANGE_OPTIONS = [
  { hours: 24, label: "24h" },
  { hours: 48, label: "48h" },
  { hours: 168, label: "7d" },
  { hours: 720, label: "30d" },
];

const shortDateFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });

interface ChartPalette {
  id: string;
  name: string;
  down: string;
  up: string;
}

/** Curated chart palettes: download = primary, upload = secondary. */
const PALETTES: ChartPalette[] = [
  { id: "indigo", name: "Indigo / Cyan", down: "#6d7dfa", up: "#22d3ee" },
  { id: "sunset", name: "Amber / Coral", down: "#f59e0b", up: "#fb7185" },
  { id: "teal", name: "Teal / Lime", down: "#14b8a6", up: "#a3e635" },
  { id: "orchid", name: "Violet / Pink", down: "#a78bfa", up: "#f472b6" },
];
const PALETTE_STORAGE_KEY = "ingall.usagePalette";
const loadPaletteId = (): string => {
  try {
    const saved = window.localStorage.getItem(PALETTE_STORAGE_KEY);
    if (saved && PALETTES.some((p) => p.id === saved)) return saved;
  } catch {
    /* localStorage unavailable */
  }
  return "indigo";
};

export interface UsageAppRow {
  appId: string;
  appName: string;
  down: number;
  up: number;
  total: number;
}

export interface UsageHostRow {
  host: string;
  /** Resolved destination IP of the host (when known). */
  ip: string;
  country: string | null;
  bytes: number;
  /** App that transferred the most bytes to/from this host. */
  app: string;
  /** Number of distinct apps seen talking to this host. */
  appCount: number;
}

type UsageMenu =
  | { x: number; y: number; kind: "app"; app: UsageAppRow }
  | { x: number; y: number; kind: "host"; host: UsageHostRow };

export function UsageView({
  usage,
  hours,
  onChangeHours,
  flows,
  apps,
  viewKey = "usage",
  onNotify,
}: {
  usage: UsageHourly[];
  hours: number;
  onChangeHours: (h: number) => void;
  flows: ActiveFlow[];
  apps: AppIdentity[];
  /** View key for `data-view` (Dashboard hosts the data-usage view). */
  viewKey?: string;
  onNotify?: (message: string, tone?: "ok" | "danger" | "warn" | "info") => void;
}) {
  const [proto, setProto] = useState<"all" | "tcp" | "udp">("all");
  const [selectedApp, setSelectedApp] = useState<string | null>(null);
  const [expandApps, setExpandApps] = useState(false);
  const [expandHosts, setExpandHosts] = useState(false);
  const [menu, setMenu] = useState<UsageMenu | null>(null);
  const [detailApp, setDetailApp] = useState<UsageAppRow | null>(null);
  const [paletteId, setPaletteId] = useState<string>(() => loadPaletteId());
  const [appPalettes, setAppPalettes] = useState<Record<string, IconPalette | null>>({});
  const palette = PALETTES.find((p) => p.id === paletteId) ?? PALETTES[0];

  useEffect(() => {
    try {
      window.localStorage.setItem(PALETTE_STORAGE_KEY, paletteId);
    } catch {
      /* ignore */
    }
  }, [paletteId]);

  useEffect(() => {
    setSelectedApp(null);
    setExpandApps(false);
    setExpandHosts(false);
  }, [hours, proto]);

  useEffect(() => {
    setExpandHosts(false);
  }, [selectedApp]);

  // Close the context menu on outside click / scroll / Escape.
  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("pointerdown", close);
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    document.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("pointerdown", close);
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
      document.removeEventListener("keydown", onKey);
    };
  }, [menu]);

  const openAppMenu = (e: React.MouseEvent, app: UsageAppRow) => {
    e.preventDefault();
    e.stopPropagation();
    setMenu({ x: e.clientX, y: e.clientY, kind: "app", app });
  };
  const openHostMenu = (e: React.MouseEvent, host: UsageHostRow) => {
    e.preventDefault();
    e.stopPropagation();
    setMenu({ x: e.clientX, y: e.clientY, kind: "host", host });
  };
  const doCopy = async (text: string, label: string) => {
    const ok = await copyText(text);
    onNotify?.(ok ? `Copied ${label}` : "Could not copy to the clipboard", ok ? "ok" : "danger");
    setMenu(null);
  };
  const doReveal = async (path: string) => {
    setMenu(null);
    try {
      await revealPath(path);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : String(err), "danger");
    }
  };

  const detailInfo = detailApp ? apps.find((a) => a.app_id === detailApp.appId) ?? null : null;
  const detailPath = detailApp ? appIconPath(apps, detailApp.appId, detailApp.appName) : null;
  const detailFlows = useMemo(() => {
    if (!detailApp) return [] as ActiveFlow[];
    return flows
      .filter((f) => f.app_id === detailApp.appId || f.app_name === detailApp.appName)
      .sort((a, b) => b.last_seen_ts_ms - a.last_seen_ts_ms);
  }, [flows, detailApp]);

  const filtered = useMemo(
    () => usage.filter((u) => proto === "all" || u.proto === proto),
    [usage, proto],
  );

  /* ---- app aggregation ---- */
  const appRows = useMemo<UsageAppRow[]>(() => {
    const map = new Map<string, { appId: string; appName: string; down: number; up: number }>();
    for (const u of filtered) {
      const cur = map.get(u.app_id) || { appId: u.app_id, appName: u.app_name, down: 0, up: 0 };
      cur.down += u.bytes_in;
      cur.up += u.bytes_out;
      cur.appName = u.app_name;
      map.set(u.app_id, cur);
    }
    return Array.from(map.values())
      .map((r) => ({ ...r, total: r.down + r.up }))
      .sort((a, b) => b.total - a.total);
  }, [filtered]);

  const totalDown = appRows.reduce((n, r) => n + r.down, 0);
  const totalUp = appRows.reduce((n, r) => n + r.up, 0);

  /* ---- selected range window ---- */
  const nowMs = Date.now();
  const windowLabel = `${shortDateFmt.format(nowMs - hours * 3600e3)} to ${shortDateFmt.format(nowMs)}`;
  const share = 1;

  /* ---- per-app usage bars (top apps + Other bucket) ---- */
  const BAR_LIMIT = 12;
  const barRows = useMemo(() => {
    const rows: Array<{
      key: string;
      appId: string | null;
      name: string;
      down: number;
      up: number;
      total: number;
      otherCount?: number;
    }> = appRows
      .filter((r) => r.total > 0)
      .slice(0, BAR_LIMIT)
      .map((r) => ({
        key: r.appId,
        appId: r.appId,
        name: r.appName,
        down: r.down,
        up: r.up,
        total: r.total,
      }));
    const rest = appRows.filter((r) => r.total > 0).slice(BAR_LIMIT);
    if (rest.length) {
      const down = rest.reduce((n, r) => n + r.down, 0);
      const up = rest.reduce((n, r) => n + r.up, 0);
      rows.push({
        key: "__other",
        appId: null,
        name: `Other apps (${rest.length})`,
        down,
        up,
        total: down + up,
        otherCount: rest.length,
      });
    }
    return rows;
  }, [appRows]);
  const maxBarTotal = Math.max(1, ...barRows.map((b) => b.total));
  const activeAppCount = appRows.filter((r) => r.total > 0).length;
  const shownAppCount = barRows.filter((b) => b.appId !== null).length;
  const groupedOtherCount = barRows.reduce((n, b) => n + (b.otherCount ?? 0), 0);

  // Derive per-app chart colors from each app's real icon.
  const iconPalettePaths = useMemo(() => {
    const paths = new Set<string>();
    const add = (appId: string | null | undefined, appName: string | null | undefined) => {
      const p = appIconPath(apps, appId, appName);
      if (p) paths.add(p);
    };
    appRows.slice(0, 13).forEach((r) => add(r.appId, r.appName));
    (expandApps ? appRows : appRows.slice(0, 8)).forEach((r) => add(r.appId, r.appName));
    return Array.from(paths).sort();
  }, [appRows, apps, expandApps]);

  useEffect(() => {
    let alive = true;
    iconPalettePaths.forEach((path) => {
      void fetchAppIconPalette(path).then((pal) => {
        if (!alive || !pal) return;
        setAppPalettes((prev) => (prev[path] === pal ? prev : { ...prev, [path]: pal }));
      });
    });
    return () => {
      alive = false;
    };
  }, [iconPalettePaths]);

  const paletteFor = (appId: string | null | undefined, appName: string): IconPalette | null => {
    const path = appIconPath(apps, appId, appName);
    return path ? appPalettes[path] ?? null : null;
  };

  /* ---- hosts from active flows ---- */
  const hosts = useMemo<UsageHostRow[]>(() => {
    const byApp = selectedApp ? appRows.find((r) => r.appId === selectedApp) : null;
    const source = byApp
      ? flows.filter((f) => f.app_id === byApp.appId || f.app_name === byApp.appName)
      : flows;
    const map = new Map<
      string,
      {
        host: string;
        ip: string;
        country: string | null;
        bytes: number;
        apps: Map<string, number>;
      }
    >();
    for (const f of source) {
      const host = f.dest_host || f.dest_ip;
      const cur = map.get(host) || {
        host,
        ip: f.dest_ip || "",
        country: f.country,
        bytes: 0,
        apps: new Map<string, number>(),
      };
      const flowBytes = f.bytes_in + f.bytes_out;
      cur.bytes += flowBytes;
      if (!cur.ip && f.dest_ip) cur.ip = f.dest_ip;
      cur.apps.set(f.app_name, (cur.apps.get(f.app_name) || 0) + flowBytes);
      if (!cur.country && f.country) cur.country = f.country;
      map.set(host, cur);
    }
    return Array.from(map.values())
      .map((r) => {
        const ranked = Array.from(r.apps.entries()).sort((a, b) => b[1] - a[1]);
        return {
          host: r.host,
          ip: r.ip,
          country: r.country,
          bytes: r.bytes,
          app: ranked[0]?.[0] || "Unknown app",
          appCount: r.apps.size,
        };
      })
      .sort((a, b) => b.bytes - a.bytes);
  }, [flows, selectedApp, appRows]);

  /* ---- traffic types ---- */
  const typeRows = useMemo(() => {
    const map = new Map<string, number>();
    for (const u of filtered) {
      map.set(u.proto, (map.get(u.proto) || 0) + u.bytes_in + u.bytes_out);
    }
    const rows = Array.from(map.entries()).map(([key, bytes]) => ({
      key,
      name: key === "tcp" ? "TCP" : key === "udp" ? "UDP" : key.toUpperCase(),
      desc: key === "tcp" ? "Stream traffic" : key === "udp" ? "Datagrams" : "Other",
      bytes,
      color: key === "udp" ? "var(--u-up)" : "var(--u-down)",
    }));
    return rows.sort((a, b) => b.bytes - a.bytes);
  }, [filtered]);

  /* ---- export ---- */
  const exportCsv = () => {
    const lines = ["app,total_bytes,download_bytes,upload_bytes,share_of_window"];
    appRows.forEach((r) => {
      const total = r.total * share;
      lines.push(
        [
          `"${r.appName.replace(/"/g, '""')}"`,
          Math.round(total),
          Math.round(r.down * share),
          Math.round(r.up * share),
          total > 0 ? (total / ((totalDown + totalUp) * share || 1)).toFixed(6) : "0",
        ].join(","),
      );
    });
    downloadTextFile(`ingall-usage-${hours}h.csv`, lines.join("\n"));
  };

  /* ---- donut geometry ---- */
  const totalShown = (totalDown + totalUp) * share;
  const downShown = totalDown * share;
  const upShown = totalUp * share;
  const donutTotal = Math.max(1, downShown + upShown);
  const donutR = 52;
  const donutC = 2 * Math.PI * donutR;
  const downLen = (downShown / donutTotal) * donutC;
  const upLen = (upShown / donutTotal) * donutC;
  const maxApp = appRows[0]?.total || 1;
  const upRatio = downShown > 0 ? clamp((upShown / downShown) * 100, 3, 100) : 3;
  const downText = formatBytes(downShown);
  const upText = formatBytes(upShown);
  const downParts = downText.split(" ");
  const upParts = upText.split(" ");

  const selectedAppRow = selectedApp ? appRows.find((r) => r.appId === selectedApp) : null;

  return (
    <section
      className="view is-active usage-view"
      data-view={viewKey}
      data-palette={palette.id}
      style={{ "--u-down": palette.down, "--u-up": palette.up } as React.CSSProperties}
      aria-label="Data usage"
    >
      <div className="view-scroll">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Download and upload volumes by app, host, and traffic type. Rolled up hourly and stored locally.
            </p>
          </div>
          <div className="page-actions">
            <div
              className="palette-picker"
              role="group"
              aria-label="Totals chart color palette"
              title="Colors for totals (app bars follow each app icon)"
            >
              {PALETTES.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`palette-dot ${paletteId === p.id ? "is-active" : ""}`}
                  title={`${p.name} colors`}
                  aria-label={`${p.name} palette`}
                  aria-pressed={paletteId === p.id}
                  onClick={() => setPaletteId(p.id)}
                >
                  <i style={{ background: p.down }} />
                  <i style={{ background: p.up }} />
                </button>
              ))}
            </div>
            <div className="seg" role="tablist" aria-label="Usage range">
              {RANGE_OPTIONS.map((opt) => (
                <button
                  key={opt.hours}
                  className={`seg-btn ${hours === opt.hours ? "is-active" : ""}`}
                  onClick={() => onChangeHours(opt.hours)}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            <div className="seg" role="tablist" aria-label="Protocol">
              {(["all", "tcp", "udp"] as const).map((p) => (
                <button
                  key={p}
                  className={`seg-btn ${proto === p ? "is-active" : ""}`}
                  onClick={() => setProto(p)}
                >
                  {p === "all" ? "All" : p.toUpperCase()}
                </button>
              ))}
            </div>
            <button className="btn btn-secondary" onClick={exportCsv}>
              <Icon name="download" className="icon-sm" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        <section className="panel usage-panel">
          <div className="usage-panel-head">
            <div className="usage-panel-title">{windowLabel}</div>
            <div className="usage-panel-meta">
              {RANGE_OPTIONS.find((o) => o.hours === hours)?.label || `${hours}h`} ·{" "}
              {proto === "all" ? "TCP + UDP" : proto.toUpperCase()} · {appRows.length} app
              {appRows.length === 1 ? "" : "s"} · {hosts.length} host{hosts.length === 1 ? "" : "s"}
              {share < 0.999 ? ` · ${(share * 100).toFixed(0)}% of period` : ""}
            </div>
          </div>

          <div className="usage-columns">
            {/* ---- Overview ---- */}
            <div className="usage-col usage-col-summary">
              <div className="usage-col-head">
                <span>Overview</span>
                <span className="usage-col-meta">{appRows.length} apps</span>
              </div>
              <div className="usage-summary-body">
                <div className="usage-donut-wrap">
                  <svg
                    className="usage-donut"
                    viewBox="0 0 140 140"
                    role="img"
                    aria-label={`Total usage ${formatBytes(totalShown)}`}
                  >
                    <circle cx="70" cy="70" r={donutR} fill="none" stroke="var(--surface-3)" strokeWidth="15" />
                    <circle
                      cx="70"
                      cy="70"
                      r={donutR}
                      fill="none"
                      stroke="var(--u-down)"
                      strokeWidth="15"
                      strokeDasharray={`${downLen} ${donutC - downLen}`}
                      transform="rotate(-90 70 70)"
                    />
                    <circle
                      cx="70"
                      cy="70"
                      r={donutR}
                      fill="none"
                      stroke="var(--u-up)"
                      strokeWidth="15"
                      strokeDasharray={`${upLen} ${donutC - upLen}`}
                      strokeDashoffset={-downLen}
                      transform="rotate(-90 70 70)"
                    />
                    <text x="70" y="64" textAnchor="middle" className="donut-caption">
                      Total
                    </text>
                    <text x="70" y="84" textAnchor="middle" className="donut-total">
                      {formatBytes(totalShown)}
                    </text>
                  </svg>
                </div>
                <div className="usage-legend">
                  <div className="usage-legend-row">
                    <span className="legend-item">
                      <i className="legend-swatch" style={{ background: "var(--u-down)" }} />
                      Downloaded
                    </span>
                    <strong>{downText}</strong>
                  </div>
                  <div className="usage-legend-row">
                    <span className="legend-item">
                      <i className="legend-swatch" style={{ background: "var(--u-up)" }} />
                      Uploaded
                    </span>
                    <strong>{upText}</strong>
                  </div>
                </div>
                <div className="usage-mini-bars">
                  <div className="usage-mini-bar">
                    <div className="usage-mini-track">
                      <i style={{ height: "100%", background: "var(--u-down)" }} />
                    </div>
                    <div className="usage-mini-label">Down</div>
                    <div className="usage-mini-val mono">{downParts[0]}</div>
                    <div className="usage-mini-unit mono">{downParts[1]}</div>
                  </div>
                  <div className="usage-mini-bar">
                    <div className="usage-mini-track">
                      <i style={{ height: `${upRatio}%`, background: "var(--u-up)" }} />
                    </div>
                    <div className="usage-mini-label">Up</div>
                    <div className="usage-mini-val mono">{upParts[0]}</div>
                    <div className="usage-mini-unit mono">{upParts[1]}</div>
                  </div>
                </div>
              </div>
            </div>

            {/* ---- Apps ---- */}
            <div className="usage-col">
              <div className="usage-col-head">
                <span>Apps</span>
                <span className="usage-col-meta">{appRows.length}</span>
              </div>
              <div className="usage-col-body usage-list-body">
                {(expandApps ? appRows : appRows.slice(0, 8)).map((r) => {
                  const iconPal = paletteFor(r.appId, r.appName);
                  return (
                    <button
                      key={r.appId}
                      className={`usage-item ${selectedApp === r.appId ? "is-selected" : ""}`}
                      aria-pressed={selectedApp === r.appId}
                      title={`Filter hosts for ${r.appName} · right-click for details`}
                      onClick={() => setSelectedApp(selectedApp === r.appId ? null : r.appId)}
                      onContextMenu={(e) => openAppMenu(e, r)}
                    >
                      <AppIcon name={r.appName} path={appIconPath(apps, r.appId, r.appName)} size="is-sm" />
                      <span className="usage-item-main">
                        <span className="usage-item-top">
                          <span className="usage-item-name">{r.appName}</span>
                          <span className="usage-item-val">{formatBytes(r.total * share)}</span>
                        </span>
                        <span className="usage-item-bar">
                          <i
                            style={{
                              width: `${clamp((r.total / maxApp) * 100, 3, 100)}%`,
                              background: iconPal ? iconPal.base : "var(--u-down)",
                            }}
                          />
                        </span>
                      </span>
                    </button>
                  );
                })}
                {appRows.length === 0 && <div className="usage-empty">No usage recorded in this window yet.</div>}
              </div>
              {appRows.length > 8 && (
                <button
                  type="button"
                  className="usage-item usage-item-more usage-col-footer"
                  aria-expanded={expandApps}
                  title={expandApps ? "Collapse the app list" : "Show all apps in this column"}
                  onClick={() => setExpandApps((v) => !v)}
                >
                  <span className="usage-more-icon">
                    <Icon name={expandApps ? "chevron-down" : "grid"} className="icon-sm" />
                  </span>
                  <span className="usage-item-main">
                    <span className="usage-item-top">
                      <span className="usage-item-name">
                        {expandApps ? "Show fewer apps" : `Show all ${appRows.length} apps`}
                      </span>
                      <span className="usage-item-val">
                        {expandApps
                          ? `${appRows.length} apps`
                          : formatBytes(appRows.slice(8).reduce((n, r) => n + r.total, 0) * share)}
                      </span>
                    </span>
                    {!expandApps && (
                      <span className="usage-item-sub">+{appRows.length - 8} more apps</span>
                    )}
                  </span>
                </button>
              )}
            </div>

            {/* ---- Hosts ---- */}
            <div className="usage-col">
              <div className="usage-col-head">
                <span>
                  Hosts
                  {selectedAppRow ? <span className="usage-col-filter"> · {selectedAppRow.appName}</span> : null}
                </span>
                <span className="usage-col-meta">
                  {selectedAppRow ? (
                    <button className="link-btn" onClick={() => setSelectedApp(null)}>
                      Clear
                    </button>
                  ) : (
                    hosts.length
                  )}
                </span>
              </div>
              <div className="usage-col-body usage-list-body">
                {(expandHosts ? hosts : hosts.slice(0, 8)).map((h) => (
                  <div
                    className="usage-item usage-item-static"
                    key={h.host}
                    title={`${h.host}: ${h.app}${h.appCount > 1 ? ` +${h.appCount - 1} more` : ""} · right-click to copy or see details`}
                    onContextMenu={(e) => openHostMenu(e, h)}
                  >
                    <span className="flag usage-flag">{countryFlag(h.country)}</span>
                    <span className="usage-item-main">
                      <span className="usage-item-top">
                        <span className="usage-item-name mono" title={h.host}>
                          {h.host}
                        </span>
                        <span className="usage-item-val">{formatBytes(h.bytes)}</span>
                      </span>
                      <span className="usage-item-sub usage-host-app" title={h.app}>
                        {h.app}
                        {h.appCount > 1 ? ` +${h.appCount - 1}` : ""}
                      </span>
                    </span>
                  </div>
                ))}
                {hosts.length === 0 && (
                  <div className="usage-empty">
                    {selectedAppRow
                      ? `${selectedAppRow.appName} has no active connections to attribute hosts.`
                      : "No active connections to attribute hosts. Run some traffic and refresh."}
                  </div>
                )}
              </div>
              {hosts.length > 8 && (
                <button
                  type="button"
                  className="usage-item usage-item-more usage-col-footer"
                  aria-expanded={expandHosts}
                  title={expandHosts ? "Collapse the host list" : "Show all hosts in this column"}
                  onClick={() => setExpandHosts((v) => !v)}
                >
                  <span className="usage-more-icon">
                    <Icon name={expandHosts ? "chevron-down" : "grid"} className="icon-sm" />
                  </span>
                  <span className="usage-item-main">
                    <span className="usage-item-top">
                      <span className="usage-item-name">
                        {expandHosts ? "Show fewer hosts" : `Show all ${hosts.length} hosts`}
                      </span>
                      <span className="usage-item-val">
                        {expandHosts
                          ? `${hosts.length} hosts`
                          : formatBytes(hosts.slice(8).reduce((n, h) => n + h.bytes, 0))}
                      </span>
                    </span>
                    {!expandHosts && (
                      <span className="usage-item-sub">+{hosts.length - 8} more hosts</span>
                    )}
                  </span>
                </button>
              )}
            </div>

            {/* ---- Traffic type ---- */}
            <div className="usage-col">
              <div className="usage-col-head">
                <span>Traffic type</span>
                <span className="usage-col-meta">{typeRows.length}</span>
              </div>
              <div className="usage-col-body usage-list-body">
                {typeRows.map((tr) => (
                  <div className="usage-item usage-item-static" key={tr.key}>
                    <span className="usage-type-dot" style={{ background: tr.color }} />
                    <span className="usage-item-main">
                      <span className="usage-item-top">
                        <span className="usage-item-name">
                          {tr.name} <span className="usage-item-desc">{tr.desc}</span>
                        </span>
                        <span className="usage-item-val">{formatBytes(tr.bytes * share)}</span>
                      </span>
                      <span className="usage-item-bar">
                        <i
                          style={{
                            width: `${clamp(
                              (tr.bytes / (typeRows[0]?.bytes || 1)) * 100,
                              3,
                              100,
                            )}%`,
                            background: tr.color,
                          }}
                        />
                      </span>
                    </span>
                  </div>
                ))}
                {typeRows.length === 0 && (
                  <div className="usage-empty">No traffic types recorded in this window.</div>
                )}
              </div>
            </div>
          </div>
        </section>

        <section className="panel usage-bars-panel">
          <div className="panel-head">
            <div>
              <div className="panel-title">Usage by application</div>
              <div className="panel-sub">
                {activeAppCount > 0
                  ? `Top ${Math.min(shownAppCount, BAR_LIMIT)} of ${activeAppCount} app${activeAppCount === 1 ? "" : "s"}${
                      groupedOtherCount > 0 ? ` · ${groupedOtherCount} more grouped as Other` : ""
                    }`
                  : "No app usage in this range"}{" "}
                · {windowLabel} · click a bar to filter hosts
              </div>
            </div>
            <div className="usage-color-note">
              <span>Bar color = app icon color</span>
              <span>dark = download · light = upload</span>
            </div>
          </div>
          {barRows.length > 0 ? (
            <div className="usage-bars" aria-label="Usage by application">
              {barRows.map((row) => {
                const heightPct = Math.max(2, (row.total / maxBarTotal) * 100);
                const downPct = row.total > 0 ? (row.down / row.total) * 100 : 0;
                const upPct = 100 - downPct;
                const isOther = row.appId === null;
                const selected = !!row.appId && selectedApp === row.appId;
                const iconPal = row.appId ? paletteFor(row.appId, row.name) : null;
                return (
                  <button
                    type="button"
                    key={row.key}
                    className={`usage-bar-col ${selected ? "is-selected" : ""}`}
                    style={
                      iconPal
                        ? ({
                            "--u-down": iconPal.base,
                            "--u-up": iconPal.light,
                          } as React.CSSProperties)
                        : undefined
                    }
                    disabled={isOther}
                    title={`${row.name} · ${formatBytes(row.total)} (↓ ${formatBytes(row.down)} · ↑ ${formatBytes(row.up)})`}
                    aria-pressed={selected}
                    onClick={() => row.appId && setSelectedApp(selected ? null : row.appId)}
                  >
                    <span className="usage-bar-track">
                      <span
                        className="usage-bar-plot"
                        style={{ height: `${heightPct.toFixed(1)}%` }}
                      >
                        <span className="usage-bar-tip">
                          <strong>{row.name}</strong>
                          <span className="mono">{formatBytes(row.total)}</span>
                          <span className="usage-bar-tip-sub mono">
                            ↓ {formatBytes(row.down)} · ↑ {formatBytes(row.up)}
                          </span>
                        </span>
                        <span className="usage-bar-label">
                          {isOther ? (
                            <span className="usage-bar-other" aria-hidden="true">
                              <Icon name="grid" className="icon-sm" />
                            </span>
                          ) : (
                            <AppIcon
                              name={row.name}
                              path={appIconPath(apps, row.appId!, row.name)}
                              size="is-sm"
                            />
                          )}
                        </span>
                        <span className="usage-bar-stack">
                          {row.up > 0 && (
                            <i
                              className="usage-bar-seg is-up"
                              style={{ flex: `${(row.down > 0 ? upPct : 100).toFixed(2)} 1 0` }}
                            />
                          )}
                          {row.down > 0 && (
                            <i
                              className="usage-bar-seg is-down"
                              style={{ flex: `${(row.up > 0 ? downPct : 100).toFixed(2)} 1 0` }}
                            />
                          )}
                        </span>
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="usage-empty" style={{ padding: "28px 0" }}>
              No usage recorded in this window yet.
            </div>
          )}
        </section>
      </div>

      {menu && (
        <div
          className="ctx-menu"
          role="menu"
          style={{
            left: Math.max(8, Math.min(menu.x, window.innerWidth - 230)),
            top: Math.max(8, Math.min(menu.y, window.innerHeight - 190)),
          }}
          onPointerDown={(e) => e.stopPropagation()}
        >
          {menu.kind === "app" ? (
            <>
              <div className="ctx-menu-title">{menu.app.appName}</div>
              <button
                type="button"
                className="ctx-item"
                role="menuitem"
                onClick={() => {
                  setDetailApp(menu.app);
                  setMenu(null);
                }}
              >
                <Icon name="eye" className="icon-sm" />
                <span>App details…</span>
              </button>
              {(() => {
                const info = apps.find((a) => a.app_id === menu.app.appId);
                const path = appIconPath(apps, menu.app.appId, menu.app.appName);
                return (
                  <>
                    {path && (
                      <button type="button" className="ctx-item" role="menuitem" onClick={() => void doReveal(path)}>
                        <Icon name="external" className="icon-sm" />
                        <span>Reveal in Finder</span>
                      </button>
                    )}
                    {path && (
                      <button type="button" className="ctx-item" role="menuitem" onClick={() => void doCopy(path, "app path")}>
                        <Icon name="link" className="icon-sm" />
                        <span>Copy install path</span>
                      </button>
                    )}
                    {info?.bundle_id && (
                      <button
                        type="button"
                        className="ctx-item"
                        role="menuitem"
                        onClick={() => void doCopy(info.bundle_id as string, "bundle ID")}
                      >
                        <Icon name="link" className="icon-sm" />
                        <span>Copy bundle ID</span>
                      </button>
                    )}
                  </>
                );
              })()}
              {(() => {
                const appHosts = Array.from(
                  new Set(
                    flows
                      .filter((f) => f.app_id === menu.app.appId || f.app_name === menu.app.appName)
                      .map((f) => f.dest_host || f.dest_ip),
                  ),
                );
                return appHosts.length ? (
                  <button
                    type="button"
                    className="ctx-item"
                    role="menuitem"
                    onClick={() => void doCopy(appHosts.join("\n"), `${appHosts.length} active host${appHosts.length === 1 ? "" : "s"}`)}
                  >
                    <Icon name="link" className="icon-sm" />
                    <span>Copy active hosts ({appHosts.length})</span>
                  </button>
                ) : null;
              })()}
              <button type="button" className="ctx-item" role="menuitem" onClick={() => void doCopy(menu.app.appName, "app name")}>
                <Icon name="link" className="icon-sm" />
                <span>Copy app name</span>
              </button>
            </>
          ) : (
            <>
              <div className="ctx-menu-title mono">{menu.host.host}</div>
              <button type="button" className="ctx-item" role="menuitem" onClick={() => void doCopy(menu.host.host, "host address")}>
                <Icon name="link" className="icon-sm" />
                <span>Copy host address</span>
              </button>
              {menu.host.ip && menu.host.ip !== menu.host.host && (
                <button type="button" className="ctx-item" role="menuitem" onClick={() => void doCopy(menu.host.ip, "IP address")}>
                  <Icon name="link" className="icon-sm" />
                  <span>Copy IP address ({menu.host.ip})</span>
                </button>
              )}
              {menu.host.ip && menu.host.ip !== menu.host.host && (
                <button
                  type="button"
                  className="ctx-item"
                  role="menuitem"
                  onClick={() => void doCopy(`${menu.host.host} (${menu.host.ip})`, "host + IP")}
                >
                  <Icon name="link" className="icon-sm" />
                  <span>Copy host + IP</span>
                </button>
              )}
              {menu.host.country && (
                <button
                  type="button"
                  className="ctx-item"
                  role="menuitem"
                  onClick={() => void doCopy(`${menu.host.host} (${menu.host.country})`, "host + country")}
                >
                  <Icon name="link" className="icon-sm" />
                  <span>Copy host + country</span>
                </button>
              )}
              {(() => {
                const appRow = appRows.find((r) => r.appName === menu.host.app);
                return appRow ? (
                  <button
                    type="button"
                    className="ctx-item"
                    role="menuitem"
                    onClick={() => {
                      setDetailApp(appRow);
                      setMenu(null);
                    }}
                  >
                    <Icon name="eye" className="icon-sm" />
                    <span>Details for {appRow.appName}…</span>
                  </button>
                ) : null;
              })()}
            </>
          )}
        </div>
      )}

      {detailApp && (
        <Modal
          title={detailApp.appName}
          sub={detailInfo?.bundle_id || detailInfo?.app_id || detailApp.appId}
          icon="grid"
          tone="accent"
          wide
          onClose={() => setDetailApp(null)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setDetailApp(null)}>
                Close
              </button>
              {detailPath && (
                <button className="btn btn-secondary" onClick={() => void doReveal(detailPath)}>
                  <Icon name="external" className="icon-sm" />
                  <span>Reveal in Finder</span>
                </button>
              )}
              {detailPath && (
                <button
                  className="btn btn-primary"
                  onClick={async () => {
                    const ok = await copyText(detailPath);
                    onNotify?.(ok ? "Copied install path" : "Could not copy", ok ? "ok" : "danger");
                  }}
                >
                  <Icon name="link" className="icon-sm" />
                  <span>Copy install path</span>
                </button>
              )}
            </>
          }
        >
          <div className="app-detail">
            <div className="app-detail-head">
              <AppIcon name={detailApp.appName} path={detailPath} size="is-lg" />
              <div className="app-detail-head-main">
                <div className="app-detail-name">{detailApp.appName}</div>
                <div className="app-detail-meta">
                  {detailInfo ? (
                    <span className={`badge ${statusBadgeForApp(detailInfo.isolated).cls}`}>
                      {statusBadgeForApp(detailInfo.isolated).label}
                    </span>
                  ) : (
                    <span className="badge badge-muted">Not in app list</span>
                  )}
                  {detailInfo?.signer && <span className="muted">Signed by {detailInfo.signer}</span>}
                  {detailInfo?.signature_mismatch && (
                    <span className="badge badge-danger badge-dot">Signature mismatch</span>
                  )}
                </div>
              </div>
            </div>

            <div className="kv">
              <div className="kv-row">
                <span className="kv-key">Install location</span>
                <span className="kv-val mono app-detail-path" title={detailPath || undefined}>
                  {detailPath || "Unknown (process is no longer running)"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">App ID</span>
                <span className="kv-val mono">{detailInfo?.app_id || detailApp.appId}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Bundle ID</span>
                <span className="kv-val mono">{detailInfo?.bundle_id || "n/a"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Usage in view</span>
                <span className="kv-val mono">
                  {formatBytes(detailApp.total * share)} (↓ {formatBytes(detailApp.down * share)} · ↑{" "}
                  {formatBytes(detailApp.up * share)})
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Active connections</span>
                <span className="kv-val mono">{detailFlows.length}</span>
              </div>
            </div>

            <div className="app-detail-section-title">Active connections &amp; destinations</div>
            {detailFlows.length > 0 ? (
              <div className="table-wrap table-wrap-flat app-detail-table">
                <table className="data-table data-table-compact">
                  <thead>
                    <tr>
                      <th>Host / IP</th>
                      <th>Port</th>
                      <th>Proto</th>
                      <th>Dir</th>
                      <th>Transferred</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detailFlows.slice(0, 20).map((f) => (
                      <tr key={f.flow_id}>
                        <td>
                          <div className="cell-mono ellipsis" style={{ maxWidth: 210 }} title={f.dest_host || f.dest_ip}>
                            {f.dest_host || f.dest_ip}
                          </div>
                          {f.dest_host && <div className="cell-sub mono">{f.dest_ip}</div>}
                        </td>
                        <td className="cell-mono">{f.dest_port}</td>
                        <td className="cell-mono">{f.protocol.toUpperCase()}</td>
                        <td>
                          {f.direction === "inbound" ? (
                            <span className="badge badge-accent">Inbound</span>
                          ) : (
                            <span className="badge badge-ok">Outbound</span>
                          )}
                        </td>
                        <td className="cell-mono">
                          ↓ {formatBytes(f.bytes_in)} · ↑ {formatBytes(f.bytes_out)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="usage-empty">
                No active connections right now. The install location above is where this app runs from; compare it
                with the vendor’s expected path to spot renamed or disguised copies.
              </div>
            )}
          </div>
        </Modal>
      )}
    </section>
  );
}
