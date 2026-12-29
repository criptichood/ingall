import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LocalLocation } from "../api";
import { Icon } from "../ui";
import {
  COUNTRY_INDEX,
  COUNTRY_SHAPES,
  MAP_H,
  MAP_W,
  projectLonLat,
} from "./worldData";

export { COUNTRY_META, countryEntry, flagForCode } from "./worldData";

export interface CountryStat {
  code: string;
  allowed: number;
  blocked: number;
  bytes: number;
  apps: string[];
}

export type NodeStatus = "blocked" | "mixed" | "active" | "idle";

export function nodeStatusOf(
  code: string,
  stats: Map<string, CountryStat>,
  blockedCountries: Set<string>,
): NodeStatus {
  const a = stats.get(code);
  const ruleBlocked = blockedCountries.has(code);
  if (a && a.allowed > 0 && a.blocked > 0) return "mixed";
  if (a && a.blocked > 0) return "blocked";
  if (a && a.allowed > 0) return ruleBlocked ? "mixed" : "active";
  if (ruleBlocked) return "blocked";
  return "idle";
}

export interface MapView {
  k: number;
  tx: number;
  ty: number;
}

const MIN_K = 1;
const MAX_K = 24;
const WORLD_VIEW: MapView = { k: 1, tx: 0, ty: 0 };

const clamp = (n: number, a: number, b: number) => Math.max(a, Math.min(b, n));

function clampView(v: MapView): MapView {
  const k = clamp(v.k, MIN_K, MAX_K);
  return {
    k,
    tx: clamp(v.tx, MAP_W - MAP_W * k, 0),
    ty: clamp(v.ty, MAP_H - MAP_H * k, 0),
  };
}

function zoomAround(v: MapView, factor: number, cx: number, cy: number): MapView {
  const k = clamp(v.k * factor, MIN_K, MAX_K);
  const ratio = k / v.k;
  return clampView({
    k,
    tx: cx - (cx - v.tx) * ratio,
    ty: cy - (cy - v.ty) * ratio,
  });
}

function fitBBox(bbox: [number, number, number, number]): MapView {
  const [x0, y0, x1, y1] = bbox;
  const w = Math.max(14, x1 - x0);
  const h = Math.max(14, y1 - y0);
  const k = clamp(Math.min(MAP_W / (w * 2.1), MAP_H / (h * 2.1)), 2, 14);
  const cx = (x0 + x1) / 2;
  const cy = (y0 + y1) / 2;
  return clampView({ k, tx: MAP_W / 2 - cx * k, ty: MAP_H / 2 - cy * k });
}

function viewBoxPoint(svg: SVGSVGElement, clientX: number, clientY: number): [number, number] {
  const rect = svg.getBoundingClientRect();
  const scale = Math.min(rect.width / MAP_W, rect.height / MAP_H);
  if (!(scale > 0)) return [MAP_W / 2, MAP_H / 2];
  const ox = (rect.width - MAP_W * scale) / 2;
  const oy = (rect.height - MAP_H * scale) / 2;
  return [(clientX - rect.left - ox) / scale, (clientY - rect.top - oy) / scale];
}

/* --------------------------------------------------------------------------
   Static layers (memoized so 60 fps pan/zoom animation only re-renders the
   small marker layer, never the 177 country polygons or the link paths).
   -------------------------------------------------------------------------- */
interface CountriesLayerProps {
  stats: Map<string, CountryStat>;
  blockedCountries: Set<string>;
  selected: string | null;
  filter: "all" | "blocked" | "untrusted";
  query: string;
  statSig: string;
  blockedSig: string;
  onPick: (code: string) => void;
}

const CountriesLayer = memo(
  function CountriesLayer({
    stats,
    blockedCountries,
    selected,
    filter,
    query,
    onPick,
  }: CountriesLayerProps) {
    const q = query.trim().toLowerCase();
    return (
      <g className="map-countries">
        {COUNTRY_SHAPES.map((shape, i) => {
          const code = shape.code;
          const a = code ? stats.get(code) : undefined;
          const ruleBlocked = code ? blockedCountries.has(code) : false;
          const hasAllowed = (a?.allowed ?? 0) > 0;
          const hasBlocked = (a?.blocked ?? 0) > 0 || ruleBlocked;
          const isSelected = code !== null && selected === code;
          const isDim =
            (Boolean(q) && !(code?.toLowerCase().includes(q) || shape.name.toLowerCase().includes(q))) ||
            (filter === "blocked" && !hasBlocked && !hasAllowed) ||
            (filter === "untrusted" && !(code && blockedCountries.has(code)));
          const cls = [
            "map-country",
            code ? "has-code" : "",
            hasAllowed ? "is-active" : "",
            hasBlocked ? "is-blocked" : "",
            isSelected ? "is-selected" : "",
            isDim ? "is-dim" : "",
          ]
            .filter(Boolean)
            .join(" ");
          return (
            <path
              key={`${code ?? shape.name}-${i}`}
              className={cls}
              d={shape.d}
              vectorEffect="non-scaling-stroke"
              onClick={(e) => {
                if (!code) return;
                e.stopPropagation();
                onPick(code);
              }}
            >
              <title>
                {shape.name}
                {code ? ` (${code})` : ""}
                {a ? `: ${a.allowed} connection${a.allowed === 1 ? "" : "s"}` : ""}
                {a && a.blocked ? `, ${a.blocked} blocked` : ""}
              </title>
            </path>
          );
        })}
      </g>
    );
  },
  (prev, next) =>
    prev.statSig === next.statSig &&
    prev.blockedSig === next.blockedSig &&
    prev.selected === next.selected &&
    prev.filter === next.filter &&
    prev.query === next.query &&
    prev.onPick === next.onPick,
);

interface LinkSpec {
  key: string;
  d: string;
  kind: "allowed" | "blocked";
  reverse: boolean;
  selected: boolean;
}

const LinksLayer = memo(function LinksLayer({ links }: { links: LinkSpec[] }) {
  return (
    <g className="map-links" aria-hidden="true">
      {links.map((l) => (
        <g key={l.key} className={l.selected ? "is-selected" : ""}>
          <path className={`map-link-base is-${l.kind}`} d={l.d} />
          <path
            className={`map-link-flow is-${l.kind} ${l.reverse ? "is-reverse" : ""}`}
            d={l.d}
            pathLength={100}
          />
        </g>
      ))}
    </g>
  );
});

const Graticule = memo(function Graticule() {
  return (
    <g className="map-graticule" aria-hidden="true">
      {[-60, -30, 0, 30, 60].map((lat) => {
        const [, y] = projectLonLat(0, lat);
        return <line key={`lat${lat}`} x1={0} y1={y} x2={MAP_W} y2={y} vectorEffect="non-scaling-stroke" />;
      })}
      {[-150, -120, -90, -60, -30, 30, 60, 90, 120, 150].map((lon) => {
        const [x] = projectLonLat(lon, 0);
        return <line key={`lon${lon}`} x1={x} y1={0} x2={x} y2={MAP_H} vectorEffect="non-scaling-stroke" />;
      })}
    </g>
  );
});

/* --------------------------------------------------------------------------
   WorldMap
   -------------------------------------------------------------------------- */
export function WorldMap({
  stats,
  blockedCountries,
  selected,
  onSelect,
  filter = "all",
  query = "",
  local = null,
  flowDir = {},
}: {
  stats: Map<string, CountryStat>;
  blockedCountries: Set<string>;
  selected: string | null;
  onSelect: (code: string | null) => void;
  filter?: "all" | "blocked" | "untrusted";
  query?: string;
  local?: LocalLocation | null;
  /** Per-country active flow direction, e.g. { US: "out", IE: "in", SE: "both" }. */
  flowDir?: Record<string, "in" | "out" | "both">;
}) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const viewRef = useRef<MapView>(WORLD_VIEW);
  const targetRef = useRef<MapView>(WORLD_VIEW);
  const rafRef = useRef(0);
  const [view, setView] = useState<MapView>(WORLD_VIEW);
  const [dragging, setDragging] = useState(false);
  const dragRef = useRef<{
    startX: number;
    startY: number;
    view: MapView;
    moved: boolean;
    pointerId: number;
  } | null>(null);

  const q = query.trim().toLowerCase();
  const statSig = useMemo(() => {
    const parts: string[] = [];
    stats.forEach((s, code) => parts.push(`${code}:${s.allowed}:${s.blocked}`));
    return parts.sort().join("|");
  }, [stats]);
  const blockedSig = useMemo(() => Array.from(blockedCountries).sort().join(","), [blockedCountries]);
  const flowDirSig = useMemo(
    () =>
      Object.keys(flowDir)
        .sort()
        .map((k) => `${k}:${flowDir[k]}`)
        .join(","),
    [flowDir],
  );

  const localPoint = local ? projectLonLat(local.lon, local.lat) : null;

  /* ---- view animation (single rAF; countries, links and markers share it) ---- */
  const commitView = useCallback((v: MapView) => {
    viewRef.current = v;
    setView(v);
  }, []);

  const animateTo = useCallback(
    (target: MapView) => {
      const clamped = clampView(target);
      targetRef.current = clamped;
      const reduced =
        typeof window !== "undefined" &&
        window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      if (reduced) {
        rafRef.current = 0;
        commitView(clamped);
        return;
      }
      if (dragRef.current) dragRef.current = null;
      let last = performance.now();
      const step = (now: number) => {
        const dt = Math.min(0.05, Math.max(0, (now - last) / 1000));
        last = now;
        const cur = viewRef.current;
        const tgt = targetRef.current;
        const a = 1 - Math.exp(-dt / 0.13);
        const next = {
          k: cur.k + (tgt.k - cur.k) * a,
          tx: cur.tx + (tgt.tx - cur.tx) * a,
          ty: cur.ty + (tgt.ty - cur.ty) * a,
        };
        const done =
          Math.abs(tgt.k - next.k) <= Math.max(0.0005, tgt.k * 0.001) &&
          Math.abs(tgt.tx - next.tx) < 0.25 &&
          Math.abs(tgt.ty - next.ty) < 0.25;
        commitView(done ? tgt : clampView(next));
        if (done) {
          rafRef.current = 0;
        } else {
          rafRef.current = requestAnimationFrame(step);
        }
      };
      rafRef.current = requestAnimationFrame(step);
    },
    [commitView],
  );

  useEffect(() => {
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  const focusCountry = useCallback(
    (code: string) => {
      onSelect(code);
      const entry = COUNTRY_INDEX[code];
      if (entry) animateTo(fitBBox(entry.bbox));
    },
    [onSelect, animateTo],
  );

  // Wheel zoom (non-passive so the page doesn't scroll while over the map).
  useEffect(() => {
    const el = svgRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const [vx, vy] = viewBoxPoint(el, e.clientX, e.clientY);
      const factor = Math.exp(-e.deltaY * 0.0015);
      const base = dragRef.current ? viewRef.current : targetRef.current;
      const next = zoomAround(base, factor, vx, vy);
      if (dragRef.current) {
        targetRef.current = next;
        commitView(next);
      } else {
        animateTo(next);
      }
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [animateTo, commitView]);

  const onPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    if (rafRef.current) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = 0;
    }
    targetRef.current = viewRef.current;
    dragRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      view: viewRef.current,
      moved: false,
      pointerId: e.pointerId,
    };
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      /* ignore */
    }
  };

  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== e.pointerId) return;
    const dxPx = e.clientX - drag.startX;
    const dyPx = e.clientY - drag.startY;
    if (!drag.moved && Math.hypot(dxPx, dyPx) < 3) return;
    if (!drag.moved) setDragging(true);
    drag.moved = true;
    const [vx, vy] = viewBoxPoint(e.currentTarget, e.clientX, e.clientY);
    const [ox, oy] = viewBoxPoint(e.currentTarget, drag.startX, drag.startY);
    const next = clampView({
      k: drag.view.k,
      tx: drag.view.tx + (vx - ox),
      ty: drag.view.ty + (vy - oy),
    });
    targetRef.current = next;
    commitView(next);
  };

  const endDrag = (e: React.PointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    dragRef.current = null;
    setDragging(false);
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      /* ignore */
    }
    if (drag && !drag.moved) {
      const target = e.target as Element | null;
      if (!target || !target.closest(".map-country, .map-marker")) {
        onSelect(null);
      }
    }
  };

  const onDoubleClick = (e: React.MouseEvent<SVGSVGElement>) => {
    const [vx, vy] = viewBoxPoint(e.currentTarget, e.clientX, e.clientY);
    animateTo(zoomAround(targetRef.current, 1.8, vx, vy));
  };

  /* ---- links: origin → destination with animated flow dashes ---- */
  const links = useMemo<LinkSpec[]>(() => {
    if (!localPoint) return [];
    const [lx, ly] = localPoint;
    const out: LinkSpec[] = [];
    stats.forEach((a, code) => {
      const entry = COUNTRY_INDEX[code];
      if (!entry) return;
      if (q && !code.toLowerCase().includes(q) && !entry.name.toLowerCase().includes(q)) return;
      const status = nodeStatusOf(code, stats, blockedCountries);
      if (filter === "blocked" && status !== "blocked" && status !== "mixed") return;
      if (filter === "untrusted" && !blockedCountries.has(code)) return;

      const [dx, dy] = [entry.x, entry.y];
      const dist = Math.hypot(dx - lx, dy - ly);
      if (dist < 6) return;
      const mx = (lx + dx) / 2;
      const my = Math.min(ly, dy) - Math.min(90, dist * 0.28);
      const d = `M ${lx.toFixed(1)} ${ly.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${dx.toFixed(1)} ${dy.toFixed(1)}`;
      const dir = flowDir[code] ?? "out";
      const reverse = dir === "in";
      const isSel = selected === code;

      if ((a.allowed > 0 && filter !== "blocked") || status === "active" || status === "mixed") {
        if (a.allowed > 0) {
          out.push({ key: `${code}-allow`, d, kind: "allowed", reverse, selected: isSel });
        }
      }
      if (a.blocked > 0) {
        out.push({ key: `${code}-block`, d, kind: "blocked", reverse, selected: isSel });
      }
    });
    return out;
    // flowDirSig stands in for the flowDir record identity
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stats, blockedCountries, localPoint, filter, q, selected, flowDirSig]);

  // Marker positions are in map coordinates inside the transformed group, so
  // they stay glued to their countries at every zoom level; radii/fonts are
  // divided by k to keep a constant on-screen size.
  const k = view.k;
  const markers: React.ReactNode[] = [];
  stats.forEach((a, code) => {
    const entry = COUNTRY_INDEX[code];
    if (!entry) return;
    const status = nodeStatusOf(code, stats, blockedCountries);
    if (filter === "blocked" && status !== "blocked" && status !== "mixed") return;
    if (filter === "untrusted" && !blockedCountries.has(code)) return;
    if (q && !code.toLowerCase().includes(q) && !entry.name.toLowerCase().includes(q)) return;
    const isSel = selected === code;
    const colorClass =
      status === "blocked" ? "is-blocked" : status === "mixed" ? "is-mixed" : status === "active" ? "is-active" : "is-idle";
    const label = a.allowed > 0 && a.blocked > 0 ? `${code} ${a.allowed}+${a.blocked}` : a.allowed > 0 ? `${code} ${a.allowed}` : code;
    markers.push(
      <g
        key={`marker-${code}`}
        className={`map-marker ${colorClass} ${isSel ? "is-selected" : ""}`}
        role="button"
        tabIndex={0}
        aria-label={`${entry.name} (${code})`}
        transform={`translate(${entry.x} ${entry.y})`}
        onClick={(e) => {
          e.stopPropagation();
          focusCountry(code);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            focusCountry(code);
          }
        }}
      >
        <title>
          {entry.name} ({code}): {a.allowed} connection{a.allowed === 1 ? "" : "s"}
          {a.blocked ? `, ${a.blocked} blocked` : ""}
        </title>
        {status !== "idle" && <circle className="marker-halo" r={15 / k} />}
        <circle className="marker-ring" r={8.5 / k} strokeWidth={1.3 / k} />
        <circle className="marker-core" r={(status === "idle" ? 3 : 4.2) / k} />
        <text
          className="marker-label"
          x={11 / k}
          y={3.5 / k}
          fontSize={10 / k}
          strokeWidth={2.5 / k}
        >
          {label}
        </text>
      </g>,
    );
  });

  const localScreen = localPoint;
  const zoomPct = view.k > 1.05 ? `${view.k.toFixed(1)}× · ` : "";

  return (
    <div className="map-canvas">
      <svg
        ref={svgRef}
        className={`map-svg ${dragging ? "is-dragging" : ""}`}
        viewBox={`0 0 ${MAP_W} ${MAP_H}`}
        preserveAspectRatio="xMidYMid meet"
        role="img"
        aria-label="World map of network destinations"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
        onDoubleClick={onDoubleClick}
      >
        <rect className="map-ocean" x={0} y={0} width={MAP_W} height={MAP_H} />
        <g
          className="map-world"
          style={{
            transform: `translate(${view.tx}px, ${view.ty}px) scale(${view.k})`,
            transformOrigin: "0 0",
          }}
        >
          <Graticule />
          <CountriesLayer
            stats={stats}
            blockedCountries={blockedCountries}
            selected={selected}
            filter={filter}
            query={query}
            statSig={statSig}
            blockedSig={blockedSig}
            onPick={focusCountry}
          />
          <LinksLayer links={links} />
          <g className="map-markers">{markers}</g>
          {localScreen && (
            <g className="map-me" aria-label="This device" transform={`translate(${localScreen[0]} ${localScreen[1]})`}>
              <title>
                This device
                {local
                  ? `: ${local.egressIp ? `public IP ${local.egressIp}, ` : ""}near ${
                      local.city ? `${local.city}, ` : ""
                    }${local.countryCode ?? ""} (${local.timezone})`
                  : ""}
              </title>
              <circle className="me-ping" r={12 / k} strokeWidth={1.2 / k} />
              <circle className="me-ring" r={9 / k} strokeWidth={1.8 / k} />
              <circle className="me-core" r={4.5 / k} />
              <text className="me-label" y={21 / k} fontSize={10 / k} textAnchor="middle" strokeWidth={2.5 / k}>
                This device{local?.city ? ` · ${local.city}` : ""}
              </text>
            </g>
          )}
        </g>
      </svg>

      <div className="map-controls">
        <button
          type="button"
          className="map-ctl"
          title="Zoom in"
          aria-label="Zoom in"
          onClick={() => animateTo(zoomAround(targetRef.current, 1.6, MAP_W / 2, MAP_H / 2))}
        >
          <Icon name="plus" className="icon-sm" />
        </button>
        <button
          type="button"
          className="map-ctl"
          title="Zoom out"
          aria-label="Zoom out"
          onClick={() => animateTo(zoomAround(targetRef.current, 1 / 1.6, MAP_W / 2, MAP_H / 2))}
        >
          <Icon name="minus" className="icon-sm" />
        </button>
        {localPoint && (
          <button
            type="button"
            className="map-ctl"
            title="Center on this device"
            aria-label="Center on this device"
            onClick={() => {
              const focus: MapView = {
                k: 5,
                tx: MAP_W / 2 - localPoint[0] * 5,
                ty: MAP_H / 2 - localPoint[1] * 5,
              };
              animateTo(focus);
            }}
          >
            <Icon name="locate" className="icon-sm" />
          </button>
        )}
        <button
          type="button"
          className="map-ctl"
          title="Fit world"
          aria-label="Fit world"
          onClick={() => animateTo(WORLD_VIEW)}
        >
          <Icon name="refresh" className="icon-sm" />
        </button>
      </div>

      <div className="map-hint" aria-hidden="true">
        {zoomPct}Scroll to zoom · drag to pan · click a country
      </div>
    </div>
  );
}
