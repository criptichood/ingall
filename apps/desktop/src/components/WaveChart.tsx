import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ThroughputSample } from "../api";
import { clamp, formatClock, rateCompact, rateLabel } from "../ui";

/* ==========================================================================
   Shared canvas helpers
   ========================================================================== */
function cssVar(name: string, fallback: string): string {
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

function hexToRgba(hex: string, alpha: number): string {
  let h = hex.replace("#", "").trim();
  if (h.length === 3) {
    h = h
      .split("")
      .map((c) => c + c)
      .join("");
  }
  const num = parseInt(h, 16);
  if (Number.isNaN(num)) return hex;
  const r = (num >> 16) & 255;
  const g = (num >> 8) & 255;
  const b = num & 255;
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function prefersReducedMotion(): boolean {
  return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

/** Re-render charts when the app theme switches (data-theme attribute). */
function useThemeTick(): number {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (typeof MutationObserver === "undefined") return;
    const obs = new MutationObserver(() => setTick((t) => t + 1));
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => obs.disconnect();
  }, []);
  return tick;
}

/**
 * Causal exponential moving average over a series. Recomputing from the same
 * prefix always yields identical values, so newly appended samples never
 * change earlier points (no visual jump when history grows).
 */
function ema(values: number[], alpha: number): number[] {
  const out = new Array<number>(values.length);
  let prev = 0;
  for (let i = 0; i < values.length; i++) {
    const v = Number.isFinite(values[i]) ? values[i] : 0;
    prev = i === 0 ? v : prev + (v - prev) * alpha;
    out[i] = prev;
  }
  return out;
}

/**
 * Wall clock that freezes while telemetry is paused, so the streaming charts
 * hold still instead of scrolling past stale data.
 */
function useChartClock(live: boolean) {
  const frozenRef = useRef<number | null>(null);
  useEffect(() => {
    if (live) frozenRef.current = null;
  }, [live]);
  return useCallback((): number => {
    if (live) return Date.now();
    if (frozenRef.current === null) frozenRef.current = Date.now();
    return frozenRef.current;
  }, [live]);
}

function setupCanvas(canvas: HTMLCanvasElement | null) {
  if (!canvas) return null;
  const rect = canvas.getBoundingClientRect();
  const w = Math.floor(rect.width);
  const h = Math.floor(rect.height);
  if (w < 20 || h < 20) return null;
  const dpr = window.devicePixelRatio || 1;
  const nextW = Math.floor(w * dpr);
  const nextH = Math.floor(h * dpr);
  if (canvas.width !== nextW || canvas.height !== nextH) {
    canvas.width = nextW;
    canvas.height = nextH;
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  return { ctx, w, h };
}

function traceSmooth(ctx: CanvasRenderingContext2D, pts: Array<{ x: number; y: number }>) {
  if (!pts.length) return;
  ctx.moveTo(pts[0].x, pts[0].y);
  for (let i = 0; i < pts.length - 1; i++) {
    const xc = (pts[i].x + pts[i + 1].x) / 2;
    const yc = (pts[i].y + pts[i + 1].y) / 2;
    ctx.quadraticCurveTo(pts[i].x, pts[i].y, xc, yc);
  }
  const last = pts[pts.length - 1];
  ctx.lineTo(last.x, last.y);
}

function traceSmoothReverse(ctx: CanvasRenderingContext2D, pts: Array<{ x: number; y: number }>) {
  if (!pts.length) return;
  const last = pts[pts.length - 1];
  ctx.lineTo(last.x, last.y);
  for (let i = pts.length - 1; i > 0; i--) {
    const p = pts[i];
    const prev = pts[i - 1];
    ctx.quadraticCurveTo(p.x, p.y, (p.x + prev.x) / 2, (p.y + prev.y) / 2);
  }
  ctx.lineTo(pts[0].x, pts[0].y);
}

function parseGradient(gradient: string | undefined, fallback: string): [string, string] {
  const matches = String(gradient || "").match(/#[0-9a-fA-F]{3,8}/g);
  if (!matches || matches.length < 2) return [fallback, fallback];
  return [matches[0], matches[1]];
}

interface WindowView {
  windowStart: number;
  windowEnd: number;
  span: number;
  /** First sample index to draw (includes one sample left of the window). */
  i0: number;
  /** Last sample index to draw. */
  i1: number;
  /** Stride for downsampling very dense windows (1 = no downsampling). */
  stride: number;
}

/**
 * Sliding time window for a streaming chart. While the history is shorter
 * than the selected range the window grows continuously (keeping the first
 * sample pinned to the left edge) until it reaches the full range, then it
 * scrolls at real-time speed. Both modes move at the same rate, so the
 * transition is seamless.
 */
function computeWindow(
  samples: ThroughputSample[],
  now: number,
  rangeMs: number,
  maxPoints: number,
): WindowView {
  const n = samples.length;
  const firstTs = samples[0].ts_ms;
  const lastTs = samples[n - 1].ts_ms;
  const end = Math.max(now, lastTs);
  const span = Math.min(rangeMs, Math.max(60_000, end - firstTs + 1000));
  const windowStart = end - span;
  const windowEnd = end;

  let i0 = 0;
  for (let i = 0; i < n; i++) {
    if (samples[i].ts_ms >= windowStart) {
      i0 = Math.max(0, i - 1);
      break;
    }
  }
  // Skip leading samples far outside the window.
  while (i0 < n - 2 && samples[i0 + 1].ts_ms < windowStart - 5000) i0++;
  const i1 = n - 1;
  const count = i1 - i0 + 1;
  const stride = count > maxPoints ? Math.ceil(count / maxPoints) : 1;
  return { windowStart, windowEnd, span, i0, i1, stride };
}

/** Smooth exponential approach for the y-axis maximum (fast up, slow down). */
function nextScale(current: number, target: number, dt: number): number {
  if (!(current > 0)) return target;
  const tau = target >= current ? 0.45 : 1.6;
  const alpha = 1 - Math.exp(-dt / tau);
  return current + (target - current) * alpha;
}

/* ---- App pin artwork (real app icons when available) ---- */
const pinImages = new Map<string, HTMLImageElement>();

function getPinImage(src: string | null | undefined): HTMLImageElement | null {
  if (!src) return null;
  const img = pinImages.get(src);
  if (img && img.complete && img.naturalWidth > 0) return img;
  return null;
}

function drawAppPin(
  ctx: CanvasRenderingContext2D,
  opts: {
    x: number;
    y: number;
    yEnv: number;
    text: string;
    gradient?: string;
    color: string;
    iconSrc?: string | null;
  },
) {
  const { x, y, yEnv, text, gradient, color, iconSrc } = opts;
  const [c1, c2] = parseGradient(gradient, color);

  ctx.save();
  ctx.beginPath();
  ctx.moveTo(x, y + 15);
  ctx.lineTo(x, Math.min(yEnv, y + 36));
  ctx.strokeStyle = hexToRgba(cssVar("--text-3", "#7a8699"), 0.65);
  ctx.lineWidth = 1;
  ctx.setLineDash([2, 3]);
  ctx.stroke();
  ctx.restore();

  ctx.save();
  ctx.beginPath();
  ctx.moveTo(x - 5.5, y + 10.5);
  ctx.lineTo(x, y + 17.5);
  ctx.lineTo(x + 5.5, y + 10.5);
  ctx.closePath();
  ctx.fillStyle = "#ffffff";
  ctx.fill();
  ctx.restore();

  const icon = getPinImage(iconSrc);
  if (icon) {
    ctx.save();
    ctx.shadowColor = "rgba(0,0,0,0.5)";
    ctx.shadowBlur = 10;
    ctx.shadowOffsetY = 3;
    ctx.beginPath();
    ctx.arc(x, y, 14, 0, Math.PI * 2);
    const g = ctx.createLinearGradient(x - 14, y - 14, x + 14, y + 14);
    g.addColorStop(0, c1);
    g.addColorStop(1, c2);
    ctx.fillStyle = g;
    ctx.fill();
    ctx.restore();

    ctx.save();
    ctx.beginPath();
    ctx.arc(x, y, 14, 0, Math.PI * 2);
    ctx.clip();
    ctx.drawImage(icon, x - 13, y - 13, 26, 26);
    ctx.restore();

    ctx.beginPath();
    ctx.arc(x, y, 14, 0, Math.PI * 2);
    ctx.strokeStyle = "rgba(255,255,255,0.94)";
    ctx.lineWidth = 2.25;
    ctx.stroke();
    return;
  }

  ctx.save();
  ctx.shadowColor = "rgba(0,0,0,0.5)";
  ctx.shadowBlur = 10;
  ctx.shadowOffsetY = 3;
  const g = ctx.createLinearGradient(x - 14, y - 14, x + 14, y + 14);
  g.addColorStop(0, c1);
  g.addColorStop(1, c2);
  ctx.beginPath();
  ctx.arc(x, y, 14, 0, Math.PI * 2);
  ctx.fillStyle = g;
  ctx.fill();
  ctx.restore();

  ctx.beginPath();
  ctx.arc(x, y, 14, 0, Math.PI * 2);
  ctx.strokeStyle = "rgba(255,255,255,0.94)";
  ctx.lineWidth = 2.25;
  ctx.stroke();

  ctx.save();
  ctx.fillStyle = "#ffffff";
  ctx.font = "700 10.5px -apple-system, BlinkMacSystemFont, sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, x, y + 0.5);
  ctx.restore();
}

/* ==========================================================================
   Dashboard spark / pulse chart — continuous streaming waveform
   ========================================================================== */
export function SparkWave({
  samples,
  range,
  live,
}: {
  samples: ThroughputSample[];
  range: "5m" | "1h" | "24h";
  live: boolean;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const scaleRef = useRef(0);
  const lastFrameRef = useRef(0);
  const hoverRef = useRef<{ x: number; idx: number; ts: number } | null>(null);
  const [hover, setHover] = useState<{ idx: number } | null>(null);
  const themeTick = useThemeTick();
  const clock = useChartClock(live);

  const rangeMs = { "5m": 300e3, "1h": 3600e3, "24h": 86400e3 }[range];

  // Pre-smooth the series so the curve is fluid rather than a per-sample zigzag.
  const series = useMemo(() => {
    const ins = samples.map((s) => s.bytes_in_per_sec);
    const outs = samples.map((s) => s.bytes_out_per_sec);
    const blocked = samples.map((s) => s.blocked_per_sec);
    return { ins: ema(ins, 0.5), outs: ema(outs, 0.5), blocked: ema(blocked, 0.4) };
  }, [samples]);

  const draw = useCallback(
    (now: number) => {
      void themeTick;
      const canvas = canvasRef.current;
      const metrics = setupCanvas(canvas);
      if (!metrics) return;
      const { ctx, w, h } = metrics;
      const padTop = 12;
      const padBottom = 16;
      const padLeft = 4;
      const padRight = 4;
      const plotW = w - padLeft - padRight;
      const usableH = h - padTop - padBottom;
      const bottom = padTop + usableH;

      const dt = lastFrameRef.current ? Math.min(0.1, Math.max(0, (now - lastFrameRef.current) / 1000)) : 0.016;
      lastFrameRef.current = now;

      ctx.strokeStyle =
        document.documentElement.dataset.theme === "dark"
          ? "rgba(255,255,255,0.055)"
          : "rgba(15,23,42,0.07)";
      ctx.lineWidth = 1;
      for (let i = 1; i <= 3; i++) {
        const y = Math.round((usableH / 4) * i + padTop) + 0.5;
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(w - padRight, y);
        ctx.stroke();
      }

      const n = samples.length;
      if (n < 2) {
        ctx.fillStyle = cssVar("--text-3", "#7a8699");
        ctx.font = "11.5px " + cssVar("--font-sans", "system-ui, sans-serif");
        ctx.fillText("Waiting for traffic samples from ingalld…", padLeft + 8, padTop + usableH / 2);
        scaleRef.current = 0;
        return;
      }

      const win = computeWindow(samples, now, rangeMs, 700);
      const xOf = (ts: number) => padLeft + ((ts - win.windowStart) / win.span) * plotW;

      // Target scale from visible samples; eased so the axis never bobs.
      let rawMax = 1024;
      for (let i = win.i0; i <= win.i1; i += win.stride) {
        rawMax = Math.max(rawMax, series.ins[i], series.outs[i], series.blocked[i]);
      }
      const targetScale = rawMax * 1.12;
      scaleRef.current = nextScale(scaleRef.current, targetScale, dt);
      const maxVal = Math.max(1, scaleRef.current);
      const yOf = (v: number) => padTop + usableH - (v / maxVal) * usableH;

      const buildPts = (arr: number[]) => {
        const pts: Array<{ x: number; y: number }> = [];
        for (let i = win.i0; i <= win.i1; i += win.stride) {
          pts.push({ x: xOf(samples[i].ts_ms), y: yOf(arr[i]) });
        }
        if (win.i1 !== win.i0 && win.stride > 1) {
          pts.push({ x: xOf(samples[win.i1].ts_ms), y: yOf(arr[win.i1]) });
        }
        if (pts.length && pts[pts.length - 1].x < w - padRight) {
          pts.push({ x: w - padRight, y: pts[pts.length - 1].y });
        }
        return pts;
      };

      const accent = cssVar("--accent", "#7c93ff");
      const ok = cssVar("--ok", "#34d399");
      const danger = cssVar("--danger", "#fb7185");

      const downPts = buildPts(series.ins);
      // Area
      ctx.save();
      ctx.beginPath();
      traceSmooth(ctx, downPts);
      ctx.lineTo(downPts[downPts.length - 1].x, bottom);
      ctx.lineTo(downPts[0].x, bottom);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, padTop, 0, bottom);
      grad.addColorStop(0, hexToRgba(accent, 0.28));
      grad.addColorStop(1, hexToRgba(accent, 0.01));
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.restore();

      ctx.save();
      ctx.beginPath();
      traceSmooth(ctx, downPts);
      ctx.strokeStyle = accent;
      ctx.lineWidth = 2.2;
      ctx.lineJoin = "round";
      ctx.stroke();
      ctx.restore();

      const upPts = buildPts(series.outs);
      ctx.save();
      ctx.beginPath();
      traceSmooth(ctx, upPts);
      ctx.strokeStyle = ok;
      ctx.lineWidth = 1.8;
      ctx.lineJoin = "round";
      ctx.stroke();
      ctx.restore();

      const blockedPts = buildPts(series.blocked);
      ctx.save();
      ctx.beginPath();
      traceSmooth(ctx, blockedPts);
      ctx.strokeStyle = danger;
      ctx.lineWidth = 1.6;
      ctx.setLineDash([4, 4]);
      ctx.stroke();
      ctx.restore();

      // Live head: a soft pulse at the right edge where new samples land.
      const headX = w - padRight;
      const headY = downPts[downPts.length - 1].y;
      const pulse = 0.5 + 0.5 * Math.sin(now / 320);
      ctx.beginPath();
      ctx.arc(headX, headY, 6 + pulse * 3, 0, Math.PI * 2);
      ctx.fillStyle = hexToRgba(accent, 0.16 + 0.1 * (1 - pulse));
      ctx.fill();
      ctx.beginPath();
      ctx.arc(headX, headY, 3, 0, Math.PI * 2);
      ctx.fillStyle = accent;
      ctx.fill();

      // Hover crosshair
      const hov = hoverRef.current;
      if (hov) {
        const hx = clamp(hov.x, padLeft, w - padRight);
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(hx, padTop - 4);
        ctx.lineTo(hx, bottom);
        ctx.setLineDash([3, 4]);
        ctx.strokeStyle = hexToRgba(cssVar("--text-1", "#eef2f8"), 0.25);
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.restore();
        const y = yOf(series.ins[hov.idx]);
        ctx.beginPath();
        ctx.arc(hx, y, 3.2, 0, Math.PI * 2);
        ctx.fillStyle = accent;
        ctx.fill();
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }
    },
    [samples, series, rangeMs, themeTick],
  );

  // Continuous render loop while live (the waveform scrolls every frame).
  useEffect(() => {
    if (!live) {
      lastFrameRef.current = 0;
      draw(clock());
      return;
    }
    let raf = 0;
    const loop = () => {
      const now = clock();
      draw(now);
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [draw, live, clock]);

  const pickAt = useCallback(
    (x: number): { idx: number; ts: number } | null => {
      const n = samples.length;
      if (n < 2) return null;
      const canvas = canvasRef.current;
      if (!canvas) return null;
      const w = canvas.getBoundingClientRect().width;
      const plotW = w - 8;
      const win = computeWindow(samples, clock(), rangeMs, 700);
      const ts = win.windowStart + ((x - 4) / plotW) * win.span;
      let lo = win.i0;
      let hi = win.i1;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (samples[mid].ts_ms < ts) lo = mid + 1;
        else hi = mid;
      }
      const prev = Math.max(win.i0, lo - 1);
      const idx = Math.abs(samples[prev].ts_ms - ts) <= Math.abs(samples[lo].ts_ms - ts) ? prev : lo;
      return { idx, ts };
    },
    [samples, rangeMs, clock],
  );

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onMove = (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const hit = pickAt(x);
      hoverRef.current = hit ? { x, idx: hit.idx, ts: hit.ts } : null;
      setHover(hit ? { idx: hit.idx } : null);
      if (!live) draw(clock());
    };
    const onLeave = () => {
      hoverRef.current = null;
      setHover(null);
      if (!live) draw(clock());
    };
    canvas.addEventListener("mousemove", onMove);
    canvas.addEventListener("mouseleave", onLeave);
    return () => {
      canvas.removeEventListener("mousemove", onMove);
      canvas.removeEventListener("mouseleave", onLeave);
    };
  }, [pickAt, draw, live, clock]);

  const hoverSample = hover && samples[hover.idx] ? samples[hover.idx] : null;
  const hoverX = hoverSample ? clamp((hoverRef.current?.x ?? 0) - 78, 4, Math.max(4, (canvasRef.current?.clientWidth || 300) - 160)) : 4;

  return (
    <>
      <canvas
        ref={canvasRef}
        style={{ width: "100%", height: "100%", display: "block" }}
        aria-label="Throughput and blocked attempts over time"
      />
      {hoverSample && (
        <div className="chart-tip" style={{ left: hoverX, top: 6 }}>
          <strong>{formatClock(hoverSample.ts_ms)}</strong>
          <div className="chart-tip-row">
            <span>
              <i style={{ background: "var(--accent)" }} />
              Download
            </span>
            <span>{rateLabel(hoverSample.bytes_in_per_sec)}</span>
          </div>
          <div className="chart-tip-row">
            <span>
              <i style={{ background: "var(--ok)" }} />
              Upload
            </span>
            <span>{rateLabel(hoverSample.bytes_out_per_sec)}</span>
          </div>
          <div className="chart-tip-row">
            <span>
              <i style={{ background: "var(--danger)" }} />
              Blocked
            </span>
            <span>{rateLabel(hoverSample.blocked_per_sec)}</span>
          </div>
        </div>
      )}
    </>
  );
}

/* ==========================================================================
   Live traffic stacked waveform with app pins — continuous streaming
   ========================================================================== */
export interface ChartBand {
  id: string;
  name: string;
  color: string;
  share: number;
  hidden?: boolean;
  isOther?: boolean;
  gradient?: string;
  iconText?: string;
  iconSrc?: string | null;
}

interface StackBand {
  id: string;
  name: string;
  color: string;
  gradient?: string;
  iconText?: string;
  iconSrc?: string | null;
  isOther?: boolean;
  /** Smoothed stacked top (upper edge) per sample index. */
  top: number[];
  /** Smoothed band thickness per sample index. */
  value: number[];
}

const norm = (s: string) => s.trim().toLowerCase();

export function LiveStackedChart({
  samples,
  bands,
  direction,
  showBlocked,
  live,
  rangeMs = 300e3,
}: {
  samples: ThroughputSample[];
  bands: ChartBand[];
  direction: "all" | "inbound" | "outbound";
  showBlocked: boolean;
  live: boolean;
  /** Visible time window in milliseconds (1m / 5m / 15m / 1h). */
  rangeMs?: number;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const scaleRef = useRef(0);
  const lastFrameRef = useRef(0);
  const pinPosRef = useRef<Map<string, { x: number; y: number; yEnv: number }>>(new Map());
  const hoverXRef = useRef<number | null>(null);
  const [hover, setHover] = useState<{ idx: number } | null>(null);
  const themeTick = useThemeTick();
  const [iconRev, setIconRev] = useState(0);
  const clock = useChartClock(live);

  const valueOf = useCallback(
    (s: ThroughputSample) =>
      direction === "inbound"
        ? s.bytes_in_per_sec
        : direction === "outbound"
          ? s.bytes_out_per_sec
          : s.bytes_in_per_sec + s.bytes_out_per_sec,
    [direction],
  );

  /* ---- Precompute smoothed stacked series from the daemon's per-app rates ---- */
  const stack = useMemo(() => {
    const n = samples.length;
    const totalRaw = samples.map((s) => valueOf(s));
    const blocked = ema(
      samples.map((s) => s.blocked_per_sec),
      0.4,
    );
    const total = ema(totalRaw, 0.5);

    const shown = bands.filter((b) => !b.hidden);
    const named = shown.filter((b) => !b.isOther);
    const hasPerApp = samples.some((s) => (s.per_app?.length ?? 0) > 0);

    // Per-app raw series (match daemon per_app entries by app name).
    const namedRaw: Record<string, number[]> = {};
    named.forEach((b) => {
      const key = norm(b.name);
      namedRaw[b.id] = samples.map((s) => {
        const pa = s.per_app?.find((p) => norm(p.app_name) === key);
        if (pa) {
          return direction === "inbound"
            ? pa.bytes_in_per_sec
            : direction === "outbound"
              ? pa.bytes_out_per_sec
              : pa.bytes_in_per_sec + pa.bytes_out_per_sec;
        }
        if (!hasPerApp) return 0;
        return 0;
      });
    });

    const namedSum = new Array<number>(n).fill(0);
    named.forEach((b) => {
      for (let i = 0; i < n; i++) namedSum[i] += namedRaw[b.id][i];
    });

    const hasOther = shown.some((b) => b.isOther);
    const otherRaw = hasPerApp
      ? totalRaw.map((v, i) => Math.max(0, v - namedSum[i]))
      : totalRaw.map((v) => {
          const totalShare = named.reduce((acc, b) => acc + b.share, 0);
          return Math.max(0, v * Math.max(0, 1 - totalShare));
        });

    // Fallback: if the daemon sent no per-app breakdown and no named band
    // matched, still show the total as a single band.
    const useFallbackTotal = !hasPerApp && shown.length === 0;

    const list: StackBand[] = [];
    if (useFallbackTotal) {
      list.push({
        id: "all",
        name: "All traffic",
        color: "#7c93ff",
        top: total,
        value: total,
      });
    } else {
      named.forEach((b) => {
        const sm = ema(namedRaw[b.id], 0.45);
        list.push({
          id: b.id,
          name: b.name,
          color: b.color,
          gradient: b.gradient,
          iconText: b.iconText,
          iconSrc: b.iconSrc,
          top: new Array<number>(n).fill(0),
          value: sm,
        });
      });
      if (hasOther) {
        const ob = shown.find((b) => b.isOther)!;
        const sm = ema(otherRaw, 0.45);
        list.push({
          id: ob.id,
          name: ob.name,
          color: ob.color,
          isOther: true,
          top: new Array<number>(n).fill(0),
          value: sm,
        });
      }
      // Stack: top[j][i] = sum of value[0..j][i]
      const acc = new Array<number>(n).fill(0);
      list.forEach((b) => {
        for (let i = 0; i < n; i++) {
          acc[i] += b.value[i];
          b.top[i] = acc[i];
        }
      });
    }
    return { list, total, blocked, hasPerApp };
  }, [samples, bands, direction, valueOf]);

  // Preload icon images used on the pins; redraw once they are decoded.
  useEffect(() => {
    let alive = true;
    bands.forEach((b) => {
      if (!b.iconSrc) return;
      if (pinImages.has(b.iconSrc)) return;
      const img = new Image();
      img.onload = () => {
        if (alive) setIconRev((n) => n + 1);
      };
      img.src = b.iconSrc;
      pinImages.set(b.iconSrc, img);
    });
    return () => {
      alive = false;
    };
  }, [bands]);

  const draw = useCallback(
    (now: number) => {
      void themeTick;
      void iconRev;
      const canvas = canvasRef.current;
      const metrics = setupCanvas(canvas);
      if (!metrics) return;
      const { ctx, w, h } = metrics;
      const n = samples.length;
      const padTop = 62;
      const padBottom = 24;
      const padLeft = 10;
      const padRight = 12;
      const plotW = w - padLeft - padRight;
      const usableH = h - padTop - padBottom;
      const bottom = padTop + usableH;

      const dt = lastFrameRef.current ? Math.min(0.1, Math.max(0, (now - lastFrameRef.current) / 1000)) : 0.016;
      lastFrameRef.current = now;

      // Grid
      ctx.strokeStyle =
        document.documentElement.dataset.theme === "dark"
          ? "rgba(255,255,255,0.055)"
          : "rgba(15,23,42,0.07)";
      ctx.lineWidth = 1;
      for (let i = 1; i <= 4; i++) {
        const y = Math.round((usableH / 5) * i + padTop) + 0.5;
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(w - padRight, y);
        ctx.stroke();
      }

      ctx.fillStyle = cssVar("--text-3", "#7a8699");
      ctx.font = "10px " + cssVar("--font-mono", "ui-monospace, monospace");
      ctx.textAlign = "left";
      ctx.textBaseline = "alphabetic";

      if (n < 2) {
        ctx.textAlign = "center";
        ctx.font = "12px " + cssVar("--font-sans", "system-ui, sans-serif");
        ctx.fillText("Waiting for traffic samples from ingalld…", w / 2, padTop + usableH / 2);
        scaleRef.current = 0;
        return;
      }

      const win = computeWindow(samples, now, rangeMs, 700);
      const xOf = (ts: number) => padLeft + ((ts - win.windowStart) / win.span) * plotW;
      const visibleIdx: number[] = [];
      for (let i = win.i0; i <= win.i1; i += win.stride) visibleIdx.push(i);
      if (visibleIdx[visibleIdx.length - 1] !== win.i1) visibleIdx.push(win.i1);

      // Target scale from total throughput; eased so the axis never bobs.
      let rawMax = 1;
      for (const i of visibleIdx) rawMax = Math.max(rawMax, stack.total[i]);
      const targetScale = Math.max(1024, rawMax * 1.12);
      scaleRef.current = nextScale(scaleRef.current, targetScale, dt);
      const maxVal = Math.max(1, scaleRef.current);
      const yOf = (v: number) => padTop + usableH - (v / maxVal) * usableH;

      // Y max label
      ctx.fillText(rateCompact(maxVal), padLeft, 13);

      // X time labels (window start → now)
      const labelCount = 5;
      ctx.textAlign = "left";
      for (let k = 0; k <= labelCount; k++) {
        const frac = k / labelCount;
        const t = win.windowStart + win.span * frac;
        const x = padLeft + plotW * frac;
        const label = formatClock(t);
        const tw = ctx.measureText(label).width;
        ctx.fillText(label, clamp(x - (k === 0 ? 0 : k === labelCount ? tw : tw / 2), 0, w - tw), h - 6);
      }

      // Stacked bands (smoothed, time-positioned)
      const edgeX = w - padRight;
      const ptsFrom = (arr: number[]) => {
        const pts: Array<{ x: number; y: number }> = [];
        for (const i of visibleIdx) pts.push({ x: xOf(samples[i].ts_ms), y: yOf(arr[i]) });
        if (pts.length && pts[pts.length - 1].x < edgeX) {
          pts.push({ x: edgeX, y: pts[pts.length - 1].y });
        }
        return pts;
      };

      stack.list.forEach((band) => {
        const topPts = ptsFrom(band.top);
        const lowPts = ptsFrom(
          band.top.map((v, i) => Math.max(0, v - band.value[i])),
        );
        ctx.save();
        ctx.beginPath();
        traceSmooth(ctx, topPts);
        traceSmoothReverse(ctx, lowPts);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, padTop, 0, bottom);
        grad.addColorStop(0, hexToRgba(band.color, 0.9));
        grad.addColorStop(1, hexToRgba(band.color, 0.58));
        ctx.fillStyle = grad;
        ctx.fill();
        ctx.restore();

        ctx.save();
        ctx.beginPath();
        traceSmooth(ctx, topPts);
        ctx.strokeStyle = cssVar("--surface-1", "#10151d");
        ctx.lineWidth = 1.6;
        ctx.lineJoin = "round";
        ctx.stroke();
        ctx.restore();
      });

      // Total envelope (from raw total throughput, smoothed)
      const envPts = ptsFrom(stack.total);
      ctx.save();
      ctx.beginPath();
      traceSmooth(ctx, envPts);
      ctx.strokeStyle = hexToRgba(cssVar("--text-1", "#eef2f8"), 0.38);
      ctx.lineWidth = 1.5;
      ctx.lineJoin = "round";
      ctx.stroke();
      ctx.restore();

      // Blocked overlay
      if (showBlocked) {
        const blockedPts = ptsFrom(stack.blocked);
        ctx.save();
        ctx.beginPath();
        traceSmooth(ctx, blockedPts);
        ctx.strokeStyle = cssVar("--danger", "#fb7185");
        ctx.lineWidth = 1.6;
        ctx.setLineDash([4, 4]);
        ctx.stroke();
        ctx.restore();
      }

      // Hover crosshair + dots
      const hxRaw = hoverXRef.current;
      if (hxRaw != null) {
        const hx = clamp(hxRaw, padLeft, edgeX);
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(hx, padTop - 8);
        ctx.lineTo(hx, bottom);
        ctx.setLineDash([3, 4]);
        ctx.strokeStyle = hexToRgba(cssVar("--text-1", "#eef2f8"), 0.25);
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.restore();
        const tHover = win.windowStart + ((hx - padLeft) / plotW) * win.span;
        const idx = nearestIndex(samples, tHover, win);
        if (idx >= 0) {
          stack.list.forEach((band) => {
            const y = yOf(band.top[idx]);
            ctx.beginPath();
            ctx.arc(hx, y, 2.8, 0, Math.PI * 2);
            ctx.fillStyle = band.color;
            ctx.fill();
            ctx.strokeStyle = "#ffffff";
            ctx.lineWidth = 1;
            ctx.stroke();
          });
        }
      }

      // App pins at each app's own peak, with eased motion so they glide.
      const pinsTarget: Array<{ id: string; x: number; y: number; yEnv: number; band: StackBand }> = [];
      const namedBands = stack.list.filter((b) => !b.isOther && !b.id.startsWith("__"));
      const chosenX: number[] = [];
      const byPeak = namedBands
        .map((band) => {
          let peakIdx = win.i0;
          let peakVal = -1;
          for (const i of visibleIdx) {
            if (band.value[i] > peakVal) {
              peakVal = band.value[i];
              peakIdx = i;
            }
          }
          return { band, peakIdx, peakVal };
        })
        .filter((p) => p.peakVal > 0)
        .sort((a, b) => b.peakVal - a.peakVal);

      byPeak.forEach(({ band }) => {
        // Highest point of this band inside the window, avoiding label overlaps.
        const order = visibleIdx.slice().sort((a, b) => band.value[b] - band.value[a]);
        let pick = order[0];
        for (const i of order) {
          const x = xOf(samples[i].ts_ms);
          if (x < padLeft + 28 || x > edgeX - 28) continue;
          if (chosenX.every((cx) => Math.abs(cx - x) >= 72)) {
            pick = i;
            break;
          }
        }
        chosenX.push(xOf(samples[pick].ts_ms));
        const yEnv = yOf(band.top[pick]);
        const y = clamp(yEnv - 28, 22, bottom - 8);
        pinsTarget.push({ id: band.id, x: xOf(samples[pick].ts_ms), y, yEnv, band });
      });

      const pins = pinPosRef.current;
      const liveIds = new Set(pinsTarget.map((p) => p.id));
      for (const key of Array.from(pins.keys())) {
        if (!liveIds.has(key)) pins.delete(key);
      }
      const pinAlpha = prefersReducedMotion() ? 1 : 1 - Math.exp(-dt / 0.14);
      pinsTarget.forEach((p) => {
        const cur = pins.get(p.id);
        if (!cur) {
          pins.set(p.id, { x: p.x, y: p.y, yEnv: p.yEnv });
        } else {
          cur.x += (p.x - cur.x) * pinAlpha;
          cur.y += (p.y - cur.y) * pinAlpha;
          cur.yEnv += (p.yEnv - cur.yEnv) * pinAlpha;
        }
      });
      pinsTarget
        .slice()
        .sort((a, b) => {
          const pa = pins.get(a.id)!;
          const pb = pins.get(b.id)!;
          return pa.x - pb.x;
        })
        .forEach((p) => {
          const pos = pins.get(p.id)!;
          drawAppPin(ctx, {
            x: pos.x,
            y: pos.y,
            yEnv: pos.yEnv,
            text: p.band.iconText || "?",
            gradient: p.band.gradient,
            color: p.band.color,
            iconSrc: p.band.iconSrc,
          });
        });
    },
    [samples, stack, showBlocked, themeTick, iconRev, rangeMs],
  );

  // Continuous render loop while live (waveform scrolls + morphs every frame).
  useEffect(() => {
    if (!live) {
      lastFrameRef.current = 0;
      draw(clock());
      return;
    }
    let raf = 0;
    const loop = () => {
      const now = clock();
      draw(now);
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [draw, live, clock]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onMove = (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      const x = e.clientX - rect.left;
      hoverXRef.current = x;
      const n = samples.length;
      if (n < 2) return;
      const win = computeWindow(samples, clock(), rangeMs, 700);
      const plotW = rect.width - 22;
      const tHover = win.windowStart + ((x - 10) / plotW) * win.span;
      const idx = nearestIndex(samples, tHover, win);
      setHover(idx >= 0 ? { idx } : null);
      if (!live) draw(clock());
    };
    const onLeave = () => {
      hoverXRef.current = null;
      setHover(null);
      if (!live) draw(clock());
    };
    canvas.addEventListener("mousemove", onMove);
    canvas.addEventListener("mouseleave", onLeave);
    return () => {
      canvas.removeEventListener("mousemove", onMove);
      canvas.removeEventListener("mouseleave", onLeave);
    };
  }, [samples, clock, draw, live, rangeMs]);

  const hoverSample = hover && samples[hover.idx] ? samples[hover.idx] : null;
  const hoverTotal = hoverSample ? valueOf(hoverSample) : 0;
  const clampLeft = (x: number) => clamp(x - 96, 4, Math.max(4, (canvasRef.current?.clientWidth || 400) - 200));

  return (
    <>
      <canvas
        ref={canvasRef}
        style={{ width: "100%", height: "100%", display: "block" }}
        aria-label="Bandwidth by application over time"
      />
      {hoverSample && (
        <div className="chart-tip" style={{ left: clampLeft(hoverXRef.current ?? 0), top: 6 }}>
          <strong>
            {formatClock(hoverSample.ts_ms)} · total {rateLabel(hoverTotal)}
          </strong>
          {stack.list
            .slice()
            .reverse()
            .map((b) => (
              <div className="chart-tip-row" key={b.id}>
                <span>
                  <i style={{ background: b.color }} />
                  {b.name}
                </span>
                <span>{rateLabel(b.value[hover?.idx ?? 0])}</span>
              </div>
            ))}
          {showBlocked && (
            <div className="chart-tip-row">
              <span>
                <i style={{ background: "var(--danger)" }} />
                Blocked
              </span>
              <span>{rateLabel(hoverSample.blocked_per_sec)}</span>
            </div>
          )}
        </div>
      )}
    </>
  );
}

function nearestIndex(samples: ThroughputSample[], ts: number, win: WindowView): number {
  let lo = win.i0;
  let hi = win.i1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (samples[mid].ts_ms < ts) lo = mid + 1;
    else hi = mid;
  }
  const prev = Math.max(win.i0, lo - 1);
  return Math.abs(samples[prev].ts_ms - ts) <= Math.abs(samples[lo].ts_ms - ts) ? prev : lo;
}
