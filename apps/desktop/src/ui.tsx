import React, { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AppIdentity, Rule, RuleAction } from "./api";
import { COUNTRY_INDEX, flagForCode } from "./components/worldData";

/* --------------------------------------------------------------------------
   Icon + brand mark (sprite lives in apps/desktop/index.html)
   -------------------------------------------------------------------------- */
export function Icon({ name, className = "" }: { name: string; className?: string }) {
  return (
    <svg className={`icon ${className}`.trim()} aria-hidden="true" focusable="false">
      <use href={`#i-${name}`} />
    </svg>
  );
}

export function BrandMark({ className = "brand-mark" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 40 40" aria-hidden="true">
      <use href="#i-logo" />
    </svg>
  );
}

/* --------------------------------------------------------------------------
   App monograms
   -------------------------------------------------------------------------- */
const KNOWN_GRADIENTS: Array<[RegExp, string]> = [
  [/zoom/i, "linear-gradient(135deg,#38bdf8,#0369a1)"],
  [/chrome|chromium/i, "linear-gradient(135deg,#60a5fa,#1d4ed8)"],
  [/slack/i, "linear-gradient(135deg,#a78bfa,#7c3aed)"],
  [/spotify/i, "linear-gradient(135deg,#4ade80,#15803d)"],
  [/discord/i, "linear-gradient(135deg,#818cf8,#4f46e5)"],
  [/photoshop/i, "linear-gradient(135deg,#0ea5e9,#0c4a6e)"],
  [/lightroom/i, "linear-gradient(135deg,#22d3ee,#0e7490)"],
  [/acrobat/i, "linear-gradient(135deg,#fb7185,#9f1239)"],
  [/docker/i, "linear-gradient(135deg,#38bdf8,#1d4ed8)"],
  [/visual studio code|\bcode\b/i, "linear-gradient(135deg,#38bdf8,#0ea5e9)"],
  [/node|python|ruby|java/i, "linear-gradient(135deg,#4ade80,#166534)"],
  [/1password/i, "linear-gradient(135deg,#60a5fa,#1e40af)"],
  [/adobe/i, "linear-gradient(135deg,#f472b6,#8b5cf6)"],
  [/transmission|utorrent|qbittorrent/i, "linear-gradient(135deg,#fbbf24,#b45309)"],
];

const FALLBACK_GRADIENTS = [
  "linear-gradient(135deg,#60a5fa,#1d4ed8)",
  "linear-gradient(135deg,#4ade80,#15803d)",
  "linear-gradient(135deg,#a78bfa,#7c3aed)",
  "linear-gradient(135deg,#fbbf24,#b45309)",
  "linear-gradient(135deg,#fb7185,#be123c)",
  "linear-gradient(135deg,#38bdf8,#0369a1)",
  "linear-gradient(135deg,#f472b6,#9d174d)",
  "linear-gradient(135deg,#2dd4bf,#0f766e)",
];

function hashString(value: string): number {
  let h = 0;
  for (let i = 0; i < value.length; i++) h = (h * 31 + value.charCodeAt(i)) | 0;
  return Math.abs(h);
}

export function appGradient(name: string): string {
  const known = KNOWN_GRADIENTS.find(([re]) => re.test(name));
  if (known) return known[1];
  return FALLBACK_GRADIENTS[hashString(name) % FALLBACK_GRADIENTS.length];
}

export function appBandColor(name: string, index = 0): string {
  const palette = ["#7c93ff", "#2dd4bf", "#fbbf24", "#a78bfa", "#fb7185", "#38bdf8"];
  return palette[index % palette.length] ?? palette[hashString(name) % palette.length];
}

export function initials(name: string): string {
  const cleaned = name.replace(/\.(app|exe)$/i, "").replace(/[^A-Za-z0-9\s._-]+/g, " ").trim();
  const parts = cleaned.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return cleaned.slice(0, 2).toUpperCase() || "?";
}

export function Monogram({
  name,
  size = "",
}: {
  name: string;
  size?: "" | "is-sm" | "is-lg";
}) {
  return (
    <span className={`app-monogram ${size}`.trim()} style={{ background: appGradient(name) }} aria-hidden="true">
      {initials(name)}
    </span>
  );
}

/* --------------------------------------------------------------------------
   Real application icons (Tauri command `get_app_icon` resolves the outermost
   .app bundle for a binary path and returns a PNG data URL). Cached per path;
   falls back to the monogram when no bundle icon is available.
   -------------------------------------------------------------------------- */
const appIconCache = new Map<string, string | null>();
const appIconInflight = new Map<string, Promise<string | null>>();

export function cachedAppIcon(path: string | null | undefined): string | null {
  if (!path) return null;
  return appIconCache.get(path) ?? null;
}

export function fetchAppIcon(path: string | null | undefined): Promise<string | null> {
  if (!path) return Promise.resolve(null);
  if (appIconCache.has(path)) return Promise.resolve(appIconCache.get(path) ?? null);
  let pending = appIconInflight.get(path);
  if (!pending) {
    pending = invoke<string | null>("get_app_icon", { path })
      .then((res) => {
        const value = res || null;
        appIconCache.set(path, value);
        return value;
      })
      .catch(() => {
        appIconCache.set(path, null);
        return null;
      })
      .finally(() => {
        appIconInflight.delete(path);
      });
    appIconInflight.set(path, pending);
  }
  return pending;
}

export function useAppIcon(path: string | null | undefined): string | null {
  const [src, setSrc] = useState<string | null>(() => cachedAppIcon(path));
  useEffect(() => {
    setSrc(cachedAppIcon(path));
    if (!path || appIconCache.has(path)) return;
    let alive = true;
    fetchAppIcon(path).then((res) => {
      if (alive) setSrc(res);
    });
    return () => {
      alive = false;
    };
  }, [path]);
  return src;
}

/* --------------------------------------------------------------------------
   App icon color extraction: derive a bar-chart palette from the dominant
   chromatic hue of each app's icon, so charts inherit the app's own color.
   -------------------------------------------------------------------------- */
export interface IconPalette {
  /** Primary color sampled from the icon (downloads). */
  base: string;
  /** Lighter companion of the same hue (uploads). */
  light: string;
}

const appIconPaletteCache = new Map<string, IconPalette | null>();
const appIconPaletteInflight = new Map<string, Promise<IconPalette | null>>();

function rgbToHsl(r: number, g: number, b: number): [number, number, number] {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const l = (max + min) / 2;
  if (max === min) return [0, 0, l * 100];
  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h: number;
  if (max === rn) h = ((gn - bn) / d + (gn < bn ? 6 : 0)) / 6;
  else if (max === gn) h = ((bn - rn) / d + 2) / 6;
  else h = ((rn - gn) / d + 4) / 6;
  return [h * 360, s * 100, l * 100];
}

function hslColor(h: number, s: number, l: number): string {
  return `hsl(${Math.round((h + 360) % 360)}, ${Math.round(s)}%, ${Math.round(l)}%)`;
}

/** Extract a readable primary/light pair from an icon image data URL. */
export function extractIconPalette(src: string): Promise<IconPalette | null> {
  return new Promise((resolve) => {
    if (typeof document === "undefined") {
      resolve(null);
      return;
    }
    const img = new Image();
    img.onload = () => {
      try {
        const size = 32;
        const canvas = document.createElement("canvas");
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        if (!ctx) {
          resolve(null);
          return;
        }
        ctx.drawImage(img, 0, 0, size, size);
        const data = ctx.getImageData(0, 0, size, size).data;
        // 24 hue buckets (15 degrees each), weighted by chroma so neutral
        // white/black/gray parts of an icon do not swamp its accent color.
        const bins = Array.from({ length: 24 }, () => ({ w: 0, r: 0, g: 0, b: 0 }));
        let total = 0;
        for (let i = 0; i < data.length; i += 4) {
          const a = data[i + 3];
          if (a < 140) continue;
          const r = data[i];
          const g = data[i + 1];
          const b = data[i + 2];
          const max = Math.max(r, g, b);
          const min = Math.min(r, g, b);
          const c = max - min;
          if (c < 18 || max < 28) continue;
          let h: number;
          if (max === r) h = ((g - b) / c) % 6;
          else if (max === g) h = (b - r) / c + 2;
          else h = (r - g) / c + 4;
          h = (h * 60 + 360) % 360;
          const bin = Math.min(23, Math.floor(h / 15));
          const w = c * (a / 255);
          const e = bins[bin];
          e.w += w;
          e.r += r * w;
          e.g += g * w;
          e.b += b * w;
          total += w;
        }
        if (total <= 0) {
          resolve(null);
          return;
        }
        // Smooth over neighbouring hue bins so multi-tone icons pick the
        // centroid of their dominant color region rather than a noisy pixel.
        let best = 0;
        let bestW = -1;
        for (let i = 0; i < 24; i++) {
          const w = bins[i].w + 0.5 * (bins[(i + 23) % 24].w + bins[(i + 1) % 24].w);
          if (w > bestW) {
            bestW = w;
            best = i;
          }
        }
        const e = bins[best];
        if (e.w <= 0) {
          resolve(null);
          return;
        }
        const [h, sRaw, lRaw] = rgbToHsl(e.r / e.w, e.g / e.w, e.b / e.w);
        const s = Math.min(88, Math.max(52, sRaw));
        const l = Math.min(66, Math.max(48, lRaw < 38 ? 58 : lRaw));
        const base = hslColor(h, s, l);
        const light = hslColor(h + 12, Math.min(86, Math.max(46, s - 4)), Math.min(76, l + 16));
        resolve({ base, light });
      } catch {
        resolve(null);
      }
    };
    img.onerror = () => resolve(null);
    img.src = src;
  });
}

export function cachedAppIconPalette(path: string | null | undefined): IconPalette | null {
  if (!path) return null;
  return appIconPaletteCache.get(path) ?? null;
}

export function fetchAppIconPalette(path: string | null | undefined): Promise<IconPalette | null> {
  if (!path) return Promise.resolve(null);
  if (appIconPaletteCache.has(path)) return Promise.resolve(appIconPaletteCache.get(path) ?? null);
  let pending = appIconPaletteInflight.get(path);
  if (!pending) {
    pending = fetchAppIcon(path)
      .then(async (src) => {
        const pal = src ? await extractIconPalette(src) : null;
        appIconPaletteCache.set(path, pal);
        return pal;
      })
      .catch(() => {
        appIconPaletteCache.set(path, null);
        return null;
      })
      .finally(() => {
        appIconPaletteInflight.delete(path);
      });
    appIconPaletteInflight.set(path, pending);
  }
  return pending;
}

/** Best known executable path for an app, given the daemon's app list. */
export function appIconPath(
  apps: AppIdentity[],
  appId?: string | null,
  appName?: string | null,
): string | null {
  if (appId) {
    const byId = apps.find((a) => a.app_id === appId);
    if (byId?.canonical_path) return byId.canonical_path;
  }
  if (appName) {
    const wanted = appName.trim().toLowerCase();
    const byName = apps.find((a) => a.display_name.trim().toLowerCase() === wanted);
    if (byName?.canonical_path) return byName.canonical_path;
  }
  return null;
}

export function AppIcon({
  name,
  path,
  size = "",
}: {
  name: string;
  path?: string | null;
  size?: "" | "is-sm" | "is-lg";
}) {
  const src = useAppIcon(path);
  if (src) {
    return (
      <span className={`app-icon ${size}`.trim()} aria-hidden="true">
        <img src={src} alt="" draggable={false} />
      </span>
    );
  }
  return <Monogram name={name} size={size} />;
}

/**
 * Continuously track a target number at display rate (60 Hz) with an
 * exponential low-pass filter: `v += (target - v) * (1 - e^(-dt/tau))`.
 *
 * Unlike a fixed-duration tween (which "loads" and then sits still until the
 * next poll), this never stops mid-flight: when a new sample arrives the
 * value is already moving and simply bends toward the new target, so the
 * readout flows continuously instead of stepping once per sample.
 */
export function useSmoothNumber(target: number, tauMs = 420): number {
  const [value, setValue] = useState(target);
  const valueRef = useRef(target);

  useEffect(() => {
    const display = valueRef.current;
    const reduced =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const eps = Math.max(0.25, Math.abs(target) * 0.0005);
    if (tauMs <= 0 || reduced || Math.abs(target - display) <= eps) {
      valueRef.current = target;
      setValue(target);
      return;
    }
    const tau = tauMs / 1000;
    let last = performance.now();
    let raf = 0;
    const tick = (now: number) => {
      const dt = Math.min(0.1, Math.max(0, (now - last) / 1000));
      last = now;
      const cur = valueRef.current;
      const alpha = 1 - Math.exp(-dt / tau);
      const next = cur + (target - cur) * alpha;
      if (Math.abs(target - next) <= eps) {
        valueRef.current = target;
        setValue(target);
        return;
      }
      valueRef.current = next;
      setValue(next);
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, tauMs]);

  return value;
}

/* --------------------------------------------------------------------------
   Formatting
   -------------------------------------------------------------------------- */
const pad2 = (n: number) => String(n).padStart(2, "0");

export function formatClock(tsMs: number): string {
  const d = new Date(tsMs);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export function formatShortTime(tsMs: number): string {
  const d = new Date(tsMs);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

export function formatRelative(tsMs: number): string {
  const s = Math.max(0, Math.round((Date.now() - tsMs) / 1000));
  if (s < 10) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function formatUptime(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h} h ${m} m`;
  return `${m} m ${s % 60} s`;
}

/**
 * Throughput readouts always use at least KB/s (never raw B/s): sub-kilobyte
 * rates would otherwise flicker through rapidly changing byte counts while
 * the network is nearly idle, which looks like the number is "spinning".
 */
export function rateLabel(bytesPerSec: number | null | undefined): string {
  const n = Math.max(0, Number(bytesPerSec) || 0);
  if (n >= 1048576) return `${(n / 1048576).toFixed(2)} MB/s`;
  if (n >= 102400) return `${Math.round(n / 1024)} KB/s`;
  return `${(n / 1024).toFixed(1)} KB/s`;
}

export function rateCompact(bytesPerSec: number | null | undefined): string {
  return rateLabel(bytesPerSec);
}

export function clamp(n: number, a: number, b: number): number {
  return Math.max(a, Math.min(b, n));
}

export function firstGradientColor(gradient: string, fallback = "#7c93ff"): string {
  const m = gradient.match(/#[0-9a-fA-F]{3,8}/);
  return m ? m[0] : fallback;
}

/* --------------------------------------------------------------------------
   Countries
   -------------------------------------------------------------------------- */
export function countryMeta(code: string | null | undefined) {
  if (!code) return null;
  return COUNTRY_INDEX[code.toUpperCase()] ?? null;
}
export function countryFlag(code: string | null | undefined): string {
  return flagForCode(code);
}
export function countryName(code: string | null | undefined): string {
  if (!code) return "Unknown";
  const c = code.toUpperCase();
  if (c === "LO") return "Loopback";
  return COUNTRY_INDEX[c]?.name ?? c;
}

/* --------------------------------------------------------------------------
   Rules / severities
   -------------------------------------------------------------------------- */
export function ruleTarget(rule: Rule): string {
  const m = rule.match_criteria;
  if (m.domain) return m.domain;
  if (m.cidr) return m.cidr;
  if (m.ip) return m.ip;
  if (m.country) return m.country.toUpperCase();
  if (m.port != null)
    return `port ${m.port}${m.protocol && m.protocol !== "any" ? "/" + m.protocol : ""}${m.localhost_only ? " (localhost)" : ""}`;
  if (m.bundle_id) return m.bundle_id;
  if (m.app_id) return m.app_id;
  if (m.localhost_only) return "localhost only";
  return "any";
}

export function scopeLabel(scope: string): string {
  return (
    {
      app: "App",
      bundle: "Bundle",
      domain: "Domain",
      ip: "IP",
      cidr: "CIDR",
      country: "Country",
      port: "Port",
      listening_port: "Listening port",
      global: "Global",
    }[scope] || scope
  );
}

export function scopeBadgeClass(scope: string): string {
  if (scope === "app" || scope === "bundle") return "badge-accent";
  if (scope === "domain" || scope === "ip") return "badge-violet";
  if (scope === "country" || scope === "cidr") return "badge-warn";
  if (scope === "listening_port" || scope === "port") return "badge-danger";
  return "badge-muted";
}

export function actionBadge(action: RuleAction): string {
  if (action === "block") return "badge-danger";
  if (action === "allow") return "badge-ok";
  return "badge-warn";
}

export function actionLabel(action: string): string {
  return action ? action.charAt(0).toUpperCase() + action.slice(1) : "n/a";
}

export function directionLabel(dir: string): string {
  return dir === "both" ? "Both" : dir === "inbound" ? "Inbound" : "Outbound";
}

export function directionText(dir: string): string {
  const arrow = dir === "inbound" ? "↓" : dir === "outbound" ? "↑" : "↕";
  return `${arrow} ${directionLabel(dir)}`;
}

export function severityMeta(sev: string): {
  label: string;
  cls: string;
  group: "critical" | "warning" | "info";
} {
  const s = (sev || "").toLowerCase();
  if (s === "critical" || s === "high") {
    return { label: s === "critical" ? "Critical" : "High", cls: "badge-danger badge-dot", group: "critical" };
  }
  if (s === "medium") return { label: "Medium", cls: "badge-warn badge-dot", group: "warning" };
  if (s === "low") return { label: "Low", cls: "badge-accent badge-dot", group: "info" };
  return { label: sev || "Info", cls: "badge-muted badge-dot", group: "info" };
}

export function statusBadgeForApp(isolated: boolean): { label: string; cls: string } {
  return isolated
    ? { label: "Isolated", cls: "badge-danger badge-dot" }
    : { label: "Allowed", cls: "badge-ok badge-dot" };
}

export function alertCategoryLabel(ruleId: string | null): string {
  if (ruleId === "system:prompt-timeout") return "Prompt denied";
  return "Rule enforcement";
}

export function downloadTextFile(filename: string, content: string, mime = "text/csv;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Copy text to the clipboard with a fallback when the async Clipboard API is unavailable. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to execCommand */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

/* --------------------------------------------------------------------------
   Modal
   -------------------------------------------------------------------------- */
export function Modal({
  title,
  sub,
  icon = "info",
  tone = "accent",
  onClose,
  children,
  footer,
  wide = false,
}: {
  title: string;
  sub?: React.ReactNode;
  icon?: string;
  tone?: "accent" | "danger" | "ok";
  onClose: () => void;
  children?: React.ReactNode;
  footer?: React.ReactNode;
  wide?: boolean;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={`modal ${wide ? "modal-wide" : ""}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head">
          <div className="row" style={{ gap: 11, alignItems: "flex-start" }}>
            <span className={`modal-icon is-${tone}`}>
              <Icon name={icon} />
            </span>
            <div>
              <div className="modal-title">{title}</div>
              {sub && <div className="modal-sub">{sub}</div>}
            </div>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close">
            <Icon name="x" className="icon-sm" />
          </button>
        </div>
        {children && <div className="modal-body">{children}</div>}
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}
