import topology from "../assets/world-110m.topo.json";
import { NUMERIC_TO_ALPHA2 } from "./worldAlpha2";

/* --------------------------------------------------------------------------
   World map data: Natural Earth 110m admin-0 countries (world-atlas TopoJSON,
   ISO 3166-1 numeric ids) decoded once into equirectangular SVG paths.
   -------------------------------------------------------------------------- */
export const MAP_W = 1000;
export const MAP_H = 500;

interface TopoGeometry {
  type: "Polygon" | "MultiPolygon";
  arcs: unknown;
  id?: string;
  properties?: { name?: string };
}

interface Topology {
  type: string;
  transform?: { scale: [number, number]; translate: [number, number] };
  arcs: number[][][];
  objects: { countries: { type: string; geometries: TopoGeometry[] } };
}

export interface CountryShape {
  code: string | null;
  name: string;
  /** SVG path in MAP_W x MAP_H viewBox coordinates. */
  d: string;
  /** Bounding box of the main (largest) polygon. */
  bbox: [number, number, number, number];
  /** Label / marker anchor (centroid of the largest polygon). */
  x: number;
  y: number;
}

/** Project lon/lat to the map's equirectangular viewBox coordinates. */
export function projectLonLat(lon: number, lat: number): [number, number] {
  const clampedLat = Math.max(-85, Math.min(85, lat));
  return [((lon + 180) / 360) * MAP_W, ((90 - clampedLat) / 180) * MAP_H];
}

const NAME_ALIASES: Record<string, string> = {
  Kosovo: "XK",
};

const topo = topology as unknown as Topology;

const arcsLonLat: Array<Array<[number, number]>> = (() => {
  const t = topo.transform;
  const list: Array<Array<[number, number]>> = [];
  for (const arc of topo.arcs) {
    const pts: Array<[number, number]> = [];
    let x = 0;
    let y = 0;
    for (const p of arc) {
      if (t) {
        x += p[0];
        y += p[1];
        pts.push([x * t.scale[0] + t.translate[0], y * t.scale[1] + t.translate[1]]);
      } else {
        pts.push([p[0], p[1]]);
      }
    }
    list.push(pts);
  }
  return list;
})();

function arcPoints(index: number): Array<[number, number]> {
  if (index < 0) {
    return arcsLonLat[~index].slice().reverse();
  }
  return arcsLonLat[index];
}

function ringFromArcIndices(indices: number[]): Array<[number, number]> {
  const pts: Array<[number, number]> = [];
  for (const idx of indices) {
    const arc = arcPoints(idx);
    for (let i = 0; i < arc.length; i++) {
      const p = arc[i];
      if (i === 0 && pts.length > 0) {
        const last = pts[pts.length - 1];
        if (Math.abs(last[0] - p[0]) < 1e-9 && Math.abs(last[1] - p[1]) < 1e-9) continue;
      }
      pts.push(p);
    }
  }
  return pts;
}

/**
 * Split a ring wherever it crosses the antimeridian, so polygons never draw a
 * horizontal streak across the whole map.
 */
function splitAtAntimeridian(ring: Array<[number, number]>): Array<Array<[number, number]>> {
  const parts: Array<Array<[number, number]>> = [];
  let cur: Array<[number, number]> = [];
  for (const p of ring) {
    if (cur.length > 0) {
      const prev = cur[cur.length - 1];
      if (Math.abs(p[0] - prev[0]) > 180) {
        if (cur.length >= 3) parts.push(cur);
        cur = [];
      }
    }
    cur.push(p);
  }
  if (cur.length >= 3) parts.push(cur);
  return parts;
}

function ringArea(pts: Array<[number, number]>): number {
  let a = 0;
  for (let i = 0; i < pts.length; i++) {
    const [x1, y1] = pts[i];
    const [x2, y2] = pts[(i + 1) % pts.length];
    a += x1 * y2 - x2 * y1;
  }
  return Math.abs(a) / 2;
}

function ringCentroid(pts: Array<[number, number]>): [number, number] {
  let a = 0;
  let cx = 0;
  let cy = 0;
  for (let i = 0; i < pts.length; i++) {
    const [x1, y1] = pts[i];
    const [x2, y2] = pts[(i + 1) % pts.length];
    const cross = x1 * y2 - x2 * y1;
    a += cross;
    cx += (x1 + x2) * cross;
    cy += (y1 + y2) * cross;
  }
  if (Math.abs(a) < 1e-6) {
    const xs = pts.map((p) => p[0]);
    const ys = pts.map((p) => p[1]);
    return [(Math.min(...xs) + Math.max(...xs)) / 2, (Math.min(...ys) + Math.max(...ys)) / 2];
  }
  return [cx / (3 * a), cy / (3 * a)];
}

function buildShapes(): CountryShape[] {
  const shapes: CountryShape[] = [];
  for (const geo of topo.objects.countries.geometries) {
    const name = geo.properties?.name || "Unknown";
    const code = geo.id ? NUMERIC_TO_ALPHA2[String(geo.id)] ?? NAME_ALIASES[name] ?? null : NAME_ALIASES[name] ?? null;

    const polygons: number[][][] =
      geo.type === "Polygon"
        ? [geo.arcs as number[][]]
        : ((geo.arcs as number[][][]) ?? []);

    const pathParts: string[] = [];
    let main: { pts: Array<[number, number]>; area: number } | null = null;

    for (const polygon of polygons) {
      for (const ringIdx of polygon) {
        const lonLat = ringFromArcIndices(ringIdx as unknown as number[]);
        for (const part of splitAtAntimeridian(lonLat)) {
          const proj = part.map(([lon, lat]) => projectLonLat(lon, lat));
          if (proj.length < 3) continue;
          const d =
            proj
              .map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`)
              .join("") + "Z";
          pathParts.push(d);
          const area = ringArea(proj);
          if (!main || area > main.area) main = { pts: proj, area };
        }
      }
    }
    if (!main || pathParts.length === 0) continue;

    const xs = main.pts.map((p) => p[0]);
    const ys = main.pts.map((p) => p[1]);
    const bbox: [number, number, number, number] = [
      Math.min(...xs),
      Math.min(...ys),
      Math.max(...xs),
      Math.max(...ys),
    ];
    const [cx, cy] = ringCentroid(main.pts);

    shapes.push({
      code,
      name,
      d: pathParts.join(""),
      bbox,
      x: Math.max(bbox[0], Math.min(bbox[2], cx)),
      y: Math.max(bbox[1], Math.min(bbox[3], cy)),
    });
  }
  return shapes;
}

export const COUNTRY_SHAPES: CountryShape[] = buildShapes();

export interface CountryEntry {
  code: string;
  name: string;
  x: number;
  y: number;
  bbox: [number, number, number, number];
  flag: string;
}

export function flagForCode(code: string | null | undefined): string {
  if (!code) return "🌐";
  const c = code.trim().toUpperCase();
  if (c === "LO") return "🖥️";
  if (!/^[A-Z]{2}$/.test(c)) return "🌐";
  return String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65, 0x1f1e6 + c.charCodeAt(1) - 65);
}

export const COUNTRY_INDEX: Record<string, CountryEntry> = (() => {
  const index: Record<string, CountryEntry> = {};
  for (const shape of COUNTRY_SHAPES) {
    if (!shape.code) continue;
    if (index[shape.code]) continue;
    index[shape.code] = {
      code: shape.code,
      name: shape.name,
      x: shape.x,
      y: shape.y,
      bbox: shape.bbox,
      flag: flagForCode(shape.code),
    };
  }
  return index;
})();

/** Back-compat shape used by older callers: alpha-2 -> { x, y, name, flag }. */
export const COUNTRY_META: Record<string, { x: number; y: number; name: string; flag: string }> =
  (() => {
    const meta: Record<string, { x: number; y: number; name: string; flag: string }> = {};
    for (const [code, entry] of Object.entries(COUNTRY_INDEX)) {
      meta[code] = { x: entry.x, y: entry.y, name: entry.name, flag: entry.flag };
    }
    return meta;
  })();

export function countryEntry(code: string | null | undefined): CountryEntry | null {
  if (!code) return null;
  return COUNTRY_INDEX[code.trim().toUpperCase()] ?? null;
}
