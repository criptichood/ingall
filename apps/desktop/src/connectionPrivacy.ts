import { LocalLocation } from "./api";

export type SignalStatus = "ok" | "info" | "warn" | "danger";
export type PrivacyGrade = "strong" | "moderate" | "weak" | "exposed";
export type ConnectionKind = "vpn" | "proxy" | "tor" | "hosting" | "direct" | "unverified";

export interface PrivacySignal {
  id: string;
  label: string;
  value: string;
  detail: string;
  status: SignalStatus;
}

export interface ConnectionAssessment {
  score: number;
  grade: PrivacyGrade;
  gradeLabel: string;
  kind: ConnectionKind;
  kindLabel: string;
  kindDetail: string;
  timezoneMismatch: boolean;
  signals: PrivacySignal[];
  warnings: string[];
}

const VPN_KEYWORDS = [
  "vpn",
  "mullvad",
  "nordvpn",
  "expressvpn",
  "protonvpn",
  "proton vpn",
  "surfshark",
  "private internet access",
  "windscribe",
  "cyberghost",
  "ipvanish",
  "tunnelbear",
  "hotspot shield",
  "purevpn",
  "hide.me",
  "azire",
  "ivpn",
  "openvpn",
  "wireguard",
  "tailscale",
  "cloudflare warp",
  "warp",
];

const TOR_KEYWORDS = ["tor exit", "tor relay", "torbulkexitlist", "tor project"];
const PROXY_KEYWORDS = ["proxy", "socks", "shadowsocks", "v2ray", "clash", "sing-box"];
const HOSTING_KEYWORDS = [
  "amazon",
  "aws",
  "google cloud",
  "microsoft azure",
  "azure",
  "digitalocean",
  "linode",
  "akamai",
  "ovh",
  "hetzner",
  "vultr",
  "oracle cloud",
  "leaseweb",
  "m247",
  "datacamp",
  "contabo",
  "scaleway",
  "choopa",
  "frantech",
  "buyvm",
  "hosting",
  "datacenter",
  "data center",
  "vps",
  "colocation",
];

export function isVpnInterface(iface?: string | null): boolean {
  return !!iface && /^(utun|ppp|ipsec|tun|tap|wg|feth)/i.test(iface.trim());
}

export function isPrivateResolver(ip: string): boolean {
  const clean = ip.trim();
  if (clean.includes(":")) {
    const lower = clean.toLowerCase();
    if (lower === "::1" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) {
      return true;
    }
    if (lower.startsWith("::ffff:")) return isPrivateResolver(lower.slice(7));
    return false;
  }
  const parts = clean.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isFinite(n))) return false;
  if (parts[0] === 10 || parts[0] === 127) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 169 && parts[1] === 254) return true;
  return false;
}

function includesAny(text: string, needles: string[]): string | null {
  for (const needle of needles) {
    if (text.includes(needle)) return needle;
  }
  return null;
}

export function analyzeConnection(local: LocalLocation | null): ConnectionAssessment | null {
  if (!local) return null;
  const online = local.source === "network";
  const ifaceV4 = local.defaultRouteInterface?.trim() || null;
  const ifaceV6 = local.defaultRouteInterfaceV6?.trim() || null;
  const tunnelV4 = isVpnInterface(ifaceV4);
  const tunnelV6 = isVpnInterface(ifaceV6);
  const tunnelRoute = tunnelV4 || tunnelV6;
  const vpnServices = local.vpnServices ?? [];
  const proxyConfigured = Boolean(local.systemProxy);
  const proxyIsSocks = Boolean(local.systemProxy && /socks/i.test(local.systemProxy));
  const dnsServers = local.dnsServers ?? [];
  const privateResolvers = dnsServers.filter(isPrivateResolver);
  const orgText = [local.org, local.isp, local.hostname, local.asn]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  const vpnKeyword = includesAny(orgText, VPN_KEYWORDS);
  const torKeyword = includesAny(orgText, TOR_KEYWORDS);
  const proxyKeyword = includesAny(orgText, PROXY_KEYWORDS);
  const hostingKeyword = includesAny(orgText, HOSTING_KEYWORDS);
  const networkLabel = local.org || local.isp || "Unknown network";

  let kind: ConnectionKind = "unverified";
  if (online) {
    if (torKeyword) kind = "tor";
    else if (vpnKeyword || tunnelRoute || vpnServices.length > 0) kind = "vpn";
    else if (proxyConfigured || proxyKeyword) kind = "proxy";
    else if (hostingKeyword) kind = "hosting";
    else kind = "direct";
  }
  const masked = kind === "vpn" || kind === "proxy" || kind === "tor" || kind === "hosting";
  const kindLabel =
    kind === "vpn"
      ? "VPN / tunnel"
      : kind === "proxy"
        ? proxyIsSocks
          ? "SOCKS / system proxy"
          : "System proxy"
        : kind === "tor"
          ? "Tor network"
          : kind === "hosting"
            ? "Hosting / datacenter exit"
            : kind === "direct"
              ? "Direct connection"
              : "Offline fallback";
  const kindDetail = online
    ? `${local.egressIp ?? "unknown IP"} · ${networkLabel}${local.asn ? ` · ${local.asn}` : ""}`
    : "Public IP lookup failed. Location falls back to the system timezone and VPN state cannot be confirmed.";

  const systemTz = local.systemTimezone || "";
  const exitTz = local.timezone || "";
  const timezoneMismatch = online && Boolean(systemTz && exitTz && systemTz !== exitTz);
  const ipv6Mismatch = Boolean(ifaceV4 && ifaceV4 !== ifaceV6 && tunnelV4 !== tunnelV6);

  const signals: PrivacySignal[] = [];

  signals.push({
    id: "egress",
    label: "Egress network",
    value: online ? networkLabel : "Offline fallback (system timezone)",
    detail: online
      ? `${kindDetail}${local.region ? ` · ${local.region}` : ""}`
      : "Connect to the internet and refresh location to inspect the exit network.",
    status: !online
      ? "danger"
      : kind === "vpn" || kind === "proxy" || kind === "tor"
        ? "ok"
        : kind === "hosting"
          ? "warn"
          : "warn",
  });

  const routeValue = `IPv4 ${ifaceV4 ?? "none"} · IPv6 ${ifaceV6 ?? "none"}${
    vpnServices.length ? ` · VPN service: ${vpnServices.join(", ")}` : ""
  }`;
  signals.push({
    id: "route",
    label: "Default route / tunnel",
    value: routeValue,
    detail: tunnelRoute
      ? `Default traffic is routed through tunnel interface ${tunnelV4 ? ifaceV4 : ifaceV6}.`
      : vpnServices.length > 0
        ? "A native VPN service is connected, but the default route is not on a tunnel interface. This looks like a split tunnel."
        : proxyConfigured
          ? "No tunnel interface on the default route. Apps that honor the system proxy use it; other apps may bypass it."
          : "No VPN tunnel interface on the default route.",
    status: tunnelRoute
      ? "ok"
      : vpnServices.length > 0 || proxyConfigured
        ? "info"
        : online && masked
          ? "warn"
          : "info",
  });

  signals.push({
    id: "proxy",
    label: "System proxy",
    value: local.systemProxy || "None configured",
    detail: proxyConfigured
      ? "SOCKS behavior, encryption, and provider logging cannot be verified by Ingall. Apps that ignore system proxies or use UDP/QUIC may bypass this proxy."
      : "No HTTP, SOCKS, or PAC proxy is enabled in system network settings.",
    status: proxyConfigured ? "info" : "ok",
  });

  signals.push({
    id: "timezone",
    label: "Timezone alignment",
    value: online
      ? `${exitTz || "unknown"} (exit) vs ${systemTz || "unknown"} (system)`
      : `${systemTz || "unknown"} (system)`,
    detail: timezoneMismatch
      ? "Exit timezone differs from the system clock timezone. Websites can combine clock, language, and IP data to narrow down your real region."
      : online
        ? "Exit timezone and system timezone match, or only one value is available."
        : "Location is based on the system timezone only; no network timezone was available.",
    status: timezoneMismatch ? "warn" : online ? "ok" : "info",
  });

  signals.push({
    id: "dns",
    label: "DNS resolvers",
    value: dnsServers.length ? dnsServers.join(", ") : "Not reported",
    detail: !dnsServers.length
      ? "Could not read configured DNS resolvers."
      : privateResolvers.length
        ? `Includes local-network resolver(s): ${privateResolvers.join(", ")}. Confirm your VPN intercepts DNS or queries may reveal domains and original ISP use.`
        : "Configured resolvers are public addresses. Confirm queries actually travel through the tunnel.",
    status: privateResolvers.length ? "warn" : "info",
  });

  signals.push({
    id: "ipv6",
    label: "IPv4 / IPv6 path",
    value: `${ifaceV4 ?? "no IPv4 route"} / ${ifaceV6 ?? "no IPv6 route"}`,
    detail: ipv6Mismatch
      ? "IPv4 and IPv6 use different tunnel paths. One address family may bypass the VPN."
      : !ifaceV6
        ? "No default IPv6 route was detected, reducing IPv6 bypass risk."
        : "IPv4 and IPv6 default routes follow the same tunnel type.",
    status: ipv6Mismatch ? "warn" : "ok",
  });

  let score = 18;
  if (online) {
    score = masked ? 38 : 10;
    if (masked) score += kind === "hosting" ? 14 : 28;
    if (tunnelRoute) score += 18;
    else if (vpnServices.length > 0) score += 9;
    else if (masked && proxyConfigured) score += 12;
    else if (masked) score += 2;
    if (kind === "tor") score += 6;
    score += timezoneMismatch ? -12 : 8;
    score += privateResolvers.length ? -6 : dnsServers.length ? 4 : 0;
    score += ipv6Mismatch ? -8 : 4;
  }
  score = Math.max(0, Math.min(100, Math.round(score)));

  const grade: PrivacyGrade =
    !online ? "exposed" : score >= 80 ? "strong" : score >= 55 ? "moderate" : score >= 35 ? "weak" : "exposed";
  const gradeLabel =
    grade === "strong"
      ? "Strong"
      : grade === "moderate"
        ? "Moderate"
        : grade === "weak"
          ? "Weak"
          : online
            ? "Exposed"
            : "Unverified";

  const warnings = signals
    .filter((s) => s.status === "warn" || s.status === "danger")
    .map((s) => `${s.label}: ${s.detail}`);

  return {
    score,
    grade,
    gradeLabel,
    kind,
    kindLabel,
    kindDetail,
    timezoneMismatch,
    signals,
    warnings,
  };
}
