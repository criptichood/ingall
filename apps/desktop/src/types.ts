export type NavView =
  | "dashboard"
  | "firewall"
  | "monitor"
  | "map"
  | "ports"
  | "sweep"
  | "rules"
  | "alerts"
  | "docs"
  | "logs"
  | "mcp"
  | "settings";

export type ToastTone = "ok" | "danger" | "warn" | "info";
export type Notify = (message: string, tone?: ToastTone) => void;

export const VIEW_TITLES: Record<NavView, string> = {
  dashboard: "Dashboard",
  firewall: "Applications",
  monitor: "Live traffic",
  map: "Destinations",
  ports: "Open ports",
  sweep: "Threat sweep",
  rules: "Rules",
  alerts: "Blocked alerts",
  docs: "Documentation",
  logs: "Logs",
  mcp: "MCP access",
  settings: "Settings",
};

export const NAV_ORDER: NavView[] = [
  "dashboard",
  "firewall",
  "rules",
  "alerts",
  "sweep",
  "monitor",
  "map",
  "ports",
  "logs",
  "mcp",
  "docs",
  "settings",
];
