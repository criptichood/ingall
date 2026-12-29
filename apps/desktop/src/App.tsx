import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActiveFlow,
  AppIdentity,
  installProtection,
  readProtectionLog,
  setSystemTimezone,
  BlockedEvent,
  callDaemon,
  DaemonSettings,
  DaemonStatus,
  DiagnosticsSnapshot,
  Direction,
  getLocalLocation,
  ListeningPort,
  LocalLocation,
  NativeFirewallStatus,
  PendingPrompt,
  PromptDecision,
  Rule,
  ThreatFinding,
  ThroughputSample,
  UsageHourly,
} from "./api";
import { BrandMark, Icon, Modal, clamp, rateCompact, useSmoothNumber } from "./ui";
import { NAV_ORDER, NavView, ToastTone, VIEW_TITLES } from "./types";
import { ApplicationsView } from "./views/ApplicationsView";
import { LiveTrafficView } from "./views/LiveTrafficView";
import { UsageView } from "./views/UsageView";
import { DestinationsView } from "./views/DestinationsView";
import { PortsView } from "./views/PortsView";
import { SweepView } from "./views/SweepView";
import { NewRuleInput, RulesView } from "./views/RulesView";
import { AlertsView } from "./views/AlertsView";
import { DocsView } from "./views/DocsView";
import { LogsView } from "./views/LogsView";
import { McpView } from "./views/McpView";
import { SettingsView } from "./views/SettingsView";

const NAV_ICONS: Record<NavView, string> = {
  dashboard: "grid",
  firewall: "shield",
  rules: "sliders",
  alerts: "bell",
  sweep: "radar",
  monitor: "activity",
  map: "globe",
  ports: "ports",
  docs: "book",
  logs: "terminal",
  mcp: "link",
  settings: "gear",
};

const VIEW_ORDER: NavView[] = [
  "dashboard",
  "firewall",
  "monitor",
  "map",
  "ports",
  "rules",
  "alerts",
  "settings",
];

interface ToastItem {
  id: number;
  message: string;
  tone: ToastTone;
}

interface ConfirmState {
  title: string;
  sub: React.ReactNode;
  confirmLabel: string;
  tone: "danger" | "ok" | "accent";
  onConfirm: () => void | Promise<void>;
}

interface CommandItem {
  group: "Go to" | "Actions";
  label: string;
  icon: string;
  hint?: string;
  run: () => void;
}

const TOAST_ICONS: Record<ToastTone, string> = {
  ok: "check",
  danger: "alert",
  warn: "alert",
  info: "info",
};

function readStored(key: string, fallback: string): string {
  try {
    return window.localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

/**
 * Header throughput readout. Each value has a fixed-width slot and animates
 * between daemon samples, so the pill never changes width or shifts its
 * neighbours as the rates change.
 */
function RateReadout({ bytesIn, bytesOut }: { bytesIn: number; bytesOut: number }) {
  const inVal = useSmoothNumber(bytesIn, 650);
  const outVal = useSmoothNumber(bytesOut, 650);
  return (
    <div
      className="rate-pill mono"
      aria-live="off"
      aria-label={`Download ${rateCompact(bytesIn)} per second, upload ${rateCompact(bytesOut)} per second`}
    >
      <span className="rate-down">↓ {rateCompact(inVal)}</span>
      <span className="rate-up">↑ {rateCompact(outVal)}</span>
    </div>
  );
}

export function App() {
  const [view, setView] = useState<NavView>("dashboard");
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [settings, setSettings] = useState<DaemonSettings | null>(null);
  const [apps, setApps] = useState<AppIdentity[]>([]);
  const [rules, setRules] = useState<Rule[]>([]);
  const [alerts, setAlerts] = useState<BlockedEvent[]>([]);
  const [ports, setPorts] = useState<ListeningPort[]>([]);
  const [usage, setUsage] = useState<UsageHourly[]>([]);
  const [usageHours, setUsageHours] = useState<number>(168);
  const [flows, setFlows] = useState<ActiveFlow[]>([]);
  const [throughput, setThroughput] = useState<ThroughputSample[]>([]);
  const [prompts, setPrompts] = useState<PendingPrompt[]>([]);
  const [findings, setFindings] = useState<ThreatFinding[]>([]);
  const [nativeFw, setNativeFw] = useState<NativeFirewallStatus | null>(null);
  const [diagnostics, setDiagnostics] = useState<DiagnosticsSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  const [localLocation, setLocalLocation] = useState<LocalLocation | null>(null);
  const [locationBusy, setLocationBusy] = useState(false);
  const [locationUpdatedAt, setLocationUpdatedAt] = useState<number | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [logsSource, setLogsSource] = useState<"daemon" | "mcp">("daemon");

  const [selectedAppId, setSelectedAppId] = useState<string | null>(null);
  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(null);
  const [alertSearch, setAlertSearch] = useState("");
  const [live, setLive] = useState(true);
  const [theme, setTheme] = useState<"dark" | "light">(() =>
    readStored("ingall.theme", "dark") === "light" ? "light" : "dark",
  );
  const [showRates, setShowRates] = useState(() => readStored("ingall.showRates", "1") !== "0");
  const [sweepBusy, setSweepBusy] = useState(false);
  const [protectBusy, setProtectBusy] = useState(false);
  const [logOpen, setLogOpen] = useState(false);
  const [logText, setLogText] = useState("");
  const [ruleDraftRequest, setRuleDraftRequest] = useState<{
    id: number;
    prefill: Partial<NewRuleInput>;
  } | null>(null);

  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastSeq = useRef(0);
  const [confirm, setConfirm] = useState<ConfirmState | null>(null);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [cmdIndex, setCmdIndex] = useState(0);
  const cmdInputRef = useRef<HTMLInputElement | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  /* ------------------------------------------------------------------ */
  /* Toasts                                                             */
  /* ------------------------------------------------------------------ */
  const notify = useCallback((message: string, tone: ToastTone = "info") => {
    const id = ++toastSeq.current;
    setToasts((prev) => [...prev, { id, message, tone }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3000);
  }, []);

  /* ------------------------------------------------------------------ */
  /* Daemon data                                                        */
  /* ------------------------------------------------------------------ */
  // Fast lane (1 s): live telemetry only: status, throughput history, active
  // flows and pending prompts. The charts scroll continuously between these
  // samples, so a 1 s feed is enough for a streaming look.
  const refreshFast = useCallback(async () => {
    try {
      const [st, th, fl, pr] = await Promise.all([
        callDaemon<DaemonStatus>({ type: "get_status" }),
        callDaemon<ThroughputSample[]>({ type: "get_throughput_history" }),
        callDaemon<ActiveFlow[]>({ type: "list_active_flows" }),
        callDaemon<PendingPrompt[]>({ type: "list_pending_prompts" }),
      ]);
      setStatus(st);
      setThroughput(th);
      setFlows(fl);
      setPrompts(pr);
      setError(null);
      setLastUpdated(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  // Slow lane (3 s): settings, apps, rules, alerts, ports, usage, native
  // firewall and diagnostics.
  const refreshSlow = useCallback(async () => {
    try {
      const [set, ap, rl, al, pt, us, nf, dg] = await Promise.all([
        callDaemon<DaemonSettings>({ type: "get_settings" }),
        callDaemon<AppIdentity[]>({ type: "list_apps" }),
        callDaemon<Rule[]>({ type: "list_rules" }),
        callDaemon<BlockedEvent[]>({ type: "list_alerts", limit: 100 }),
        callDaemon<ListeningPort[]>({ type: "list_ports" }),
        callDaemon<UsageHourly[]>({ type: "list_usage", hours: usageHours }),
        callDaemon<NativeFirewallStatus>({ type: "get_native_firewall" }),
        callDaemon<DiagnosticsSnapshot>({ type: "get_diagnostics" }),
      ]);
      setSettings(set);
      setApps(ap);
      setRules(rl);
      setAlerts(al);
      setPorts(pt);
      setUsage(us);
      setNativeFw(nf);
      setDiagnostics(dg);
      setError(null);
      setLastUpdated(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [usageHours]);

  const refresh = useCallback(async () => {
    await Promise.all([refreshFast(), refreshSlow()]);
  }, [refreshFast, refreshSlow]);

  // The threat sweep shells out to lsof / socketfilterfw, so it is fetched on
  // mount and after mutations that can change findings, never on the 2s poll.
  const refreshFindings = useCallback(async () => {
    try {
      const res = await callDaemon<ThreatFinding[]>({ type: "run_threat_sweep" });
      setFindings(res);
      return res;
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      return null;
    }
  }, []);

  const refreshLocalLocation = useCallback(
    async (announce = false) => {
      setLocationBusy(true);
      try {
        const loc = await getLocalLocation();
        setLocalLocation(loc);
        setLocationUpdatedAt(Date.now());
        if (announce) {
          if (!loc) {
            notify("Could not determine this device's location", "warn");
          } else if (loc.source === "network") {
            const place = [loc.city, loc.countryCode].filter(Boolean).join(", ");
            notify(`Location refreshed${place ? `: ${place}` : ""}${loc.egressIp ? ` (${loc.egressIp})` : ""}`, "ok");
          } else {
            notify("Network location unavailable; using system time zone", "warn");
          }
        }
        return loc;
      } catch (err) {
        if (announce) notify(err instanceof Error ? err.message : String(err), "danger");
        return null;
      } finally {
        setLocationBusy(false);
      }
    },
    [notify],
  );

  const alignSystemTimezone = useCallback(
    async (timezone: string) => {
      await setSystemTimezone(timezone);
      await refreshLocalLocation(false);
      notify(`System timezone aligned to ${timezone}`, "ok");
    },
    [refreshLocalLocation, notify],
  );

  const refreshAll = useCallback(async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await Promise.all([refresh(), refreshFindings(), refreshLocalLocation(false)]);
      notify("Refreshed data and network location", "ok");
    } finally {
      setRefreshing(false);
    }
  }, [refreshing, refresh, refreshFindings, refreshLocalLocation, notify]);

  useEffect(() => {
    void refresh();
    void refreshFindings();
    if (!live) return;
    const fast = window.setInterval(() => void refreshFast(), 1000);
    const slow = window.setInterval(() => void refreshSlow(), 3000);
    return () => {
      window.clearInterval(fast);
      window.clearInterval(slow);
    };
  }, [refresh, refreshFast, refreshSlow, refreshFindings, live]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem("ingall.theme", theme);
    } catch {
      /* storage unavailable */
    }
  }, [theme]);

  useEffect(() => {
    try {
      window.localStorage.setItem("ingall.showRates", showRates ? "1" : "0");
    } catch {
      /* storage unavailable */
    }
  }, [showRates]);

  useEffect(() => {
    if (prompts.length === 0) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [prompts.length]);

  useEffect(() => {
    void refreshLocalLocation(false);
  }, [refreshLocalLocation]);

  /* ------------------------------------------------------------------ */
  /* Daemon mutations (same IPC commands and payloads as before)       */
  /* ------------------------------------------------------------------ */
  const togglePanic = async (enabled: boolean) => {
    try {
      await callDaemon({ type: "set_panic", enabled });
      await refresh();
      void refreshFindings();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      notify(err instanceof Error ? err.message : String(err), "danger");
    }
  };

  const requestPanic = () => {
    if (!status) return;
    if (status.panic_mode) {
      setConfirm({
        title: "Restore normal firewall?",
        sub: "All configured rules and app permissions become active again.",
        confirmLabel: "Restore firewall",
        tone: "ok",
        onConfirm: async () => {
          await togglePanic(false);
          notify("Normal firewall restored", "ok");
        },
      });
    } else {
      setConfirm({
        title: "Block all traffic?",
        sub: `The panic killswitch blocks all incoming and outgoing traffic immediately. ${
          settings?.panic_allow_loopback ? "Loopback IPC stays exempt" : "Loopback is also blocked"
        } and ${
          settings?.panic_allow_dhcp_ndp ? "DHCP / NDP stay exempt" : "DHCP / NDP are blocked"
        }.`,
        confirmLabel: "Engage killswitch",
        tone: "danger",
        onConfirm: async () => {
          await togglePanic(true);
          notify("Panic killswitch engaged: all non-exempt traffic blocked", "danger");
        },
      });
    }
  };

  const toggleAppIsolation = async (app: AppIdentity) => {
    try {
      await callDaemon({
        type: "set_app_isolation",
        app_id: app.app_id,
        isolated: !app.isolated,
      });
      await refresh();
      void refreshFindings();
      notify(
        `${app.display_name} ${app.isolated ? "restored to network" : "isolated: all network access blocked"}`,
        app.isolated ? "ok" : "danger",
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const addGeoRule = async (country: string, direction: Direction) => {
    try {
      await callDaemon({
        type: "create_rule",
        name: `Geo-Block ${country} (${direction})`,
        priority: 30,
        scope: "country",
        action: "block",
        direction,
        match_criteria: { country },
      });
      await refresh();
      void refreshFindings();
      notify(`Blocked ${country} for ${direction} traffic`, "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      notify(msg, "danger");
    }
  };

  const lockPortLocalhost = async (port: ListeningPort) => {
    try {
      await callDaemon({
        type: "create_rule",
        name: `Localhost-Only :${port.port} (${port.process_name})`,
        priority: 15,
        scope: "listening_port",
        action: "block",
        direction: "inbound",
        match_criteria: { port: port.port, localhost_only: true },
      });
      await refresh();
      void refreshFindings();
      notify(`Port ${port.port} restricted to localhost`, "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      notify(msg, "danger");
    }
  };

  const toggleRule = async (rule: Rule) => {
    try {
      await callDaemon({
        type: "toggle_rule",
        rule_id: rule.id,
        enabled: !rule.enabled,
      });
      await refresh();
      void refreshFindings();
      notify(`Rule “${rule.name}” ${rule.enabled ? "disabled" : "enabled"}`, "ok");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const deleteRule = async (rule: Rule) => {
    try {
      await callDaemon({ type: "delete_rule", rule_id: rule.id });
      await refresh();
      void refreshFindings();
      notify(`Deleted rule “${rule.name}”`, "ok");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const createRule = async (input: NewRuleInput): Promise<Rule | null> => {
    const match_criteria: Record<string, unknown> = {};
    if (input.scope === "domain") match_criteria.domain = input.target.trim().toLowerCase();
    else if (input.scope === "ip") match_criteria.ip = input.target.trim();
    else if (input.scope === "cidr") match_criteria.cidr = input.target.trim();
    else if (input.scope === "country") match_criteria.country = input.target.trim().toUpperCase();
    else if (input.scope === "port") match_criteria.port = Number(input.target.trim());
    else if (input.scope === "listening_port") {
      match_criteria.port = Number(input.target.trim());
      match_criteria.localhost_only = true;
    } else if (input.scope === "app" || input.scope === "bundle") {
      match_criteria.app_id = input.target.trim();
    }
    if (input.protocol && input.protocol !== "any") match_criteria.protocol = input.protocol;
    try {
      const created = await callDaemon<Rule>({
        type: "create_rule",
        name: input.name.trim(),
        priority: input.priority,
        scope: input.scope,
        action: input.action,
        direction: input.direction,
        match_criteria,
      });
      await refresh();
      void refreshFindings();
      notify(`Created rule “${input.name.trim()}”`, "ok");
      return created;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      throw err;
    }
  };

  const clearAlerts = async () => {
    try {
      await callDaemon({ type: "clear_alerts" });
      await refresh();
      void refreshFindings();
      notify("Blocked alert history cleared", "ok");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const decidePrompt = async (promptId: string, decision: PromptDecision) => {
    try {
      await callDaemon({ type: "decide_prompt", prompt_id: promptId, decision });
      await refresh();
      void refreshFindings();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const saveSettings = async (next: DaemonSettings) => {
    try {
      await callDaemon({ type: "update_settings", settings: next });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      throw err;
    }
  };

  const runSweep = async () => {
    if (sweepBusy) return;
    setSweepBusy(true);
    try {
      const res = await refreshFindings();
      if (!res) return;
      notify(
        res.length
          ? `Sweep complete: ${res.length} finding${res.length === 1 ? "" : "s"}`
          : "Sweep complete: no findings",
        res.some((f) => ["critical", "high"].includes(f.severity.toLowerCase())) ? "warn" : "ok",
      );
    } finally {
      setSweepBusy(false);
    }
  };

  /* ------------------------------------------------------------------ */
  /* UI helpers                                                         */
  /* ------------------------------------------------------------------ */
  const toggleLive = () => {
    setLive((v) => {
      const next = !v;
      notify(next ? "Live updates resumed" : "Live updates paused", "info");
      return next;
    });
  };

  const toggleTheme = () => {
    setTheme((prev) => {
      const next = prev === "dark" ? "light" : "dark";
      notify(`Switched to ${next} appearance`, "info");
      return next;
    });
  };

  const openRule = (rule: Rule) => {
    setSelectedRuleId(rule.id);
    setView("rules");
  };

  const createRuleForHost = (host: string, appName: string) => {
    setRuleDraftRequest({
      id: Date.now(),
      prefill: {
        name: `Block ${host}`,
        scope: "domain",
        target: host,
        action: "block",
        direction: "outbound",
        priority: 20,
      },
    });
    notify(`Drafting a block rule for ${host} (${appName})`, "info");
    setView("rules");
  };

  const enableProtection = async () => {
    if (protectBusy) return;
    setProtectBusy(true);
    try {
      await installProtection();
      notify("Installer opened: approve the installation to enable enforcement", "info");
      // The Installer runs asynchronously; normal polling picks up the new
      // daemon (macos-pf) as soon as it starts and the banner disappears.
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setProtectBusy(false);
    }
  };

  const showProtectionLog = async () => {
    try {
      setLogText(await readProtectionLog());
    } catch (err) {
      setLogText(err instanceof Error ? err.message : String(err));
    }
    setLogOpen(true);
  };

  const protectionFailed = status?.capabilities.backend_name === "macos-pf-error";

  const openViewAlerts = (appName: string) => {
    setAlertSearch(appName);
    setView("alerts");
  };

  /* ------------------------------------------------------------------ */
  /* Command palette                                                    */
  /* ------------------------------------------------------------------ */
  const commandItems: CommandItem[] = useMemo(() => {
    const views: CommandItem[] = NAV_ORDER.map((v) => ({
      group: "Go to",
      label: VIEW_TITLES[v],
      icon: NAV_ICONS[v],
      hint: "View",
      run: () => {
        if (v === "logs") setLogsSource("daemon");
        setView(v);
      },
    }));
    const actions: CommandItem[] = [
      {
        group: "Actions",
        label: live ? "Pause live updates" : "Resume live updates",
        icon: live ? "pause" : "play",
        hint: "⌥P",
        run: toggleLive,
      },
      {
        group: "Actions",
        label: theme === "dark" ? "Switch to light appearance" : "Switch to dark appearance",
        icon: theme === "dark" ? "sun" : "moon",
        hint: "⌥T",
        run: toggleTheme,
      },
      {
        group: "Actions",
        label: status?.panic_mode ? "Restore normal firewall" : "Engage panic killswitch",
        icon: "lock",
        hint: "Confirm",
        run: requestPanic,
      },
      {
        group: "Actions",
        label: "Refresh data and location",
        icon: "refresh",
        hint: "All sources",
        run: () => void refreshAll(),
      },
      {
        group: "Actions",
        label: "Run threat sweep",
        icon: "radar",
        hint: "Sweep",
        run: () => {
          setView("sweep");
          void runSweep();
        },
      },
    ];
    return [...views, ...actions];
  }, [live, theme, status?.panic_mode, settings, refresh, refreshAll, sweepBusy]);

  const filteredCommands = useMemo(() => {
    const q = cmdQuery.trim().toLowerCase();
    return commandItems.filter(
      (it) => !q || it.label.toLowerCase().includes(q) || it.group.toLowerCase().includes(q),
    );
  }, [commandItems, cmdQuery]);

  const openCommandPalette = () => {
    setCmdOpen(true);
    setCmdQuery("");
    setCmdIndex(0);
    window.setTimeout(() => cmdInputRef.current?.focus(), 0);
  };

  const closeCommandPalette = () => {
    setCmdOpen(false);
    setCmdQuery("");
    setCmdIndex(0);
  };

  const runCommand = (idx: number) => {
    const item = filteredCommands[idx];
    if (!item) return;
    closeCommandPalette();
    item.run();
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing =
        target &&
        (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable);

      if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        if (cmdOpen) closeCommandPalette();
        else openCommandPalette();
        return;
      }
      if (e.key === "Escape" && cmdOpen) {
        closeCommandPalette();
        return;
      }
      if (e.altKey && (e.key === "p" || e.key === "P")) {
        e.preventDefault();
        toggleLive();
        return;
      }
      if (e.altKey && (e.key === "t" || e.key === "T")) {
        e.preventDefault();
        toggleTheme();
        return;
      }
      if ((e.metaKey || e.ctrlKey) && /^[1-9]$/.test(e.key)) {
        const next = VIEW_ORDER[Number(e.key) - 1];
        if (next) {
          e.preventDefault();
          setView(next);
        }
        return;
      }
      if (e.key === "/" && !cmdOpen && !typing) {
        const ids: Record<string, string> = {
          firewall: "fwSearch",
          monitor: "monSearch",
          map: "mapSearch",
          ports: "portsSearch",
          rules: "ruleSearch",
          alerts: "alertSearch",
        };
        const id = ids[view];
        if (id) {
          const node = document.getElementById(id) as HTMLInputElement | null;
          if (node) {
            e.preventDefault();
            node.focus();
            node.select?.();
          }
        }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [cmdOpen, view, live, theme, filteredCommands]);

  /* ------------------------------------------------------------------ */
  /* Derived values                                                     */
  /* ------------------------------------------------------------------ */
  const isolatedCount = apps.filter((a) => a.isolated).length;
  const exposedCount = ports.filter((p) => p.exposed).length;
  const latestSample = throughput[throughput.length - 1];
  const daemonState = !status
    ? "offline"
    : status.panic_mode
      ? "panic"
      : status.capabilities.live_packet_enforcement
        ? "active"
        : "observe";

  const firstPrompt = prompts[0] ?? null;
  const promptTotal = firstPrompt
    ? Math.max(1000, firstPrompt.expires_ts_ms - firstPrompt.created_ts_ms)
    : 1;
  const promptRemaining = firstPrompt
    ? Math.max(0, Math.ceil((firstPrompt.expires_ts_ms - nowMs) / 1000))
    : 0;
  const promptPct = clamp(((promptRemaining * 1000) / promptTotal) * 100, 0, 100);

  const navGroups: Array<{ label: string; items: NavView[] }> = [
    { label: "Overview", items: ["dashboard"] },
    { label: "Protect", items: ["firewall", "rules", "alerts", "sweep"] },
    { label: "Network", items: ["monitor", "map", "ports"] },
    { label: "System", items: ["logs", "mcp", "docs", "settings"] },
  ];

  const badgeFor = (v: NavView): { text: string; cls: string } | null => {
    if (v === "firewall" && isolatedCount) return { text: String(isolatedCount), cls: "nav-badge nav-badge-danger" };
    if (v === "rules" && rules.length) return { text: String(rules.length), cls: "nav-badge" };
    if (v === "alerts" && alerts.length) return { text: String(alerts.length), cls: "nav-badge" };
    if (v === "sweep" && findings.length) return { text: String(findings.length), cls: "nav-badge nav-badge-danger" };
    if (v === "ports" && exposedCount) return { text: String(exposedCount), cls: "nav-badge nav-badge-warn" };
    return null;
  };

  const confirmModal = confirm && (
    <Modal
      title={confirm.title}
      sub={confirm.sub}
      icon={confirm.tone === "danger" ? "alert" : confirm.tone === "ok" ? "check" : "info"}
      tone={confirm.tone === "accent" ? "accent" : confirm.tone}
      onClose={() => setConfirm(null)}
      footer={
        <>
          <button className="btn btn-secondary" onClick={() => setConfirm(null)}>
            Cancel
          </button>
          <button
            className={`btn ${
              confirm.tone === "danger" ? "btn-danger" : confirm.tone === "ok" ? "btn-ok" : "btn-primary"
            }`}
            onClick={() => {
              const fn = confirm.onConfirm;
              setConfirm(null);
              void fn();
            }}
          >
            {confirm.confirmLabel}
          </button>
        </>
      }
    />
  );

  return (
    <div className="stage">
      <div className="app-window" data-panic={status?.panic_mode ? "true" : "false"}>
        <div className="app-body">
          {/* ============================ SIDEBAR ============================ */}
          <aside className="sidebar" aria-label="Primary navigation">
            <div className="brand">
              <BrandMark className="brand-mark" />
              <div className="brand-copy">
                <div className="brand-name">Ingall</div>
                <div className="brand-sub">Application Firewall</div>
              </div>
            </div>

            <nav className="nav">
              {navGroups.map((group) => (
                <div className="nav-group" key={group.label}>
                  <div className="nav-group-label">{group.label}</div>
                  {group.items.map((v) => {
                    const badge = badgeFor(v);
                    return (
                      <button
                        key={v}
                        className={`nav-item ${view === v ? "is-active" : ""}`}
                        aria-current={view === v ? "page" : undefined}
                        title={VIEW_TITLES[v]}
                        onClick={() => {
                          if (v === "logs") setLogsSource("daemon");
                          setView(v);
                        }}
                      >
                        <Icon name={NAV_ICONS[v]} />
                        <span className="nav-label">{VIEW_TITLES[v]}</span>
                        {badge && <span className={badge.cls}>{badge.text}</span>}
                      </button>
                    );
                  })}
                </div>
              ))}
            </nav>

            <div className="sidebar-footer">
              <div className={`daemon-card ${daemonState === "offline" ? "is-offline" : ""}`}>
                <div className="daemon-head">
                  <span
                    className={`status-dot ${
                      daemonState === "offline" || daemonState === "panic"
                        ? "status-danger"
                        : daemonState === "active"
                          ? "status-ok"
                          : "status-warn"
                    }`}
                  />
                  <span className="daemon-title">
                    {daemonState === "offline"
                      ? "Daemon offline"
                      : daemonState === "panic"
                        ? "Panic mode active"
                        : daemonState === "active"
                          ? "Protection active"
                          : "Observe & bridge mode"}
                  </span>
                </div>
                <div className="daemon-sub">
                  {status
                    ? daemonState === "panic"
                      ? "All non-exempt traffic blocked"
                      : status.capabilities.live_packet_enforcement
                        ? `${status.capabilities.os} · ${status.capabilities.backend_name} · enforcing`
                        : `${status.capabilities.os} · ${status.capabilities.backend_name} · observe only`
                    : "ingalld not reachable"}
                </div>
                <div className="daemon-meta">
                  <span>Ingall {status?.version ?? "0.1.0"}</span>
                  <span>{status ? `ingalld · pid ${status.pid}` : "retrying…"}</span>
                </div>
              </div>
            </div>
          </aside>

          {/* ============================ WORKSPACE ============================ */}
          <div className="workspace">
            <div className="topbar">
              <div className="topbar-left">
                <h1 className="topbar-title">{VIEW_TITLES[view]}</h1>
              </div>
              <div className="topbar-right">
                <button
                  className="title-chip title-chip-cmd"
                  title="Open command palette (⌘K)"
                  onClick={openCommandPalette}
                >
                  <Icon name="search" className="icon-sm" />
                  <span>Jump to…</span>
                  <kbd>⌘K</kbd>
                </button>
                <button
                  className="icon-btn"
                  aria-label="Refresh data and network location"
                  title="Refresh all data and current IP location"
                  disabled={refreshing}
                  onClick={() => void refreshAll()}
                >
                  <Icon name="refresh" className={`icon-sm ${refreshing ? "spin" : ""}`} />
                </button>
                <button
                  className={`icon-btn ${!live ? "is-paused" : ""}`}
                  aria-label={live ? "Pause live updates" : "Resume live updates"}
                  aria-pressed={!live}
                  title={live ? "Pause live updates (⌥P)" : "Resume live updates (⌥P)"}
                  onClick={toggleLive}
                >
                  <Icon name={live ? "pause" : "play"} className="icon-sm" />
                </button>
                <button
                  className="icon-btn"
                  aria-label={theme === "dark" ? "Switch to light appearance" : "Switch to dark appearance"}
                  title="Toggle appearance"
                  onClick={toggleTheme}
                >
                  <Icon name={theme === "dark" ? "moon" : "sun"} className="icon-sm" />
                </button>
                {showRates && (
                  <RateReadout
                    bytesIn={latestSample?.bytes_in_per_sec ?? 0}
                    bytesOut={latestSample?.bytes_out_per_sec ?? 0}
                  />
                )}
                <button
                  className={`btn btn-panic ${status?.panic_mode ? "is-active" : ""}`}
                  disabled={!status}
                  onClick={requestPanic}
                >
                  <Icon name={status?.panic_mode ? "unlock" : "lock"} className="icon-sm" />
                  <span>{status?.panic_mode ? "Restore firewall" : "Panic killswitch"}</span>
                </button>
              </div>
            </div>

            {/* Inline ask prompt bar */}
            {firstPrompt && (
              <div className="prompt-bar" role="alertdialog" aria-label="Connection permission request">
                <span className="prompt-icon">
                  <Icon name="shield" />
                </span>
                <div className="prompt-copy">
                  <div className="prompt-title">
                    <strong>{firstPrompt.app_name}</strong> wants to connect to{" "}
                    <span className="mono">
                      {firstPrompt.flow.dest_host ?? firstPrompt.flow.dest_ip}:{firstPrompt.flow.dest_port}
                    </span>{" "}
                    <span className="muted">({firstPrompt.flow.protocol.toUpperCase()})</span>
                    {prompts.length > 1 && (
                      <span className="muted"> · 1 of {prompts.length}</span>
                    )}
                  </div>
                  <div className="prompt-sub">
                    <span>
                      Auto-blocks in <strong className="mono">{promptRemaining}s</strong>
                    </span>
                    <span>·</span>
                    <span>Allowed once applies only to this connection</span>
                  </div>
                  <div className="prompt-progress">
                    <div className="prompt-progress-fill" style={{ width: `${promptPct}%` }} />
                  </div>
                </div>
                <div className="prompt-actions">
                  <button
                    className="btn btn-sm btn-secondary"
                    onClick={() => void decidePrompt(firstPrompt.prompt_id, "allow_once")}
                  >
                    Allow once
                  </button>
                  <button
                    className="btn btn-sm btn-primary"
                    onClick={() => void decidePrompt(firstPrompt.prompt_id, "always_allow")}
                  >
                    Always allow
                  </button>
                  <button
                    className="btn btn-sm btn-danger-soft"
                    onClick={() => void decidePrompt(firstPrompt.prompt_id, "always_block")}
                  >
                    Block
                  </button>
                </div>
              </div>
            )}

            {status?.panic_mode && (
              <div className="prompt-bar panic-bar" role="status">
                <span className="prompt-icon">
                  <Icon name="lock" />
                </span>
                <div className="prompt-copy">
                  <div className="prompt-title">
                    <strong>Panic killswitch is on</strong>: all non-exempt incoming and outgoing traffic is blocked.
                  </div>
                  <div className="prompt-sub">
                    {settings?.panic_allow_loopback ? "Loopback IPC exempt" : "Loopback also blocked"} ·{" "}
                    {settings?.panic_allow_dhcp_ndp ? "DHCP / NDP exempt" : "DHCP / NDP blocked"}
                  </div>
                </div>
                <div className="prompt-actions">
                  <button className="btn btn-sm btn-danger" onClick={requestPanic}>
                    Restore normal firewall
                  </button>
                </div>
              </div>
            )}

            {status && !status.capabilities.live_packet_enforcement && (
              <div className="prompt-bar setup-bar" role="status">
                <span className="prompt-icon">
                  <Icon name="shield" />
                </span>
                <div className="prompt-copy">
                  <div className="prompt-title">
                    {protectionFailed ? (
                      <>
                        <strong>Protection failed to apply</strong>: the privileged daemon is running, but its PF
                        ruleset was rejected.
                      </>
                    ) : (
                      <>
                        <strong>Observe-only mode</strong>: blocks are recorded but not enforced until background
                        protection is installed.
                      </>
                    )}
                  </div>
                  <div className="prompt-sub">
                    {protectionFailed
                      ? "Open the log for the exact error, then re-run the protection installer to repair it."
                      : status.capabilities.os === "macos"
                        ? "Opens the macOS Installer for the bundled protection package (root daemon + boot LaunchDaemon + PF packet filter). Approve it there with your administrator password."
                        : `Installing the privileged background service is not implemented for ${status.capabilities.os} yet: see docs/CROSS_PLATFORM.md.`}
                  </div>
                </div>
                <div className="prompt-actions">
                  <button
                    className="btn btn-sm btn-ghost"
                    onClick={() => void showProtectionLog()}
                  >
                    View log
                  </button>
                  {status.capabilities.os === "macos" && (
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={protectBusy}
                      onClick={() => void enableProtection()}
                    >
                      {protectBusy ? "Opening…" : protectionFailed ? "Re-run protection installer…" : "Enable protection…"}
                    </button>
                  )}
                </div>
              </div>
            )}

            {error && (
              <div className="prompt-bar error-bar" role="alert">
                <span className="prompt-icon">
                  <Icon name="alert" />
                </span>
                <div className="prompt-copy">
                  <div className="prompt-title">
                    <strong>Can&apos;t reach ingalld</strong>: {error}
                  </div>
                  <div className="prompt-sub">
                    {lastUpdated
                      ? `Last successful update ${new Date(lastUpdated).toLocaleTimeString()}. Ingall keeps trying.`
                      : "Make sure the ingalld daemon is running and the socket is reachable."}
                  </div>
                </div>
                <div className="prompt-actions">
                  <button className="btn btn-sm btn-ghost" onClick={() => void showProtectionLog()}>
                    View log
                  </button>
                  {typeof navigator !== "undefined" && /Mac/i.test(navigator.userAgent) && (
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={protectBusy}
                      onClick={() => void enableProtection()}
                    >
                      {protectBusy ? "Opening…" : "Install / repair protection…"}
                    </button>
                  )}
                  <button className="btn btn-sm btn-secondary" onClick={() => void refresh()}>
                    Retry
                  </button>
                </div>
              </div>
            )}

            <main className="view-stage">
              {view === "dashboard" && (
                <UsageView
                  usage={usage}
                  hours={usageHours}
                  onChangeHours={setUsageHours}
                  flows={flows}
                  apps={apps}
                  viewKey="dashboard"
                  onNotify={notify}
                />
              )}
              {view === "firewall" && (
                <ApplicationsView
                  apps={apps}
                  alerts={alerts}
                  selectedAppId={selectedAppId}
                  onSelectApp={setSelectedAppId}
                  onToggleIsolation={toggleAppIsolation}
                  onViewAlerts={openViewAlerts}
                />
              )}
              {view === "monitor" && (
                <LiveTrafficView flows={flows} throughput={throughput} apps={apps} live={live} />
              )}
              {view === "map" && (
                <DestinationsView
                  flows={flows}
                  alerts={alerts}
                  rules={rules}
                  apps={apps}
                  local={localLocation}
                  onRefreshLocation={async () => {
                    await refreshLocalLocation(true);
                  }}
                  onSetTimezone={alignSystemTimezone}
                  locationBusy={locationBusy}
                  locationUpdatedAt={locationUpdatedAt}
                  onAddGeoRule={addGeoRule}
                  onToggleRule={toggleRule}
                />
              )}
              {view === "ports" && <PortsView ports={ports} rules={rules} onLockPort={lockPortLocalhost} />}
              {view === "sweep" && (
                <SweepView
                  findings={findings}
                  busy={sweepBusy}
                  onRunSweep={runSweep}
                  blockedCount={status?.blocked_events_count ?? 0}
                  onClearAlerts={clearAlerts}
                  onRestrictPort={(port) => {
                    const target = ports.find((p) => p.port === port);
                    return target ? lockPortLocalhost(target) : Promise.resolve();
                  }}
                />
              )}
              {view === "rules" && (
                <RulesView
                  rules={rules}
                  apps={apps}
                  alerts={alerts}
                  selectedRuleId={selectedRuleId}
                  onSelectRule={setSelectedRuleId}
                  onToggleRule={toggleRule}
                  onDeleteRule={deleteRule}
                  onCreateRule={createRule}
                  draftRequest={ruleDraftRequest}
                  onDraftHandled={() => setRuleDraftRequest(null)}
                  backendName={status?.capabilities.backend_name}
                />
              )}
              {view === "alerts" && (
                <AlertsView
                  alerts={alerts}
                  rules={rules}
                  search={alertSearch}
                  onSearchChange={setAlertSearch}
                  onOpenRule={openRule}
                  onCreateRuleForHost={createRuleForHost}
                  onClearAlerts={clearAlerts}
                  onNotify={notify}
                />
              )}
              {view === "docs" && <DocsView status={status} />}
              {view === "logs" && (
                <LogsView
                  status={status}
                  diagnostics={diagnostics}
                  initialSource={logsSource}
                  onRefresh={refresh}
                  onNotify={notify}
                />
              )}
              {view === "mcp" && (
                <McpView
                  onNotify={notify}
                  onOpenLogs={() => {
                    setLogsSource("mcp");
                    setView("logs");
                  }}
                />
              )}
              {view === "settings" && (
                <SettingsView
                  status={status}
                  settings={settings}
                  nativeFw={nativeFw}
                  diagnostics={diagnostics}
                  theme={theme}
                  showRates={showRates}
                  onThemeChange={setTheme}
                  onShowRatesChange={setShowRates}
                  onSaveSettings={saveSettings}
                  onClearAlerts={clearAlerts}
                  onRefresh={refresh}
                  onNotify={notify}
                  onInstallProtection={status?.capabilities.os === "macos" ? enableProtection : undefined}
                  onOpenLogs={() => {
                    setLogsSource("daemon");
                    setView("logs");
                  }}
                />
              )}
            </main>
          </div>
        </div>
      </div>

      {/* ============================ TOASTS ============================ */}
      <div id="toastHost" className="toast-host" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast is-${t.tone}`} role="status">
            <Icon name={TOAST_ICONS[t.tone]} className="icon-sm" />
            <span>{t.message}</span>
          </div>
        ))}
      </div>

      {/* ============================ COMMAND PALETTE ============================ */}
      {cmdOpen && (
        <div className="cmd-overlay" role="dialog" aria-modal="true" aria-label="Command palette">
          <div className="cmd-panel">
            <div className="cmd-input-row">
              <Icon name="search" />
              <input
                ref={cmdInputRef}
                type="text"
                placeholder="Jump to a view or run an action…"
                autoComplete="off"
                spellCheck={false}
                value={cmdQuery}
                onChange={(e) => {
                  setCmdQuery(e.target.value);
                  setCmdIndex(0);
                }}
                onKeyDown={(e) => {
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    setCmdIndex((i) => Math.min(Math.max(0, filteredCommands.length - 1), i + 1));
                  } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    setCmdIndex((i) => Math.max(0, i - 1));
                  } else if (e.key === "Enter") {
                    e.preventDefault();
                    runCommand(cmdIndex);
                  }
                }}
              />
              <kbd>esc</kbd>
            </div>
            <div className="cmd-results">
              {filteredCommands.length === 0 && (
                <div className="cmd-empty">No matches for “{cmdQuery}”</div>
              )}
              {filteredCommands.map((it, idx) => {
                const firstOfGroup =
                  filteredCommands.findIndex((x) => x.group === it.group) === idx;
                return (
                  <React.Fragment key={`${it.group}-${it.label}`}>
                    {firstOfGroup && <div className="cmd-group-label">{it.group}</div>}
                    <button
                      className={`cmd-item ${idx === cmdIndex ? "is-active" : ""}`}
                      onMouseEnter={() => setCmdIndex(idx)}
                      onClick={() => runCommand(idx)}
                    >
                      <Icon name={it.icon} className="icon-sm" />
                      <span className="cmd-item-copy">{it.label}</span>
                      <span className="cmd-item-hint">{it.hint}</span>
                    </button>
                  </React.Fragment>
                );
              })}
            </div>
            <div className="cmd-foot">
              <span>
                <kbd>↑</kbd>
                <kbd>↓</kbd> navigate
              </span>
              <span>
                <kbd>↵</kbd> run
              </span>
            </div>
          </div>
        </div>
      )}

      {logOpen && (
        <Modal
          title="Protection log"
          sub="Last lines of /Library/Logs/Ingall/setup.log, ingalld.err.log and ingalld.out.log"
          icon="terminal"
          tone="accent"
          wide
          onClose={() => setLogOpen(false)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setLogOpen(false)}>
                Close
              </button>
              <button
                className="btn btn-primary"
                onClick={() => {
                  void navigator.clipboard?.writeText(logText);
                  notify("Protection log copied", "ok");
                }}
              >
                <Icon name="download" className="icon-sm" />
                <span>Copy log</span>
              </button>
            </>
          }
        >
          <pre className="log-pre">{logText}</pre>
        </Modal>
      )}

      {confirmModal}
    </div>
  );
}
