import { useState } from "react";
import { DaemonStatus } from "../api";
import { BrandMark, Icon } from "../ui";

const SECTIONS = [
  { id: "overview", icon: "book", label: "Overview" },
  { id: "enforcement", icon: "shield", label: "How enforcement works" },
  { id: "precedence", icon: "sliders", label: "Rule precedence" },
  { id: "privilege", icon: "lock", label: "Privilege & IPC" },
  { id: "privacy", icon: "eye", label: "Privacy & data" },
  { id: "shortcuts", icon: "terminal", label: "Keyboard shortcuts" },
] as const;

type SectionId = (typeof SECTIONS)[number]["id"];

export function DocsView({ status }: { status: DaemonStatus | null }) {
  const [section, setSection] = useState<SectionId>("overview");
  const version = status?.version || "0.1.0";

  return (
    <section className="view is-active" data-view="docs" aria-label="Documentation">
      <div className="docs-layout">
        <nav className="docs-nav" aria-label="Documentation sections">
          {SECTIONS.map((s) => (
            <button
              key={s.id}
              className={`doc-item ${section === s.id ? "is-active" : ""}`}
              onClick={() => setSection(s.id)}
            >
              <Icon name={s.icon} className="icon-sm" />
              <span>{s.label}</span>
            </button>
          ))}
        </nav>
        <div className="docs-content">
          <article className="docs-article">
            {section === "overview" && (
              <>
                <div className="docs-hero">
                  <BrandMark className="docs-hero-logo" />
                  <div>
                    <div className="docs-hero-title">Ingall Firewall</div>
                    <div className="docs-hero-sub">
                      Host application firewall · v{version} ·{" "}
                      {status ? `${status.capabilities.os} ${status.capabilities.backend_name}` : "daemon offline"}
                    </div>
                  </div>
                  <span className="badge badge-ok badge-dot">Protected</span>
                </div>
                <h2>Ingall at a glance</h2>
                <p className="docs-lead">
                  Ingall is a host application firewall: it decides, per application and per connection, whether
                  traffic is allowed, blocked, or needs your approval — and it explains every decision.
                </p>
                <h3>What you can do</h3>
                <ul>
                  <li>
                    <strong>Applications</strong> — allow or isolate any app; isolation covers helpers and child
                    processes.
                  </li>
                  <li>
                    <strong>Rules</strong> — block or allow apps, domains, IPs, CIDRs, countries, and listening ports
                    with explicit priority.
                  </li>
                  <li>
                    <strong>Live traffic</strong> — watch one stacked bandwidth waveform with app icons pinned to each
                    app&apos;s share of the active flow, plus flow metadata as it happens. No content is captured.
                  </li>
                  <li>
                    <strong>Data usage</strong> — break usage down by app, host, and traffic type, and zoom into any
                    period on the timeline.
                  </li>
                  <li>
                    <strong>Destinations</strong> — see where traffic goes on a map, and block or unblock a country in
                    one click.
                  </li>
                  <li>
                    <strong>Open ports</strong> — find services reachable from the LAN and restrict them to localhost.
                  </li>
                  <li>
                    <strong>Threat sweep</strong> — catch exposure, signature mismatches, beacons, and bypass patterns
                    deterministically.
                  </li>
                  <li>
                    <strong>Blocked alerts</strong> — understand every drop, and jump to the rule that caused it.
                  </li>
                </ul>
                <h3>What Ingall is not</h3>
                <ul>
                  <li>It is not a VPN, a proxy, or an antivirus scanner.</li>
                  <li>It does not inspect or store the contents of your traffic.</li>
                  <li>It cannot stop an attacker who already has administrator or kernel access.</li>
                </ul>
              </>
            )}

            {section === "enforcement" && (
              <>
                <h2>How enforcement works</h2>
                <p className="docs-lead">
                  Verdicts happen in the OS-native enforcement component. Rust owns the control plane: it compiles
                  policy, resolves identity, stores history, and exposes the API.
                </p>
                <div className="pipeline">
                  <div className="pipeline-step">
                    <span className="pipeline-num">1</span>
                    <div>
                      <strong>Panic killswitch</strong> — terminal block for non-exempt traffic. Loopback IPC and
                      DHCP/NDP can stay exempt.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">2</span>
                    <div>
                      <strong>App / bundle isolation</strong> — denies the app, its helpers, and child processes.
                      Explicit admin exceptions are shown in the UI.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">3</span>
                    <div>
                      <strong>Inbound listening-port rules</strong> — <code>localhost_only</code> or block inbound
                      connections for a port.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">4</span>
                    <div>
                      <strong>Geo / CIDR blocks</strong> — directional, applied to IPv4 and IPv6. GeoIP is
                      best-effort; IP rules are the primitive.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">5</span>
                    <div>
                      <strong>Ordered custom rules</strong> — sorted by priority, then ID. At equal priority, an
                      explicit block beats an allow. First match is terminal.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">6</span>
                    <div>
                      <strong>Default action</strong> — allow, block, or ask. Unanswered asks resolve to block after
                      the timeout.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">7</span>
                    <div>
                      <strong>Journal &amp; explanation</strong> — every change and decision is recorded so the UI can
                      explain why something was allowed or dropped.
                    </div>
                  </div>
                </div>
                <h3>Platform backends</h3>
                <ul>
                  <li>
                    <strong>macOS</strong> — <code>NEFilterDataProvider</code> System Extension plus the privileged{" "}
                    <code>ingalld</code> daemon.
                  </li>
                  <li>
                    <strong>Linux</strong> — eBPF (<code>aya</code>) cgroup / socket hooks with a root daemon.
                  </li>
                  <li>
                    <strong>Windows</strong> — user-mode WFP / Windows Firewall APIs (Stage A), WFP callout driver
                    (Stage B).
                  </li>
                </ul>
                <div className="notice notice-info">
                  <Icon name="info" className="icon-sm" />
                  <div>
                    <strong>One rule, everywhere:</strong> a backend that cannot do something returns an explicit
                    “unsupported” result. It never pretends to be another OS.
                  </div>
                </div>
              </>
            )}

            {section === "precedence" && (
              <>
                <h2>Rule precedence</h2>
                <p className="docs-lead">
                  When two rules could match the same connection, the earlier stage wins. Within the custom-rules
                  stage, the lower priority number wins; at the same priority, block beats allow.
                </p>
                <div className="pipeline">
                  <div className="pipeline-step">
                    <span className="pipeline-num">1</span>
                    <div>
                      <strong>Panic killswitch</strong> — blocks everything except documented exemptions.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">2</span>
                    <div>
                      <strong>App isolation</strong> — beats any allow rule for that app and its helpers.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">3</span>
                    <div>
                      <strong>Listening-port rules</strong> — e.g. <code>port 5173 → localhost only</code>.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">4</span>
                    <div>
                      <strong>Geo / CIDR</strong> — e.g. <code>RU outbound → block</code>.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">5</span>
                    <div>
                      <strong>Custom rules by priority</strong> — e.g. <code>*.telemetry.adobe.com → block</code> at
                      priority 20 runs before <code>Allow Spotify</code> at priority 40.
                    </div>
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-num">6</span>
                    <div>
                      <strong>Default policy</strong> — configured in Settings; unanswered asks resolve to block.
                    </div>
                  </div>
                </div>
                <h3>Worked example</h3>
                <p>
                  <code>Adobe Creative Cloud → telemetry.adobe.com:443</code> is dropped by stage 2 (app isolation),
                  even if a later domain rule or default policy would allow it. The Blocked alerts view shows the
                  exact rule that matched, and the rule snapshot is kept even if the rule is edited later.
                </p>
              </>
            )}

            {section === "privilege" && (
              <>
                <h2>Privilege &amp; IPC</h2>
                <p className="docs-lead">
                  The UI never runs with elevated privileges. The privileged daemon (<code>ingalld</code>) owns
                  enforcement and policy, and it keeps enforcing if the UI quits or crashes.
                </p>
                <ul>
                  <li>
                    <strong>UI → daemon</strong> uses OS-native IPC with peer verification: audit token /
                    code-signature checks on macOS, <code>SO_PEERCRED</code> + executable verification on Linux, and
                    named-pipe ACLs with client process checks on Windows.
                  </li>
                  <li>
                    <strong>No bearer-token files.</strong> Readable files are readable by every process the user runs,
                    so they are not the trust boundary.
                  </li>
                  <li>
                    <strong>UI crash ≠ firewall off.</strong> Policy keeps enforcing; the daemon only removes
                    enforcement after an explicit, authenticated action.
                  </li>
                  <li>
                    <strong>Native rules are never overwritten.</strong> Ingall tags and journals the rules it owns,
                    and leaves Docker, VPN, and other firewall rules alone.
                  </li>
                  <li>
                    <strong>Mutations are transactional.</strong> Validate → snapshot → apply → verify → journal, with
                    rollback on failure.
                  </li>
                </ul>
                <div className="notice notice-info">
                  <Icon name="lock" className="icon-sm" />
                  <div>
                    <strong>Process identity, not names.</strong> Rules match a stable identity (bundle ID, code
                    requirement, publisher) rather than a single binary hash, and PID reuse is handled with OS tokens.
                  </div>
                </div>
              </>
            )}

            {section === "privacy" && (
              <>
                <h2>Privacy &amp; data</h2>
                <p className="docs-lead">
                  Everything Ingall knows is stored locally in SQLite on this machine. Traffic history is metadata
                  only — app, destination, IP, port, protocol, byte counts, and timestamps.
                </p>
                <ul>
                  <li>
                    <strong>No payload capture.</strong> Ingall does not record packet contents, and it does not
                    inspect HTTPS bodies.
                  </li>
                  <li>
                    <strong>AI explanations are off by default.</strong> When supported, turning them on for one
                    finding sends only the finding metadata, never packet data.
                  </li>
                  <li>
                    <strong>Retention is yours.</strong> History is pruned by the retention setting; alerts can be
                    cleared in Blocked alerts or Settings.
                  </li>
                  <li>
                    <strong>Local only.</strong> No account, no telemetry upload, no remote fonts or CDNs in the app
                    shell.
                  </li>
                </ul>
                <h3>Known limits</h3>
                <ul>
                  <li>
                    A non-admin process can relay data through an <em>allowed</em> app or local proxy. Use default-deny
                    allowlisting and strict loopback policy for full prevention.
                  </li>
                  <li>
                    Domain / SNI / GeoIP blocking is best-effort. QUIC, ECH, DoH/DoT, CDNs, VPN tunnels, and
                    hardcoded IPs can evade it.
                  </li>
                  <li>
                    Blocking does not defeat root, kernel compromise, or someone who can unload signed system
                    components.
                  </li>
                </ul>
              </>
            )}

            {section === "shortcuts" && (
              <>
                <h2>Keyboard shortcuts</h2>
                <p className="docs-lead">Ingall is built to be usable from the keyboard.</p>
                <div className="shortcut-grid">
                  <div className="shortcut-row">
                    <span>Open command palette</span>
                    <kbd>⌘ K</kbd>
                  </div>
                  <div className="shortcut-row">
                    <span>Focus search on this view</span>
                    <kbd>/</kbd>
                  </div>
                  <div className="shortcut-row">
                    <span>Close modal or palette</span>
                    <kbd>Esc</kbd>
                  </div>
                  <div className="shortcut-row">
                    <span>Move through palette results</span>
                    <kbd>↑ ↓</kbd>
                  </div>
                  <div className="shortcut-row">
                    <span>Run selected palette item</span>
                    <kbd>↵</kbd>
                  </div>
                  <div className="shortcut-row">
                    <span>Pause / resume live updates</span>
                    <kbd>⌥ P</kbd>
                  </div>
                  <div className="shortcut-row">
                    <span>Toggle appearance</span>
                    <kbd>⌥ T</kbd>
                  </div>
                  <div className="shortcut-row">
                    <span>Go to a view (1–9)</span>
                    <kbd>⌘ 1–9</kbd>
                  </div>
                </div>
              </>
            )}
          </article>
        </div>
      </div>
    </section>
  );
}
