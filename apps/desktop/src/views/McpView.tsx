import { McpAccessCard } from "../components/McpAccess";
import { Icon } from "../ui";
import { ToastTone } from "../types";

const BUNDLED_TOOLS = [
  {
    name: "ingall_status",
    desc: "Daemon status and capabilities; optional diagnostics and recent logs.",
  },
  {
    name: "ingall_rules",
    desc: "List, create, toggle, or delete firewall rules through one operation flag.",
  },
  {
    name: "ingall_apps",
    desc: "List apps or isolate and restore an app by app_id.",
  },
  {
    name: "ingall_network",
    desc: "Flows, ports, alerts, threat sweep, egress posture, or a combined network scan.",
  },
];

export function McpView({
  onNotify,
  onOpenLogs,
}: {
  onNotify: (message: string, tone?: ToastTone) => void;
  onOpenLogs?: () => void;
}) {
  return (
    <section className="view is-active" data-view="mcp" aria-label="MCP access">
      <div className="view-scroll mcp-view">
        <div className="page-head page-head-compact">
          <div>
            <p className="page-sub" style={{ marginTop: 0 }}>
              Connect your own local MCP agents to read posture data, scan network activity, and manage rules.
              Create one named grant per agent; each has its own token, expiry, and suspend or remove controls.
              Expired grants keep their token and can be extended without reconfiguring the agent.
            </p>
          </div>
        </div>

        <div className="panel mcp-tools-panel">
          <div className="panel-head">
            <div>
              <div className="panel-title">Bundled tools</div>
              <div className="panel-sub">
                Four grouped tools reduce round trips: related actions are selected with an operation or view
                flag instead of separate endpoints.
              </div>
            </div>
          </div>
          <div className="mcp-tool-grid">
            {BUNDLED_TOOLS.map((tool) => (
              <div className="mcp-tool-card" key={tool.name}>
                <div className="mcp-tool-name">
                  <Icon name="link" className="icon-sm" />
                  <code>{tool.name}</code>
                </div>
                <div className="mcp-tool-desc">{tool.desc}</div>
              </div>
            ))}
          </div>
        </div>

        <McpAccessCard onNotify={onNotify} onOpenLogs={onOpenLogs} />
      </div>
    </section>
  );
}
