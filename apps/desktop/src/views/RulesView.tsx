import { useEffect, useMemo, useState } from "react";
import { AppIdentity, BlockedEvent, Direction, Protocol, Rule, RuleAction, RuleScope } from "../api";
import {
  Icon,
  Modal,
  actionBadge,
  actionLabel,
  directionLabel,
  formatRelative,
  ruleTarget,
  scopeBadgeClass,
  scopeLabel,
} from "../ui";

export interface NewRuleInput {
  name: string;
  scope: RuleScope;
  target: string;
  action: RuleAction;
  direction: Direction;
  priority: number;
  protocol: Protocol;
}

function explainRule(r: {
  scope: RuleScope;
  target: string;
  action: RuleAction;
  direction: Direction;
  priority: number;
  enabled?: boolean;
}): string {
  const dir =
    r.direction === "both" ? "inbound and outbound" : r.direction === "inbound" ? "inbound" : "outbound";
  const verb = r.action === "block" ? "Block" : r.action === "allow" ? "Allow" : "Ask the user about";
  return `${verb} ${dir} traffic matching ${scopeLabel(r.scope).toLowerCase()} “${r.target}” (priority ${r.priority}). ${
    r.enabled === false ? "This rule is disabled and has no effect." : "This rule is active."
  }`;
}

export function RulesView({
  rules,
  apps,
  alerts,
  selectedRuleId,
  onSelectRule,
  onToggleRule,
  onDeleteRule,
  onCreateRule,
  draftRequest,
  onDraftHandled,
  backendName,
}: {
  rules: Rule[];
  apps: AppIdentity[];
  alerts: BlockedEvent[];
  selectedRuleId: string | null;
  onSelectRule: (ruleId: string | null) => void;
  onToggleRule: (rule: Rule) => Promise<void>;
  onDeleteRule: (rule: Rule) => Promise<void>;
  onCreateRule: (input: NewRuleInput) => Promise<Rule | null>;
  draftRequest?: { id: number; prefill: Partial<NewRuleInput> } | null;
  onDraftHandled?: () => void;
  backendName?: string | null;
}) {
  const [tab, setTab] = useState<"all" | "app" | "domain" | "geo" | "port" | "global">("all");
  const [search, setSearch] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [modal, setModal] = useState<{ prefill?: Partial<NewRuleInput> & { appId?: string } } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Rule | null>(null);
  const [hintOpen, setHintOpen] = useState(false);

  useEffect(() => {
    if (draftRequest) {
      setModal({ prefill: draftRequest.prefill });
      onDraftHandled?.();
    }
  }, [draftRequest, onDraftHandled]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter((r) => {
      if (r.scope !== undefined) {
        if (tab === "app" && !["app", "bundle"].includes(r.scope)) return false;
        if (tab === "domain" && !["domain", "ip"].includes(r.scope)) return false;
        if (tab === "geo" && !["country", "cidr"].includes(r.scope)) return false;
        if (tab === "port" && !["port", "listening_port"].includes(r.scope)) return false;
        if (tab === "global" && r.scope !== "global") return false;
      }
      if (!q) return true;
      return [r.name, r.scope, r.action, r.direction, ruleTarget(r)].some((s) =>
        String(s).toLowerCase().includes(q),
      );
    });
  }, [rules, tab, search]);

  const selected = filtered.find((r) => r.id === selectedRuleId) ?? filtered[0] ?? null;

  const toggleRule = async (rule: Rule) => {
    if (busyId) return;
    setBusyId(rule.id);
    try {
      await onToggleRule(rule);
    } finally {
      setBusyId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    setBusyId(target.id);
    try {
      await onDeleteRule(target);
      if (selectedRuleId === target.id) onSelectRule(null);
    } finally {
      setBusyId(null);
    }
  };

  const openClone = (rule: Rule) => {
    const matchedApp =
      apps.find((a) => a.app_id === rule.match_criteria.app_id) ||
      apps.find((a) => a.bundle_id && a.bundle_id === rule.match_criteria.bundle_id);
    setModal({
      prefill: {
        name: `${rule.name} (copy)`,
        scope: rule.scope,
        target: ruleTarget(rule),
        appId: matchedApp?.app_id,
        action: rule.action,
        direction: rule.direction,
        priority: rule.priority,
        protocol: rule.match_criteria.protocol || "any",
      },
    });
  };

  const selectedAlerts = selected
    ? alerts.filter((a) => a.rule_id === selected.id).reduce((n, a) => n + a.dedup_count, 0)
    : 0;

  return (
    <section className="view is-active" data-view="rules" aria-label="Rules">
      <div className="split">
        <div className="main-panel">
          <div className="page-head page-head-compact">
            <div>
              <p className="page-sub" style={{ marginTop: 0 }}>
                Evaluated top to bottom: panic, isolation, inbound ports, geo rules, then custom rules. First match
                wins.
              </p>
            </div>
            <div className="page-actions">
              {backendName && (
                <button
                  type="button"
                  className="icon-btn hint-btn"
                  aria-label="What this backend enforces"
                  title="What this backend enforces"
                  onClick={() => setHintOpen(true)}
                >
                  <Icon name="info" className="icon-sm" />
                </button>
              )}
              <button className="btn btn-primary" onClick={() => setModal({})}>
                <Icon name="plus" className="icon-sm" />
                <span>New rule</span>
              </button>
            </div>
          </div>

          <div className="toolbar">
            <div className="seg tabs" role="tablist" aria-label="Filter rules">
              {(
                [
                  ["all", "All"],
                  ["app", "Apps"],
                  ["domain", "Domains & IPs"],
                  ["geo", "Geo & CIDR"],
                  ["port", "Ports"],
                  ["global", "Global"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  className={`seg-btn ${tab === key ? "is-active" : ""}`}
                  onClick={() => setTab(key)}
                >
                  {label}
                  {key === "all" && <span className="count">{rules.length}</span>}
                </button>
              ))}
            </div>
            <label className="search-box">
              <Icon name="search" className="icon-sm" />
              <input
                id="ruleSearch"
                type="search"
                placeholder="Search rules…"
                autoComplete="off"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
          </div>

          <div className="table-card">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Match</th>
                    <th>Action</th>
                    <th>Direction</th>
                    <th className="th-right">Enabled</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((r) => (
                    <tr
                      key={r.id}
                      className={`is-clickable ${r.id === selected?.id ? "is-selected" : ""} ${
                        r.enabled ? "" : "is-disabled-row"
                      }`}
                      onClick={() => onSelectRule(r.id)}
                    >
                      <td>
                        <div className="cell-title" style={{ maxWidth: 230 }} title={r.name}>
                          {r.name}
                        </div>
                        <div className="cell-sub">
                          <span
                            className={`badge ${scopeBadgeClass(r.scope)}`}
                            style={{ height: 17, fontSize: 9 }}
                          >
                            {scopeLabel(r.scope)}
                          </span>{" "}
                          <span className="muted">
                            P{r.priority} · {r.source}
                          </span>
                        </div>
                      </td>
                      <td>
                        <div className="cell-mono ellipsis" style={{ maxWidth: 180 }} title={ruleTarget(r)}>
                          {ruleTarget(r)}
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${actionBadge(r.action)}`}>{actionLabel(r.action)}</span>
                      </td>
                      <td className="cell-mono">
                        {r.direction === "inbound" ? "↓ " : r.direction === "outbound" ? "↑ " : "↕ "}
                        {directionLabel(r.direction)}
                      </td>
                      <td className="text-right" onClick={(e) => e.stopPropagation()}>
                        <label
                          className="switch switch-accent"
                          title={r.enabled ? "Disable rule" : "Enable rule"}
                        >
                          <input
                            type="checkbox"
                            checked={r.enabled}
                            disabled={busyId === r.id}
                            onChange={() => void toggleRule(r)}
                            aria-label={`${r.enabled ? "Disable" : "Enable"} rule ${r.name}`}
                          />
                          <span className="switch-track" />
                        </label>
                      </td>
                    </tr>
                  ))}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">
                          <strong>No rules match</strong>
                          Try a different filter or create a new rule.
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <aside className="inspector" aria-label="Rule inspector">
          {selected ? (
            <>
              <div className="inspector-head">
                <div className="inspector-head-main">
                  <div style={{ minWidth: 0 }}>
                    <div className="inspector-title">Rule inspector</div>
                    <div className="inspector-sub mono">{selected.id}</div>
                  </div>
                </div>
                <span className={`badge ${actionBadge(selected.action)}`}>
                  {actionLabel(selected.action)}
                </span>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Rule details</div>
                <div className="kv">
                  <div className="kv-row">
                    <span className="kv-key">Name</span>
                    <span className="kv-val">{selected.name}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Scope</span>
                    <span className="kv-val">{scopeLabel(selected.scope)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Match</span>
                    <span className="kv-val mono">{ruleTarget(selected)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Action</span>
                    <span className="kv-val">{actionLabel(selected.action)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Direction</span>
                    <span className="kv-val">{directionLabel(selected.direction)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Priority</span>
                    <span className="kv-val mono">{selected.priority}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Source</span>
                    <span className="kv-val">{selected.source}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Updated</span>
                    <span className="kv-val">{formatRelative(selected.updated_ts * 1000)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Matched</span>
                    <span className="kv-val mono">{selectedAlerts} blocked attempt{selectedAlerts === 1 ? "" : "s"}</span>
                  </div>
                </div>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Explain this rule</div>
                <div className="notice notice-info">
                  <Icon name="info" className="icon-sm" />
                  <div>{explainRule({ ...selected, target: ruleTarget(selected) })}</div>
                </div>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Status</div>
                <div
                  className="row-between"
                  style={{
                    padding: "8px 10px",
                    borderRadius: 10,
                    border: "1px solid var(--border)",
                    background: "var(--surface-2)",
                  }}
                >
                  <span style={{ fontSize: 12, fontWeight: 550 }}>
                    {selected.enabled ? "Rule is enabled" : "Rule is disabled"}
                  </span>
                  <label className="switch switch-accent">
                    <input
                      type="checkbox"
                      checked={selected.enabled}
                      disabled={busyId === selected.id}
                      onChange={() => void toggleRule(selected)}
                      aria-label="Rule enabled"
                    />
                    <span className="switch-track" />
                  </label>
                </div>
              </div>

              <div className="inspector-section">
                <div className="inspector-section-title">Actions</div>
                <div className="inspector-actions">
                  <button className="btn btn-secondary btn-block" onClick={() => openClone(selected)}>
                    <Icon name="plus" className="icon-sm" />
                    <span>Clone as new rule</span>
                  </button>
                  <button
                    className="btn btn-danger-soft btn-block"
                    disabled={busyId === selected.id}
                    onClick={() => setDeleteTarget(selected)}
                  >
                    <Icon name="trash" className="icon-sm" />
                    <span>Delete rule</span>
                  </button>
                </div>
                <div className="inspector-note">
                  Rule policy is applied transactionally: validate → snapshot → apply → verify → journal. Deleting a
                  rule is recorded in the daemon journal.
                </div>
              </div>
            </>
          ) : (
            <div className="empty-state">
              <strong>No rule selected</strong>
              Pick a rule to inspect it, or create a new one.
            </div>
          )}
        </aside>
      </div>

      {modal && (
        <NewRuleModal
          apps={apps}
          prefill={modal.prefill}
          onClose={() => setModal(null)}
          onCreate={async (input) => {
            const created = await onCreateRule(input);
            setModal(null);
            setTab("all");
            setSearch("");
            if (created) onSelectRule(created.id);
            return created;
          }}
        />
      )}

      {hintOpen && (
        <Modal
          title="What this backend enforces"
          sub={
            backendName
              ? `Active backend: ${backendName}`
              : "Enforcement depends on the active backend"
          }
          icon="info"
          tone="accent"
          onClose={() => setHintOpen(false)}
          footer={
            <button className="btn btn-primary" onClick={() => setHintOpen(false)}>
              Got it
            </button>
          }
        >
          {backendName?.startsWith("macos-pf") || backendName?.startsWith("macos-ne") ? (
            <ul className="hint-list">
              <li>
                <strong>Kernel PF enforces Block rules</strong> for IP, CIDR, country, port with protocol,
                listening port, global and panic/default-block.
              </li>
              <li>
                <strong>App and bundle blocks</strong>, plus app isolation, are applied when the next connection
                is observed and then added to the destination-IP table.
              </li>
              <li>
                <strong>Domain rules</strong> are not enforced at the packet layer.
              </li>
              <li>
                <strong>Allow rules</strong> do not override the default-allow policy.
              </li>
            </ul>
          ) : (
            <ul className="hint-list">
              <li>
                <strong>Block rules</strong> for port with protocol, IP, CIDR, country, listening port and global
                are enforced by the active backend.
              </li>
              <li>
                <strong>App and bundle blocks</strong> are applied per observed process.
              </li>
            </ul>
          )}
        </Modal>
      )}

      {deleteTarget && (
        <Modal
          title={`Delete “${deleteTarget.name}”?`}
          sub="This removes the rule from active policy immediately. The deletion is recorded in the daemon journal."
          icon="alert"
          tone="danger"
          onClose={() => setDeleteTarget(null)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => setDeleteTarget(null)}>
                Cancel
              </button>
              <button className="btn btn-danger" onClick={() => void confirmDelete()}>
                Delete rule
              </button>
            </>
          }
        />
      )}
    </section>
  );
}

function NewRuleModal({
  apps,
  prefill,
  onClose,
  onCreate,
}: {
  apps: AppIdentity[];
  prefill?: Partial<NewRuleInput> & { appId?: string };
  onClose: () => void;
  onCreate: (input: NewRuleInput) => Promise<Rule | null>;
}) {
  const [name, setName] = useState(prefill?.name || "");
  const [scope, setScope] = useState<RuleScope>(prefill?.scope || "domain");
  const [target, setTarget] = useState(prefill?.target || "");
  const [appId, setAppId] = useState(prefill?.appId || apps[0]?.app_id || "");
  const [action, setAction] = useState<RuleAction>(prefill?.action || "block");
  const [direction, setDirection] = useState<Direction>(prefill?.direction || "outbound");
  const [protocol, setProtocol] = useState<Protocol>(prefill?.protocol || "any");
  const [priority, setPriority] = useState<number>(prefill?.priority || 50);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const scopes: RuleScope[] = ["domain", "ip", "cidr", "country", "port", "app", "listening_port", "global"];

  const effectiveTarget = scope === "app" ? appId : scope === "global" ? "*" : target;

  const placeholder =
    scope === "domain"
      ? "*.telemetry.example"
      : scope === "ip"
        ? "185.220.101.4"
        : scope === "cidr"
          ? "10.0.0.0/8"
          : scope === "country"
            ? "RU"
            : "8080";

  const submit = async () => {
    setError(null);
    if (!name.trim()) {
      setError("Give the rule a name.");
      return;
    }
    if (scope !== "global" && !effectiveTarget.trim()) {
      setError("Provide a match target.");
      return;
    }
    if ((scope === "port" || scope === "listening_port")) {
      const p = Number(effectiveTarget);
      if (!Number.isFinite(p) || p < 1 || p > 65535) {
        setError("Port must be a number between 1 and 65535.");
        return;
      }
    }
    if (scope === "app" && !appId) {
      setError("Choose an application.");
      return;
    }
    setBusy(true);
    try {
      await onCreate({
        name: name.trim(),
        scope,
        target: scope === "app" ? appId : scope === "global" ? "*" : effectiveTarget.trim(),
        action,
        direction,
        priority: Number(priority) || 50,
        protocol,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="New rule"
      sub="Rules are evaluated by stage first, then by priority. Lower priority numbers run first."
      icon="sliders"
      tone="accent"
      onClose={onClose}
      wide
      footer={
        <>
          <button className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            <Icon name="plus" className="icon-sm" />
            <span>{busy ? "Creating…" : "Create rule"}</span>
          </button>
        </>
      }
    >
      <div className="field">
        <label className="field-label" htmlFor="newRuleName">
          Rule name
        </label>
        <input
          className="input"
          id="newRuleName"
          placeholder="e.g. Block telemetry domain"
          autoComplete="off"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>

      <div className="field-row">
        <div className="field">
          <label className="field-label" htmlFor="newRuleScope">
            Scope
          </label>
          <select
            className="select"
            id="newRuleScope"
            value={scope}
            onChange={(e) => setScope(e.target.value as RuleScope)}
          >
            {scopes.map((s) => (
              <option key={s} value={s}>
                {scopeLabel(s)}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label className="field-label" htmlFor="newRuleAction">
            Action
          </label>
          <select
            className="select"
            id="newRuleAction"
            value={action}
            onChange={(e) => setAction(e.target.value as RuleAction)}
          >
            <option value="block">Block</option>
            <option value="allow">Allow</option>
            <option value="ask">Ask</option>
          </select>
        </div>
      </div>

      {scope === "app" ? (
        <div className="field">
          <label className="field-label" htmlFor="newRuleApp">
            Application
          </label>
          <select
            className="select"
            id="newRuleApp"
            value={appId}
            onChange={(e) => setAppId(e.target.value)}
          >
            {apps.length === 0 && <option value="">No applications known yet</option>}
            {apps.map((a) => (
              <option key={a.app_id} value={a.app_id}>
                {a.display_name} ({a.app_id})
              </option>
            ))}
          </select>
        </div>
      ) : scope === "global" ? (
        <div className="notice notice-info">
          <Icon name="info" className="icon-sm" />
          <div>A global rule matches every connection that reaches this stage.</div>
        </div>
      ) : (
        <div className="field">
          <label className="field-label" htmlFor="newRuleTarget">
            Target
          </label>
          <input
            className="input"
            id="newRuleTarget"
            placeholder={placeholder}
            autoComplete="off"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
          />
          <span className="field-hint">
            Countries use two-letter codes (RU, CN). Listening ports use the port number and are matched inbound
            with localhost-only semantics.
          </span>
        </div>
      )}

      <div className="field">
        <label className="field-label" htmlFor="newRuleProtocol">
          Protocol
        </label>
        <select
          className="select"
          id="newRuleProtocol"
          value={protocol}
          onChange={(e) => setProtocol(e.target.value as Protocol)}
        >
          <option value="any">Any (TCP + UDP)</option>
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
        </select>
        <span className="field-hint">
          Applies to port, IP and CIDR block rules. Port rules can target a single protocol, e.g. block TCP :443.
        </span>
      </div>

      <div className="field-row">
        <div className="field">
          <label className="field-label" htmlFor="newRuleDirection">
            Direction
          </label>
          <select
            className="select"
            id="newRuleDirection"
            value={direction}
            onChange={(e) => setDirection(e.target.value as Direction)}
          >
            <option value="outbound">Outbound</option>
            <option value="inbound">Inbound</option>
            <option value="both">Both</option>
          </select>
        </div>
        <div className="field">
          <label className="field-label" htmlFor="newRulePriority">
            Priority
          </label>
          <input
            className="input"
            id="newRulePriority"
            type="number"
            min={1}
            max={99}
            value={priority}
            onChange={(e) => setPriority(Number(e.target.value) || 50)}
          />
        </div>
      </div>

      <div className="notice notice-info">
        <Icon name="eye" className="icon-sm" />
        <div>
          <strong>{name.trim() || "Untitled rule"}</strong>
          <br />
          {explainRule({
            scope,
            target: scope === "app" ? apps.find((a) => a.app_id === appId)?.display_name || "…" : effectiveTarget || "…",
            action,
            direction,
            priority,
            enabled: true,
          })}
        </div>
      </div>

      {error && (
        <div className="notice notice-danger" role="alert">
          <Icon name="alert" className="icon-sm" />
          <div>{error}</div>
        </div>
      )}
    </Modal>
  );
}
