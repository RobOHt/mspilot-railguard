import { useMemo, useState } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Database,
  EyeOff,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  UserCheck,
  XCircle,
} from "lucide-react";
import {
  GATEWAY_SCENARIOS,
  inspectGatewayTraffic,
  validateGatewayHost,
} from "../core/dlp";
import { DEFAULT_MCP_CALLS, evaluateMcpCall } from "../core/mcpGovernor";
import type {
  DlpAction,
  DlpInspectionResult,
  DlpPolicyConfig,
  GatewayMessage,
  GatewayScenario,
  McpGovernanceDecision,
  McpToolCallRequest,
  RegionCode,
} from "../core/types";

const REGIONS: RegionCode[] = ["us", "ca", "uk", "au", "eu"];
const DLP_ACTIONS: DlpAction[] = ["off", "log", "replace", "block"];

const TENANT_OPTIONS = [
  "tenant-northwind-dental",
  "tenant-harbor-accounting",
  "tenant-contoso-msp",
  "tenant-apex-it",
  "tenant-medcare-clinic",
];

const QUICK_SNIPPETS: Array<{ label: string; target: "user" | "tool"; text: string }> = [
  { label: "+ CA SIN", target: "tool", text: " | CA SIN 524-819-307" },
  { label: "+ US SSN", target: "user", text: " Verify SSN 451-82-3910." },
  {
    label: "+ sk-ant- Key",
    target: "user",
    text: " ANTHROPIC_API_KEY=" + ["sk", "ant", "api03", "TEST9876543210abcdef1234567890"].join("-"),
  },
  { label: "+ mspilot_enr_", target: "user", text: " MSPILOT_ENROLLMENT_KEY=mspilot_enr_us_8b4c9e21f7a30562" },
  { label: "+ Visa (Luhn)", target: "tool", text: " | Card: 4532-0151-1283-0366" },
  { label: "+ OHIP & MRN", target: "tool", text: " | MRN-774920 | OHIP 4821-903-114-AB" },
];

function extractScenarioTexts(scenario: GatewayScenario): {
  userTurn1: string;
  userTurn2: string;
  toolResult: string;
  toolName: string;
} {
  const userMsgs = scenario.messages.filter((m) => m.role === "user");
  const toolMsg = scenario.messages.find((m) => m.role === "tool_result");
  return {
    userTurn1: userMsgs[0]?.content ?? "",
    userTurn2: userMsgs[1]?.content ?? "",
    toolResult: toolMsg?.content ?? "",
    toolName: toolMsg?.toolName ?? "halopsa.get_ticket_details",
  };
}

function detectStaticPlaceholderCollisions(result: DlpInspectionResult): string[] {
  const byPlaceholder = new Map<string, Set<string>>();
  for (const m of result.matches) {
    const set = byPlaceholder.get(m.placeholder) ?? new Set<string>();
    set.add(m.rawPreview);
    byPlaceholder.set(m.placeholder, set);
  }
  const collisions: string[] = [];
  for (const [placeholder, distinctValues] of byPlaceholder.entries()) {
    if (distinctValues.size > 1) {
      collisions.push(
        `${placeholder} collapsed ${distinctValues.size} distinct values into one identical token`
      );
    }
  }
  return collisions;
}

function mcpStatusBadge(status: McpGovernanceDecision["status"]): string {
  if (status === "ALLOWED") return "badge-emerald";
  if (status === "NEEDS_APPROVAL") return "badge-amber";
  return "badge-rose";
}

export function DlpMcpTab() {
  const initialScenario = GATEWAY_SCENARIOS[0];
  const initialTexts = extractScenarioTexts(initialScenario);

  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(
    initialScenario.id
  );
  const [policy, setPolicy] = useState<DlpPolicyConfig>(() => ({
    ...initialScenario.policy,
  }));
  const [device, setDevice] = useState<string>(initialScenario.device);
  const [app, setApp] = useState<GatewayScenario["app"]>(initialScenario.app);
  const [userTurn1, setUserTurn1] = useState<string>(initialTexts.userTurn1);
  const [userTurn2, setUserTurn2] = useState<string>(initialTexts.userTurn2);
  const [toolResultText, setToolResultText] = useState<string>(
    initialTexts.toolResult
  );
  const [toolName, setToolName] = useState<string>(initialTexts.toolName);

  // Governed MCP Connector Sandbox state
  const [selectedMcpCallId, setSelectedMcpCallId] = useState<string>(
    DEFAULT_MCP_CALLS[2].callId
  );
  const [mcpCall, setMcpCall] = useState<McpToolCallRequest>(() => ({
    ...DEFAULT_MCP_CALLS[2],
    args: { ...DEFAULT_MCP_CALLS[2].args },
    entraGroups: [...DEFAULT_MCP_CALLS[2].entraGroups],
  }));
  const [auditHistory, setAuditHistory] = useState<
    Array<McpGovernanceDecision["auditEntry"]>
  >(() => {
    const initialPolicy: DlpPolicyConfig = {
      tenantId: "tenant-northwind-dental",
      tenantName: "Northwind Dental Group",
      region: "ca",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://ca.hipaa-gateway.mspilot.io",
      action: "replace",
      conversationCapture: true,
    };
    return [evaluateMcpCall(DEFAULT_MCP_CALLS[2], initialPolicy, "railguard").auditEntry];
  });

  const selectedScenario = useMemo(
    () =>
      GATEWAY_SCENARIOS.find((s) => s.id === selectedScenarioId) ??
      GATEWAY_SCENARIOS[0],
    [selectedScenarioId]
  );

  // Assemble live message array from editable textareas
  const liveMessages = useMemo<GatewayMessage[]>(() => {
    const msgs: GatewayMessage[] = [];
    if (userTurn1.trim().length > 0) {
      msgs.push({
        id: "live-user-1",
        turn: 1,
        role: "user",
        content: userTurn1,
      });
    }
    if (toolResultText.trim().length > 0) {
      msgs.push({
        id: "live-tool-1",
        turn: 1,
        role: "tool_result",
        toolName,
        content: toolResultText,
      });
    }
    if (userTurn2.trim().length > 0) {
      msgs.push({
        id: "live-user-2",
        turn: 2,
        role: "user",
        content: userTurn2,
      });
    }
    return msgs;
  }, [userTurn1, toolResultText, toolName, userTurn2]);

  const routeValidation = useMemo(() => validateGatewayHost(policy), [policy]);

  const baselineResult = useMemo(
    () =>
      inspectGatewayTraffic(liveMessages, policy, "shipped_baseline", {
        device,
        app,
      }),
    [liveMessages, policy, device, app]
  );

  const railguardResult = useMemo(
    () =>
      inspectGatewayTraffic(liveMessages, policy, "railguard", {
        device,
        app,
      }),
    [liveMessages, policy, device, app]
  );

  const baselineCollisions = useMemo(
    () => detectStaticPlaceholderCollisions(baselineResult),
    [baselineResult]
  );

  const baselineSilentLogDowngrade =
    policy.action === "log" &&
    !policy.conversationCapture &&
    !policy.simulatePolicyOutage &&
    baselineResult.effectiveAction === "off";

  const baselineToolLeaks = useMemo(
    () => baselineResult.leakedToModel.filter((m) => m.role === "tool_result"),
    [baselineResult.leakedToModel]
  );

  // MCP Sandbox evaluation uses a compliant tenant policy matched to the current DLP policy bar
  // (preserving region, HIPAA/BAA, gatewayHost, action, conversationCapture, and outage toggle)
  const mcpPolicyForEval = useMemo<DlpPolicyConfig>(
    () => ({
      ...policy,
      tenantId: mcpCall.tenantId,
    }),
    [policy, mcpCall.tenantId]
  );

  const mcpBaselineDecision = useMemo(
    () => evaluateMcpCall(mcpCall, mcpPolicyForEval, "shipped_baseline"),
    [mcpCall, mcpPolicyForEval]
  );

  const mcpRailguardDecision = useMemo(
    () => evaluateMcpCall(mcpCall, mcpPolicyForEval, "railguard"),
    [mcpCall, mcpPolicyForEval]
  );

  function handleSelectScenario(scenario: GatewayScenario) {
    setSelectedScenarioId(scenario.id);
    setPolicy({ ...scenario.policy });
    setDevice(scenario.device);
    setApp(scenario.app);
    const texts = extractScenarioTexts(scenario);
    setUserTurn1(texts.userTurn1);
    setUserTurn2(texts.userTurn2);
    setToolResultText(texts.toolResult);
    setToolName(texts.toolName);
  }

  function handleRegionChange(region: RegionCode) {
    setPolicy((prev) => {
      const isHipaaHost = prev.gatewayHost.includes("hipaa-gateway");
      return {
        ...prev,
        region,
        gatewayHost: isHipaaHost
          ? `https://${region}.hipaa-gateway.mspilot.io`
          : `https://${region}.gateway.mspilot.io`,
      };
    });
  }

  function handleGatewayHostTypeChange(kind: "standard" | "hipaa") {
    setPolicy((prev) => ({
      ...prev,
      gatewayHost:
        kind === "hipaa"
          ? `https://${prev.region}.hipaa-gateway.mspilot.io`
          : `https://${prev.region}.gateway.mspilot.io`,
    }));
  }

  function handleInjectSnippet(target: "user" | "tool", snippet: string) {
    if (target === "user") {
      setUserTurn1((prev) => `${prev}${snippet}`);
    } else {
      setToolResultText((prev) =>
        prev.trim().length === 0
          ? `Ticket #48210 | Output${snippet}`
          : `${prev}${snippet}`
      );
    }
  }

  function appendAuditEntry(nextCall: McpToolCallRequest) {
    const nextDecision = evaluateMcpCall(
      nextCall,
      { ...policy, tenantId: nextCall.tenantId },
      "railguard"
    );
    setAuditHistory((prev) => [nextDecision.auditEntry, ...prev].slice(0, 8));
  }

  function handleSelectMcpPreset(preset: McpToolCallRequest) {
    const cloned: McpToolCallRequest = {
      ...preset,
      args: { ...preset.args },
      entraGroups: [...preset.entraGroups],
    };
    setSelectedMcpCallId(preset.callId);
    setMcpCall(cloned);
    appendAuditEntry(cloned);
  }

  function updateMcpCall(patch: Partial<McpToolCallRequest>) {
    const next: McpToolCallRequest = { ...mcpCall, ...patch };
    setMcpCall(next);
    appendAuditEntry(next);
  }

  const isHipaaHostSelected = policy.gatewayHost.includes("hipaa-gateway");

  return (
    <div className="stack-lg">
      {/* Section Header */}
      <div className="section-header">
        <div>
          <h2 className="section-title">
            Two-Way Gateway DLP &amp; Governed MCP Boundary
          </h2>
          <p className="section-subtitle">
            Compare MSPilot&apos;s shipped baseline DLP (user-message only, 5 entity types, static placeholders, silent Log→Off drift) side-by-side against RailGuard&apos;s bidirectional <code className="mono">user + tool_result</code> boundary, indexed session vault, and tenant-scoped MCP write approvals.
          </p>
        </div>
        <div className="pill-strip">
          <span className="badge badge-mono badge-neutral">{device}</span>
          <span className="badge badge-mono badge-coral">{app}</span>
        </div>
      </div>

      {/* 6 Scenario Picker Pills */}
      <div className="stack-sm">
        <div className="pill-strip" role="group" aria-label="Gateway DLP scenarios">
          {GATEWAY_SCENARIOS.map((sc) => {
            const active = sc.id === selectedScenarioId;
            return (
              <button
                key={sc.id}
                type="button"
                className={`scenario-pill ${active ? "active" : ""}`}
                onClick={() => handleSelectScenario(sc)}
              >
                <span>{sc.title}</span>
                <span className="scenario-pill-tag">{sc.badge}</span>
              </button>
            );
          })}
        </div>
        <div style={{ fontSize: "12.5px", color: "var(--text-secondary)", paddingLeft: "2px" }}>
          <strong style={{ color: "var(--text-primary)" }}>Scenario Brief:</strong>{" "}
          {selectedScenario.summary}
        </div>
      </div>

      {/* Live Policy Bar */}
      <div className="policy-bar">
        <div className="field" style={{ minWidth: "96px" }}>
          <label className="field-label" htmlFor="dlp-region">
            Region
          </label>
          <select
            id="dlp-region"
            className="select mono"
            value={policy.region}
            onChange={(e) => handleRegionChange(e.target.value as RegionCode)}
          >
            {REGIONS.map((r) => (
              <option key={r} value={r}>
                {r.toUpperCase()}
              </option>
            ))}
          </select>
        </div>

        <div className="field" style={{ minWidth: "240px", flex: "1 1 240px" }}>
          <label className="field-label" htmlFor="dlp-gateway-host">
            <span>Gateway Host</span>
            <span
              className="mono"
              style={{
                color: routeValidation.ok ? "var(--emerald)" : "var(--rose)",
                fontSize: "10px",
              }}
            >
              {routeValidation.ok ? "ROUTE OK" : "ROUTE VIOLATION"}
            </span>
          </label>
          <select
            id="dlp-gateway-host"
            className="select mono"
            value={isHipaaHostSelected ? "hipaa" : "standard"}
            onChange={(e) =>
              handleGatewayHostTypeChange(
                e.target.value as "standard" | "hipaa"
              )
            }
          >
            <option value="standard">
              https://{policy.region}.gateway.mspilot.io (Standard)
            </option>
            <option value="hipaa">
              https://{policy.region}.hipaa-gateway.mspilot.io (HIPAA Unproxied)
            </option>
          </select>
        </div>

        <div className="field" style={{ minWidth: "128px" }}>
          <label className="field-label" htmlFor="dlp-action">
            DLP Action
          </label>
          <select
            id="dlp-action"
            className="select mono"
            value={policy.action}
            onChange={(e) =>
              setPolicy((prev) => ({
                ...prev,
                action: e.target.value as DlpAction,
              }))
            }
          >
            {DLP_ACTIONS.map((act) => (
              <option key={act} value={act}>
                {act}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          className={`toggle-chip ${policy.hipaaEnabled ? "on-amber" : ""}`}
          onClick={() =>
            setPolicy((prev) => ({
              ...prev,
              hipaaEnabled: !prev.hipaaEnabled,
            }))
          }
        >
          <span className="switch-track">
            <span className="switch-thumb" />
          </span>
          <span>HIPAA Mode</span>
        </button>

        <button
          type="button"
          className={`toggle-chip ${policy.baaSigned ? "on-emerald" : ""}`}
          onClick={() =>
            setPolicy((prev) => ({ ...prev, baaSigned: !prev.baaSigned }))
          }
        >
          <span className="switch-track">
            <span className="switch-thumb" />
          </span>
          <span>BAA Signed</span>
        </button>

        <button
          type="button"
          className={`toggle-chip ${policy.conversationCapture ? "on" : ""}`}
          onClick={() =>
            setPolicy((prev) => ({
              ...prev,
              conversationCapture: !prev.conversationCapture,
            }))
          }
        >
          <span className="switch-track">
            <span className="switch-thumb" />
          </span>
          <span>Conversation Capture</span>
        </button>

        <button
          type="button"
          className={`btn btn-sm ${
            policy.simulatePolicyOutage ? "btn-rose-outline" : ""
          }`}
          onClick={() =>
            setPolicy((prev) => ({
              ...prev,
              simulatePolicyOutage: !prev.simulatePolicyOutage,
            }))
          }
        >
          <AlertOctagon size={14} />
          {policy.simulatePolicyOutage
            ? "Policy Outage Active (Fail-Closed)"
            : "Simulate Policy Outage"}
        </button>
      </div>

      {/* Live Route Validation Alert when non-compliant */}
      {!routeValidation.ok && (
        <div className="callout callout-rose">
          <ShieldAlert size={16} />
          <div style={{ flex: 1 }}>
            <strong>Gateway Routing Violation Detected:</strong>{" "}
            {routeValidation.error}{" "}
            <span className="mono" style={{ color: "#fff" }}>
              Expected: {routeValidation.expectedHost}
            </span>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-emerald"
            onClick={() =>
              setPolicy((prev) => ({
                ...prev,
                region:
                  prev.region === "eu"
                    ? prev.hipaaEnabled
                      ? "us"
                      : "uk"
                    : prev.hipaaEnabled && prev.region !== "us" && prev.region !== "ca"
                      ? "us"
                      : prev.region,
                baaSigned: prev.hipaaEnabled ? true : prev.baaSigned,
                gatewayHost: routeValidation.expectedHost,
              }))
            }
          >
            Auto-Fix Route
          </button>
        </div>
      )}

      {/* Editable Live Traffic Payloads */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <Sparkles size={15} color="var(--accent-coral)" />
              Live Gateway Payload Editor (Type Any PII / PHI / Secrets)
            </h3>
            <p className="card-subtitle">
              Edit either textarea or click a quick-inject chip — both DLP engines re-evaluate on every keystroke.
            </p>
          </div>
          <div className="pill-strip">
            {QUICK_SNIPPETS.map((s) => (
              <button
                key={s.label}
                type="button"
                className="btn btn-sm"
                onClick={() => handleInjectSnippet(s.target, s.text)}
                title={`Append to ${s.target === "user" ? "User Message" : "MCP tool_result"}`}
              >
                <Plus size={12} />
                {s.label}
              </button>
            ))}
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => handleSelectScenario(selectedScenario)}
            >
              <RefreshCw size={12} />
              Reset
            </button>
          </div>
        </div>

        <div className="card-body grid-2">
          <div className="stack-sm">
            <div className="field">
              <label className="field-label" htmlFor="user-msg-input">
                <span>User Message (Turn 1)</span>
                <span className="mono">role: user</span>
              </label>
              <textarea
                id="user-msg-input"
                className="textarea textarea-mono"
                value={userTurn1}
                onChange={(e) => setUserTurn1(e.target.value)}
                placeholder="Type any user prompt with SSN, email, IBAN, sk-ant- key, or mspilot_enr_ token..."
              />
            </div>

            {userTurn2.length > 0 && (
              <div className="field">
                <label className="field-label" htmlFor="user-msg-turn2">
                  <span>Follow-up User Message (Turn 2)</span>
                  <span className="mono">multi-turn vault test</span>
                </label>
                <textarea
                  id="user-msg-turn2"
                  className="textarea textarea-mono"
                  style={{ minHeight: "68px" }}
                  value={userTurn2}
                  onChange={(e) => setUserTurn2(e.target.value)}
                />
              </div>
            )}
          </div>

          <div className="field">
            <label className="field-label" htmlFor="tool-result-input">
              <span>MCP tool_result Payload (Inbound Connector Data)</span>
              <span className="mono" style={{ color: "var(--accent-coral)" }}>
                {toolName}
              </span>
            </label>
            <textarea
              id="tool-result-input"
              className="textarea textarea-mono"
              style={{ minHeight: userTurn2.length > 0 ? "196px" : "112px" }}
              value={toolResultText}
              onChange={(e) => setToolResultText(e.target.value)}
              placeholder='Paste any MCP tool_result JSON or ticket output (e.g. {"sin": "524-819-307", "mrn": "MRN-774920"})...'
            />
          </div>
        </div>
      </div>

      {/* Side-by-Side Diff Panel: Shipped Baseline vs RailGuard */}
      <div className="grid-2">
        {/* LEFT: Current Shipped MSPilot DLP (Baseline) */}
        <div className="card">
          <div className="card-header card-header-rose">
            <div>
              <h3 className="card-title">
                <ShieldAlert size={16} color="var(--rose)" />
                Current Shipped MSPilot DLP (Baseline)
              </h3>
              <p className="card-subtitle">
                User-message only · 5 legacy entity types · Static placeholders
              </p>
            </div>
            <div className="pill-strip">
              <span className="badge badge-mono badge-neutral">
                effective: {baselineResult.effectiveAction}
              </span>
              {baselineResult.leakedToModel.length > 0 ? (
                <span className="badge badge-rose tabular">
                  <XCircle size={11} />
                  {baselineResult.leakedToModel.length} Leaked to Model
                </span>
              ) : baselineResult.blocked ? (
                <span className="badge badge-amber">Blocked</span>
              ) : (
                <span className="badge badge-emerald">0 Leaked</span>
              )}
            </div>
          </div>

          <div className="card-body stack-md">
            {/* Silent Log -> Off Downgrade Warning */}
            {baselineSilentLogDowngrade && (
              <div className="callout callout-rose">
                <EyeOff size={16} />
                <div>
                  <strong>Silent Downgrade (Log → Off):</strong> With Conversation Capture OFF, shipped baseline silently degrades <code className="mono">log</code> to <code className="mono">off</code> with zero warning and zero Activity audit row!
                </div>
              </div>
            )}

            {/* Leaked tool_result & missed entity badges */}
            {baselineResult.leakedToModel.length > 0 && (
              <div className="stack-sm">
                <div className="stat-label" style={{ color: "var(--rose)" }}>
                  Entities Leaked to Upstream LLM ({baselineResult.leakedToModel.length})
                </div>
                <div className="entity-chip-list">
                  {baselineResult.leakedToModel.map((m, idx) => (
                    <span
                      key={`${m.messageId}-${m.start}-${idx}`}
                      className="badge badge-rose badge-mono"
                    >
                      {m.role === "tool_result" ? "LEAKED tool_result · " : "MISSED · "}
                      {m.type}: {m.rawPreview}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {/* Static placeholder collision alert */}
            {baselineCollisions.length > 0 && (
              <div className="callout callout-amber">
                <AlertTriangle size={15} />
                <div>
                  <strong>Static Placeholder Collision:</strong>{" "}
                  {baselineCollisions.join("; ")} — LLM can no longer distinguish sender vs. recipient across turns.
                </div>
              </div>
            )}

            {/* Outgoing payload trace */}
            {baselineResult.blocked ? (
              <div className="callout callout-amber">
                <Lock size={15} />
                <div>
                  <strong>Request Blocked:</strong> {baselineResult.blockReason}
                </div>
              </div>
            ) : (
              <div className="message-trace">
                {baselineResult.sanitizedMessages.map((msg) => {
                  const msgLeaks = baselineResult.leakedToModel.filter(
                    (m) => m.messageId === msg.id
                  );
                  return (
                    <div
                      key={msg.id}
                      className={`trace-bubble ${
                        msgLeaks.length > 0 ? "trace-bubble-leaked" : ""
                      }`}
                    >
                      <div className="trace-meta">
                        <span className="mono" style={{ color: "var(--text-secondary)" }}>
                          turn {msg.turn} · {msg.role}
                          {msg.toolName ? ` (${msg.toolName})` : ""}
                        </span>
                        {msgLeaks.length > 0 ? (
                          <span className="badge badge-rose">
                            {msgLeaks.length} leaked raw
                          </span>
                        ) : (
                          <span className="badge badge-neutral">scanned</span>
                        )}
                      </div>
                      <pre className="trace-content">{msg.content}</pre>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Baseline Capture Sink & Activity Row */}
            <div className="code-well">
              <div className="code-well-header">
                <span>Baseline Capture Sink &amp; Activity Row</span>
                <span
                  style={{
                    color:
                      baselineResult.leakedToCaptureSink.length > 0
                        ? "var(--rose)"
                        : "var(--text-muted)",
                  }}
                >
                  {policy.conversationCapture
                    ? `${baselineResult.leakedToCaptureSink.length} raw leaks persisted`
                    : "Capture OFF"}
                </span>
              </div>
              <pre>
                {baselineResult.activityRow
                  ? JSON.stringify(baselineResult.activityRow, null, 2)
                  : baselineToolLeaks.length > 0
                    ? "// NULL Activity Row — baseline is blind to MCP tool_result leaks"
                    : "// NULL Activity Row — no baseline detection recorded"}
              </pre>
            </div>
          </div>
        </div>

        {/* RIGHT: RailGuard Two-Way Boundary */}
        <div className="card">
          <div className="card-header card-header-emerald">
            <div>
              <h3 className="card-title">
                <ShieldCheck size={16} color="var(--emerald)" />
                RailGuard Two-Way Boundary
              </h3>
              <p className="card-subtitle">
                User + MCP tool_result · 8 entity classes · Indexed session vault · Capture-sink scrub
              </p>
            </div>
            <div className="pill-strip">
              <span className="badge badge-mono badge-emerald">
                effective: {railguardResult.effectiveAction}
              </span>
              {railguardResult.blocked ? (
                <span className="badge badge-emerald">
                  <Lock size={11} />
                  Blocked Safely
                </span>
              ) : railguardResult.leakedToModel.length === 0 ? (
                <span className="badge badge-emerald">
                  <CheckCircle2 size={11} />0 Leaked to Model
                </span>
              ) : (
                <span className="badge badge-amber">
                  {railguardResult.leakedToModel.length} Forwarded ({railguardResult.effectiveAction})
                </span>
              )}
            </div>
          </div>

          <div className="card-body stack-md">
            {/* RailGuard Policy Guard Warnings */}
            {railguardResult.warnings.map((warn) => (
              <div key={warn} className="callout callout-emerald">
                <ShieldCheck size={15} />
                <div>{warn}</div>
              </div>
            ))}

            {/* Governed Payload or Block Reason */}
            {railguardResult.blocked ? (
              <div className="callout callout-emerald">
                <Lock size={16} />
                <div>
                  <strong>Hard-Blocked at Boundary:</strong>{" "}
                  {railguardResult.blockReason}
                </div>
              </div>
            ) : (
              <div className="message-trace">
                {railguardResult.sanitizedMessages.map((msg) => (
                  <div key={msg.id} className="trace-bubble trace-bubble-governed">
                    <div className="trace-meta">
                      <span className="mono" style={{ color: "var(--emerald)" }}>
                        turn {msg.turn} · {msg.role}
                        {msg.toolName ? ` (${msg.toolName})` : ""}
                      </span>
                      <span className="badge badge-emerald">
                        {railguardResult.leakedToModel.filter(
                          (m) => m.messageId === msg.id
                        ).length === 0
                          ? "governed"
                          : "logged"}
                      </span>
                    </div>
                    <pre className="trace-content">{msg.content}</pre>
                  </div>
                ))}
              </div>
            )}

            {/* Indexed Session Vault */}
            {railguardResult.vaultEntries.length > 0 && (
              <div className="stack-sm">
                <div className="stat-label" style={{ color: "var(--emerald)" }}>
                  Deterministic Indexed Session Vault ({railguardResult.vaultEntries.length} tokens)
                </div>
                <div className="vault-grid">
                  {railguardResult.vaultEntries.map((entry) => (
                    <span key={entry.placeholder} className="vault-pill">
                      <KeyRound size={11} color="var(--emerald)" />
                      <span className="vp-key">{entry.placeholder}</span>
                      <span className="vp-val">→ {entry.maskedValue}</span>
                    </span>
                  ))}
                </div>
              </div>
            )}

            {/* Capture-Sink Safety Status */}
            <div className="callout callout-sky">
              <Database size={15} />
              <div>
                <strong>Capture-Sink Safety:</strong>{" "}
                {policy.conversationCapture
                  ? railguardResult.leakedToCaptureSink.length === 0
                    ? "Conversation Capture ON — all user, assistant & tool_result entities scrubbed to indexed tokens before storage (0 raw leaks)."
                    : `Conversation Capture ON while DLP=Off (${railguardResult.leakedToCaptureSink.length} unscrubbed entities).`
                  : "Zero Data Retention (Capture OFF) — 0 messages persisted to capture sink."}
              </div>
            </div>

            {/* Verbatim MSPilot Activity Row Table */}
            <div className="code-well">
              <div className="code-well-header">
                <span>Verbatim MSPilot Activity Row</span>
                <span className="badge badge-mono badge-emerald">
                  layer: {railguardResult.activityRow?.layer ?? "none"}
                </span>
              </div>
              {railguardResult.activityRow ? (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Device</th>
                        <th>App</th>
                        <th>Detected Types</th>
                        <th>Action</th>
                        <th>Layer</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td className="mono">{railguardResult.activityRow.device}</td>
                        <td>{railguardResult.activityRow.app}</td>
                        <td>
                          <div className="entity-chip-list">
                            {railguardResult.activityRow.types.map((t) => (
                              <span key={t} className="badge badge-coral">
                                {t}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td>
                          <span className="badge badge-emerald">
                            {railguardResult.activityRow.action}
                          </span>
                        </td>
                        <td className="mono" style={{ color: "var(--emerald)" }}>
                          {railguardResult.activityRow.layer}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              ) : (
                <pre>// DLP is set to Off — no Activity row emitted</pre>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* ==================== GOVERNED MCP CONNECTOR SANDBOX ==================== */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <Terminal size={16} color="var(--accent-coral)" />
              Governed MCP Connector Sandbox (Tenant Isolation · RBAC · Write Approval · Tool-Result Scrub)
            </h3>
            <p className="card-subtitle">
              Test MSPilot MCP tool calls (HaloPSA, Entra ID, RMM) against RailGuard&apos;s per-tool governance engine — mirrors the runnable local stdio MCP server (<code className="mono">npm run mcp</code>).
            </p>
          </div>
          <span
            className={`badge badge-mono ${mcpStatusBadge(
              mcpRailguardDecision.status
            )}`}
          >
            {mcpRailguardDecision.status}
          </span>
        </div>

        <div className="card-body stack-md">
          {/* Preset MCP Calls Strip */}
          <div className="pill-strip" role="group" aria-label="Sample MCP tool calls">
            {DEFAULT_MCP_CALLS.map((preset) => {
              const active = preset.callId === selectedMcpCallId;
              return (
                <button
                  key={preset.callId}
                  type="button"
                  className={`scenario-pill ${active ? "active" : ""}`}
                  onClick={() => handleSelectMcpPreset(preset)}
                >
                  <span className="mono">
                    {preset.connector}.{preset.tool}
                  </span>
                  <span className="scenario-pill-tag">
                    {preset.accessLevel} · {preset.affectedEntities} ent
                  </span>
                </button>
              );
            })}
          </div>

          {/* Interactive Governance Mutators */}
          <div className="policy-bar" style={{ background: "var(--bg-well)" }}>
            <div className="field" style={{ minWidth: "170px" }}>
              <label className="field-label" htmlFor="mcp-role">
                Actor Role (Entra RBAC)
              </label>
              <select
                id="mcp-role"
                className="select mono"
                value={mcpCall.actorRole}
                onChange={(e) =>
                  updateMcpCall({
                    actorRole: e.target.value as McpToolCallRequest["actorRole"],
                  })
                }
              >
                <option value="standard_user">standard_user</option>
                <option value="power_user">power_user</option>
                <option value="msp_admin">msp_admin</option>
                <option value="client_readonly">client_readonly</option>
              </select>
            </div>

            <div className="field" style={{ minWidth: "220px" }}>
              <label className="field-label" htmlFor="mcp-target-tenant">
                <span>Target Tenant</span>
                <span
                  className="mono"
                  style={{
                    color:
                      mcpCall.tenantId === mcpCall.targetTenantId
                        ? "var(--emerald)"
                        : "var(--rose)",
                    fontSize: "10px",
                  }}
                >
                  {mcpCall.tenantId === mcpCall.targetTenantId
                    ? "SAME TENANT"
                    : "CROSS-TENANT 403"}
                </span>
              </label>
              <select
                id="mcp-target-tenant"
                className="select mono"
                value={mcpCall.targetTenantId}
                onChange={(e) =>
                  updateMcpCall({ targetTenantId: e.target.value })
                }
              >
                {TENANT_OPTIONS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div className="field" style={{ minWidth: "155px" }}>
              <label className="field-label" htmlFor="mcp-affected">
                <span>Affected Entities</span>
                <span
                  className="mono tabular"
                  style={{
                    color:
                      mcpCall.affectedEntities > 10
                        ? "var(--rose)"
                        : "var(--text-primary)",
                  }}
                >
                  {mcpCall.affectedEntities} (cap 10)
                </span>
              </label>
              <input
                id="mcp-affected"
                type="number"
                min={1}
                max={100}
                className="input mono tabular"
                value={mcpCall.affectedEntities}
                onChange={(e) =>
                  updateMcpCall({
                    affectedEntities: Math.max(1, Number(e.target.value) || 1),
                  })
                }
              />
            </div>

            <div className="field">
              <span className="field-label">Caller Context</span>
              <div className="mono" style={{ fontSize: "12px", padding: "7px 0", color: "var(--text-secondary)" }}>
                {mcpCall.actorEmail} · {mcpCall.tenantId}
              </div>
            </div>

            <div style={{ marginLeft: "auto", display: "flex", gap: "8px", alignItems: "center" }}>
              {mcpCall.accessLevel !== "read" && (
                <button
                  type="button"
                  className={`btn ${
                    mcpRailguardDecision.status === "NEEDS_APPROVAL"
                      ? "btn-coral"
                      : mcpCall.approvedByHuman
                        ? "btn-emerald"
                        : ""
                  }`}
                  onClick={() =>
                    updateMcpCall({ approvedByHuman: !mcpCall.approvedByHuman })
                  }
                >
                  <UserCheck size={15} />
                  {mcpCall.approvedByHuman
                    ? "Human Approval Granted (Revoke)"
                    : "Approve Write (Human-in-the-Loop)"}
                </button>
              )}
            </div>
          </div>

          {/* Side-by-side MCP Baseline vs RailGuard Decision */}
          <div className="grid-2">
            <div className="code-well">
              <div className="code-well-header">
                <span>Shipped Baseline MCP Toggle</span>
                <span className="badge badge-rose badge-mono">
                  {mcpBaselineDecision.status} (UNRESTRICTED)
                </span>
              </div>
              <div style={{ padding: "12px 14px" }} className="stack-sm">
                <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>
                  {mcpBaselineDecision.reason}
                </div>
                {mcpBaselineDecision.dlpSummary &&
                  mcpBaselineDecision.dlpSummary.leakedIfBaseline > 0 && (
                    <div className="badge badge-rose" style={{ alignSelf: "flex-start" }}>
                      Leaks {mcpBaselineDecision.dlpSummary.leakedIfBaseline} raw sensitive entities in tool_result
                    </div>
                  )}
                {mcpBaselineDecision.toolResultScrubbed && (
                  <pre
                    style={{
                      padding: "10px",
                      background: "rgba(248, 113, 113, 0.06)",
                      border: "1px solid var(--rose-border)",
                      borderRadius: "6px",
                    }}
                  >
                    {mcpBaselineDecision.toolResultScrubbed}
                  </pre>
                )}
              </div>
            </div>

            <div className="code-well">
              <div className="code-well-header">
                <span>RailGuard Governed MCP Decision</span>
                <span
                  className={`badge badge-mono ${mcpStatusBadge(
                    mcpRailguardDecision.status
                  )}`}
                >
                  {mcpRailguardDecision.status}
                </span>
              </div>
              <div style={{ padding: "12px 14px" }} className="stack-sm">
                <div style={{ fontSize: "12.5px", color: "var(--text-primary)" }}>
                  {mcpRailguardDecision.reason}
                </div>

                {mcpRailguardDecision.dlpSummary && (
                  <div className="entity-chip-list">
                    <span className="badge badge-neutral badge-mono">
                      Detected: {mcpRailguardDecision.dlpSummary.toolResultDetections}
                    </span>
                    <span className="badge badge-emerald badge-mono">
                      Scrubbed/Blocked:{" "}
                      {mcpRailguardDecision.dlpSummary.blockedOrMaskedByRailguard}
                    </span>
                  </div>
                )}

                {mcpRailguardDecision.toolResultScrubbed ? (
                  <pre
                    style={{
                      padding: "10px",
                      background: "rgba(52, 211, 153, 0.06)",
                      border: "1px solid var(--emerald-border)",
                      borderRadius: "6px",
                    }}
                  >
                    {mcpRailguardDecision.toolResultScrubbed}
                  </pre>
                ) : (
                  <pre
                    style={{
                      padding: "10px",
                      background: "rgba(255, 255, 255, 0.02)",
                      border: "1px solid var(--border-hairline)",
                      borderRadius: "6px",
                      color: "var(--text-muted)",
                    }}
                  >
                    {mcpRailguardDecision.requiresApproval
                      ? "// Execution paused awaiting human-in-the-loop approval click above."
                      : "// Execution denied — tool_result never invoked or forwarded to model."}
                  </pre>
                )}
              </div>
            </div>
          </div>

          {/* Live JSONL Audit Stream */}
          <div className="code-well">
            <div className="code-well-header">
              <span>Live MCP Governance Audit Log (JSONL)</span>
              <span className="mono">{auditHistory.length} recent events</span>
            </div>
            <pre>
              {auditHistory.map((entry) => JSON.stringify(entry)).join("\n")}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
