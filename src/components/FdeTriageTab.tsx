import { useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  Hash,
  MessageSquare,
  RefreshCw,
  SlidersHorizontal,
  Terminal,
  Wrench,
} from "lucide-react";
import { diagnoseEndpoint, FDE_INCIDENT_TICKETS } from "../core/triage";
import type {
  EndpointDiagnosticInput,
  EndpointOs,
  RegionCode,
  RmmProvider,
} from "../core/types";

const OS_OPTIONS: Array<{ value: EndpointOs; label: string }> = [
  { value: "windows_x64", label: "Windows x64" },
  { value: "macos_arm64", label: "macOS Apple Silicon (arm64)" },
  { value: "macos_x64", label: "macOS Intel (x64)" },
  { value: "linux_x64", label: "Linux x64" },
];

const RMM_OPTIONS: Array<{ value: RmmProvider; label: string }> = [
  { value: "ninja", label: "NinjaOne" },
  { value: "connectwise_rmm", label: "ConnectWise RMM" },
  { value: "datto_rmm", label: "Datto RMM" },
  { value: "level_io", label: "Level.io" },
  { value: "immybot", label: "ImmyBot" },
  { value: "syncro", label: "Syncro" },
  { value: "n_sight", label: "N-sight" },
  { value: "none", label: "None / Manual" },
];

const COMMAND_OPTIONS: Array<{
  value: EndpointDiagnosticInput["command"];
  label: string;
}> = [
  { value: "enroll", label: "mspilot enroll" },
  { value: "pull", label: "mspilot pull" },
  { value: "apply", label: "mspilot apply" },
  { value: "status", label: "mspilot status" },
  { value: "proxy_intercept", label: "proxy_intercept" },
];

const REGION_OPTIONS: RegionCode[] = ["us", "ca", "uk", "au", "eu"];

function overlayBadgeClass(status: "managed" | "drifted" | "held" | "conflict"): string {
  switch (status) {
    case "managed":
      return "badge-emerald";
    case "held":
      return "badge-amber";
    case "drifted":
      return "badge-sky";
    case "conflict":
      return "badge-rose";
  }
}

export function FdeTriageTab() {
  const [selectedTicketId, setSelectedTicketId] = useState<string>(
    FDE_INCIDENT_TICKETS[0].id
  );
  const [input, setInput] = useState<EndpointDiagnosticInput>(() => ({
    ...FDE_INCIDENT_TICKETS[0].input,
  }));
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const selectedTicket = useMemo(
    () =>
      FDE_INCIDENT_TICKETS.find((t) => t.id === selectedTicketId) ??
      FDE_INCIDENT_TICKETS[0],
    [selectedTicketId]
  );

  // Compute baseline severity badge for every ticket in the queue
  const ticketSummaries = useMemo(() => {
    return FDE_INCIDENT_TICKETS.map((ticket) => ({
      ticket,
      diagnosis: diagnoseEndpoint(ticket.input),
    }));
  }, []);

  const diagnosis = useMemo(() => diagnoseEndpoint(input), [input]);

  function handleSelectTicket(ticketId: string) {
    const found = FDE_INCIDENT_TICKETS.find((t) => t.id === ticketId);
    if (!found) return;
    setSelectedTicketId(found.id);
    setInput({ ...found.input });
  }

  function updateField<K extends keyof EndpointDiagnosticInput>(
    key: K,
    value: EndpointDiagnosticInput[K]
  ) {
    setInput((prev) => ({ ...prev, [key]: value }));
  }

  function handleRegionChange(region: RegionCode) {
    setInput((prev) => {
      const isHipaaHost = prev.gatewayUrl.includes("hipaa-gateway");
      const nextUrl = isHipaaHost
        ? `https://${region}.hipaa-gateway.mspilot.io`
        : `https://${region}.gateway.mspilot.io`;
      return {
        ...prev,
        region,
        gatewayUrl: nextUrl,
      };
    });
  }

  function copyText(key: string, text: string) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      void navigator.clipboard.writeText(text).catch(() => undefined);
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((curr) => (curr === key ? null : curr));
    }, 1800);
  }

  const exitBannerClass =
    diagnosis.severity === "critical"
      ? "exit-banner exit-banner-critical"
      : diagnosis.severity === "warning"
        ? "exit-banner exit-banner-warning"
        : "exit-banner exit-banner-ok";

  const isExit4Wrapper0 =
    diagnosis.agentExitCode === 4 && diagnosis.rmmWrapperExitCode === 0;

  return (
    <div className="stack-lg">
      <div className="section-header">
        <div>
          <h2 className="section-title">
            FDE Endpoint &amp; Fleet Triage (Agent v0.12.44)
          </h2>
          <p className="section-subtitle">
            Reproduce real MSP deployment escalations from shared Slack/Teams channels, live-mutate endpoint conditions (WOW64, exit-4 RMM wrapper, <code className="mono">native_mode_hold</code>, PAC proxy conflicts, Event 1003 <code className="mono">.sandbox-bin</code>, macOS shared dir symlink), inspect exact overlay configs, and copy customer updates.
          </p>
        </div>
        <span className="badge badge-mono badge-coral">
          Agent Spec v0.12.44 · {FDE_INCIDENT_TICKETS.length} Queued Escalations
        </span>
      </div>

      <div className="grid-split-triage">
        {/* LEFT COLUMN: Shared Slack/Teams FDE Incident Queue */}
        <div className="stack-sm">
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "0 2px",
            }}
          >
            <span className="stat-label">Shared Slack / Teams Escalations</span>
            <span className="mono" style={{ fontSize: "11px", color: "var(--text-muted)" }}>
              Click to triage
            </span>
          </div>

          <div className="ticket-list">
            {ticketSummaries.map(({ ticket, diagnosis: ticketDiag }) => {
              const active = ticket.id === selectedTicketId;
              const sevClass =
                ticketDiag.severity === "critical"
                  ? "badge-rose"
                  : ticketDiag.severity === "warning"
                    ? "badge-amber"
                    : "badge-emerald";

              return (
                <button
                  key={ticket.id}
                  type="button"
                  className={`ticket-card ${active ? "active" : ""}`}
                  onClick={() => handleSelectTicket(ticket.id)}
                >
                  <div className="ticket-top">
                    <span className="ticket-channel">
                      <Hash
                        size={11}
                        style={{ display: "inline", verticalAlign: "-1px" }}
                      />
                      {ticket.channel.replace(/^#/, "")}
                    </span>
                    <span className={`badge badge-mono ${sevClass}`}>
                      exit {ticketDiag.agentExitCode}
                    </span>
                  </div>

                  <p className="ticket-quote">&ldquo;{ticket.vagueReport}&rdquo;</p>

                  <div className="ticket-meta">
                    <span>{ticket.reportedBy}</span>
                    <span className="mono">{ticket.input.hostname}</span>
                  </div>
                  <div className="entity-chip-list">
                    <span className="badge badge-mono badge-neutral" style={{ fontSize: "10px" }}>
                      {ticket.input.os}
                    </span>
                    <span className="badge badge-mono badge-neutral" style={{ fontSize: "10px" }}>
                      {ticket.input.rmmProvider}
                    </span>
                    <span className="badge badge-mono badge-neutral" style={{ fontSize: "10px" }}>
                      {ticket.reportedAt}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* RIGHT COLUMN: Live Diagnosis Workbench */}
        <div className="stack-lg">
          {/* Selected Escalation Context */}
          <div className="card card-padded">
            <div
              style={{
                display: "flex",
                alignItems: "flex-start",
                justifyContent: "space-between",
                gap: "12px",
                flexWrap: "wrap",
              }}
            >
              <div style={{ flex: 1, minWidth: 0 }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "8px",
                    flexWrap: "wrap",
                    marginBottom: "6px",
                  }}
                >
                  <span className="badge badge-mono badge-coral">
                    {selectedTicket.id}
                  </span>
                  <span className="mono" style={{ fontSize: "12px", color: "var(--accent-coral)" }}>
                    {selectedTicket.channel}
                  </span>
                  <span style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                    {selectedTicket.reportedBy} · {selectedTicket.reportedAt}
                  </span>
                </div>
                <p
                  style={{
                    margin: "0 0 8px",
                    fontSize: "14px",
                    color: "var(--text-primary)",
                    fontStyle: "italic",
                  }}
                >
                  &ldquo;{selectedTicket.vagueReport}&rdquo;
                </p>
                <div className="entity-chip-list">
                  <span className="badge badge-mono badge-neutral">
                    Host: {input.hostname}
                  </span>
                  <span className="badge badge-mono badge-neutral">
                    Client: {input.clientName}
                  </span>
                  <span className="badge badge-mono badge-neutral">
                    Agent: {input.agentVersion}
                  </span>
                  <span className="badge badge-mono badge-neutral">
                    Gateway: {input.gatewayUrl}
                  </span>
                </div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setInput({ ...selectedTicket.input })}
              >
                <RefreshCw size={13} />
                Reset Ticket State
              </button>
            </div>
          </div>

          {/* Exit-Code Banner */}
          <div className={exitBannerClass}>
            <div className="exit-metric">
              <span className="stat-label">Agent Exit Code</span>
              <span
                className="exit-code-num tabular"
                style={{
                  color:
                    diagnosis.agentExitCode === 0
                      ? "var(--emerald)"
                      : diagnosis.agentExitCode === 4
                        ? "var(--amber)"
                        : "var(--rose)",
                }}
              >
                {diagnosis.agentExitCode}
              </span>
              <span className="stat-detail mono">mspilot {input.command}</span>
            </div>

            <div className="exit-metric">
              <span className="stat-label">RMM Wrapper Exit Code</span>
              <span
                className="exit-code-num tabular"
                style={{
                  color:
                    diagnosis.rmmWrapperExitCode === 0
                      ? "var(--emerald)"
                      : "var(--rose)",
                }}
              >
                {diagnosis.rmmWrapperExitCode}
              </span>
              <span className="stat-detail">
                {isExit4Wrapper0 ? (
                  <span className="badge badge-amber badge-mono">
                    exit 4 → wrapper 0 (mspilot_pending)
                  </span>
                ) : (
                  <span className="mono">{input.rmmProvider} wrapper</span>
                )}
              </span>
            </div>

            <div className="exit-metric" style={{ justifyContent: "center" }}>
              <span className="stat-label">Diagnostic Classification</span>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                  marginTop: "4px",
                  flexWrap: "wrap",
                }}
              >
                {diagnosis.severity === "ok" ? (
                  <CheckCircle2 size={18} color="var(--emerald)" />
                ) : diagnosis.severity === "warning" ? (
                  <AlertTriangle size={18} color="var(--amber)" />
                ) : (
                  <AlertCircle size={18} color="var(--rose)" />
                )}
                <span style={{ fontSize: "15px", fontWeight: 600 }}>
                  {diagnosis.statusLabel}
                </span>
              </div>
              <span className="stat-detail" style={{ marginTop: "4px" }}>
                {diagnosis.rootCauses.length} root cause
                {diagnosis.rootCauses.length === 1 ? "" : "s"} identified ·{" "}
                {diagnosis.overlays.length} managed overlays inspected
              </span>
            </div>
          </div>

          {/* Interactive Endpoint Condition Mutator */}
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <SlidersHorizontal size={15} />
                  Interactive Endpoint Condition Toggles
                </h3>
                <p className="card-subtitle">
                  Mutate OS, RMM context, seats, gateway host, or v0.12.44 edge flags to simulate fixes or compound failures live.
                </p>
              </div>
            </div>
            <div className="card-body stack-md">
              <div className="grid-4">
                <div className="field">
                  <label className="field-label" htmlFor="triage-os">
                    Endpoint OS
                  </label>
                  <select
                    id="triage-os"
                    className="select"
                    value={input.os}
                    onChange={(e) => updateField("os", e.target.value as EndpointOs)}
                  >
                    {OS_OPTIONS.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="triage-rmm">
                    RMM Provider
                  </label>
                  <select
                    id="triage-rmm"
                    className="select"
                    value={input.rmmProvider}
                    onChange={(e) =>
                      updateField("rmmProvider", e.target.value as RmmProvider)
                    }
                  >
                    {RMM_OPTIONS.map((r) => (
                      <option key={r.value} value={r.value}>
                        {r.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="triage-cmd">
                    Agent Command
                  </label>
                  <select
                    id="triage-cmd"
                    className="select mono"
                    value={input.command}
                    onChange={(e) =>
                      updateField(
                        "command",
                        e.target.value as EndpointDiagnosticInput["command"]
                      )
                    }
                  >
                    {COMMAND_OPTIONS.map((c) => (
                      <option key={c.value} value={c.value}>
                        {c.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="triage-region">
                    Region
                  </label>
                  <select
                    id="triage-region"
                    className="select mono"
                    value={input.region}
                    onChange={(e) =>
                      handleRegionChange(e.target.value as RegionCode)
                    }
                  >
                    {REGION_OPTIONS.map((r) => (
                      <option key={r} value={r}>
                        {r.toUpperCase()}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid-4">
                <div className="field">
                  <label className="field-label" htmlFor="triage-gw">
                    Gateway Host
                  </label>
                  <select
                    id="triage-gw"
                    className="select mono"
                    value={
                      input.gatewayUrl.includes("hipaa-gateway")
                        ? "hipaa"
                        : "standard"
                    }
                    onChange={(e) =>
                      updateField(
                        "gatewayUrl",
                        e.target.value === "hipaa"
                          ? `https://${input.region}.hipaa-gateway.mspilot.io`
                          : `https://${input.region}.gateway.mspilot.io`
                      )
                    }
                  >
                    <option value="standard">
                      {input.region}.gateway.mspilot.io
                    </option>
                    <option value="hipaa">
                      {input.region}.hipaa-gateway.mspilot.io
                    </option>
                  </select>
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="triage-active-seats">
                    <span>Active Seats</span>
                    <span className="mono">{input.activeSeats}</span>
                  </label>
                  <input
                    id="triage-active-seats"
                    type="number"
                    min={0}
                    max={500}
                    className="input mono tabular"
                    value={input.activeSeats}
                    onChange={(e) =>
                      updateField("activeSeats", Math.max(0, Number(e.target.value) || 0))
                    }
                  />
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="triage-seat-cap">
                    <span>Seat Cap</span>
                    <span className="mono">{input.seatCap}</span>
                  </label>
                  <input
                    id="triage-seat-cap"
                    type="number"
                    min={1}
                    max={500}
                    className="input mono tabular"
                    value={input.seatCap}
                    onChange={(e) =>
                      updateField("seatCap", Math.max(1, Number(e.target.value) || 1))
                    }
                  />
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="triage-keytype">
                    Enrollment Key Type
                  </label>
                  <select
                    id="triage-keytype"
                    className="select"
                    value={input.enrollmentKeyType}
                    onChange={(e) =>
                      updateField(
                        "enrollmentKeyType",
                        e.target.value as "client" | "global"
                      )
                    }
                  >
                    <option value="client">Client Key</option>
                    <option value="global">Global MSP Key</option>
                  </select>
                </div>
              </div>

              {/* Boolean Endpoint Condition Toggles */}
              <div className="pill-strip">
                <button
                  type="button"
                  className={`toggle-chip ${input.runAsSystemOrRoot ? "on-emerald" : "on-rose"}`}
                  onClick={() =>
                    updateField("runAsSystemOrRoot", !input.runAsSystemOrRoot)
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>SYSTEM / Root</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.powershell32BitWow64 ? "on-rose" : ""}`}
                  onClick={() =>
                    updateField("powershell32BitWow64", !input.powershell32BitWow64)
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>WOW64 32-bit PowerShell</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.hipaaClient ? "on-amber" : ""}`}
                  onClick={() => updateField("hipaaClient", !input.hipaaClient)}
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>HIPAA Client</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.baaSigned ? "on-emerald" : ""}`}
                  onClick={() => updateField("baaSigned", !input.baaSigned)}
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>BAA Signed</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.nativeModeHold ? "on-amber" : ""}`}
                  onClick={() => updateField("nativeModeHold", !input.nativeModeHold)}
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span className="mono">native_mode_hold</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.corporatePacUrl ? "on-rose" : ""}`}
                  onClick={() =>
                    updateField(
                      "corporatePacUrl",
                      input.corporatePacUrl
                        ? null
                        : "https://pac.corp.example/proxy.pac"
                    )
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Corporate PAC</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.shadowAiBlockingOn ? "on" : ""}`}
                  onClick={() =>
                    updateField("shadowAiBlockingOn", !input.shadowAiBlockingOn)
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Shadow AI Blocking</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.multiUserSandboxLeftover ? "on-rose" : ""}`}
                  onClick={() =>
                    updateField(
                      "multiUserSandboxLeftover",
                      !input.multiUserSandboxLeftover
                    )
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Event 1003 .sandbox-bin</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.macosSharedDirSymlinkOrUserOwned ? "on-rose" : ""}`}
                  onClick={() =>
                    updateField(
                      "macosSharedDirSymlinkOrUserOwned",
                      !input.macosSharedDirSymlinkOrUserOwned
                    )
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>/Users/Shared/MSPilot Symlink</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.enrollmentKeyPassedAsFlag ? "on-amber" : ""}`}
                  onClick={() =>
                    updateField(
                      "enrollmentKeyPassedAsFlag",
                      !input.enrollmentKeyPassedAsFlag
                    )
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Key as CLI Flag</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${input.rmmSyncedDevice ? "on-emerald" : ""}`}
                  onClick={() =>
                    updateField("rmmSyncedDevice", !input.rmmSyncedDevice)
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>RMM Synced Device</span>
                </button>
              </div>
            </div>
          </div>

          {/* Root-Cause Diagnostic Cards */}
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <Wrench size={15} color="var(--accent-coral)" />
                  Root-Cause Diagnostics ({diagnosis.rootCauses.length})
                </h3>
                <p className="card-subtitle">
                  Deterministic analysis mapped to MSPilot Agent v0.12.44 behaviors &amp; exit codes.
                </p>
              </div>
            </div>
            <div className="card-body stack-sm">
              {diagnosis.rootCauses.length === 0 ? (
                <div className="callout callout-emerald">
                  <CheckCircle2 size={16} />
                  <div>
                    <strong>Endpoint Healthy:</strong> All v0.12.44 preflight, gateway, permission, and overlay checks passed with exit code 0.
                  </div>
                </div>
              ) : (
                diagnosis.rootCauses.map((rc) => (
                  <div key={rc.code} className="root-cause-card">
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                        flexWrap: "wrap",
                      }}
                    >
                      <span className="badge badge-mono badge-rose">{rc.code}</span>
                      <strong style={{ fontSize: "13.5px" }}>{rc.title}</strong>
                    </div>
                    <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>
                      <strong style={{ color: "var(--text-primary)" }}>Evidence:</strong>{" "}
                      {rc.evidence}
                    </div>
                    <div
                      style={{
                        fontSize: "12.5px",
                        color: "#a7f3d0",
                        paddingTop: "6px",
                        borderTop: "1px solid var(--border-hairline)",
                      }}
                    >
                      <strong>Remediation:</strong> {rc.remediation}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Exact Endpoint Overlay Config Inspector */}
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <FileCode2 size={15} />
                  Endpoint Overlay Config Inspector
                </h3>
                <p className="card-subtitle">
                  Exact files managed by MSPilot on this OS (<code className="mono">claude_desktop_config.json</code>, <code className="mono">Claude-3p/configLibrary</code>, <code className="mono">.claude/settings.json</code>, <code className="mono">.codex/config.toml</code>).
                </p>
              </div>
            </div>
            <div className="card-body grid-2">
              {diagnosis.overlays.map((overlay) => {
                const copyId = `overlay-${overlay.path}`;
                return (
                  <div key={overlay.path} className="code-well">
                    <div className="code-well-header">
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: "8px",
                          minWidth: 0,
                          overflow: "hidden",
                        }}
                      >
                        <strong style={{ color: "var(--text-primary)", whiteSpace: "nowrap" }}>
                          {overlay.app}
                        </strong>
                        <span
                          style={{
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            color: "var(--text-muted)",
                          }}
                          title={overlay.path}
                        >
                          {overlay.path}
                        </span>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                        <span className={`badge ${overlayBadgeClass(overlay.status)}`}>
                          {overlay.status}
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          style={{ padding: "2px 6px" }}
                          onClick={() => copyText(copyId, overlay.snippet)}
                          title="Copy config snippet"
                        >
                          {copiedKey === copyId ? (
                            <Check size={12} color="var(--emerald)" />
                          ) : (
                            <Copy size={12} />
                          )}
                        </button>
                      </div>
                    </div>
                    <pre>{overlay.snippet}</pre>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Remediation Commands + Customer Slack Reply */}
          <div className="grid-2">
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <Terminal size={15} />
                  Remediation Commands
                </h3>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    copyText("remediation-cmds", diagnosis.remediationCommands.join("\n"))
                  }
                >
                  {copiedKey === "remediation-cmds" ? (
                    <>
                      <Check size={13} color="var(--emerald)" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy size={13} />
                      Copy Commands
                    </>
                  )}
                </button>
              </div>
              <div className="card-body">
                <div className="code-well">
                  <div className="code-well-header">
                    <span>{input.os === "windows_x64" ? "PowerShell (64-bit)" : "bash / zsh"}</span>
                    <span>{diagnosis.remediationCommands.length} steps</span>
                  </div>
                  <pre>{diagnosis.remediationCommands.join("\n\n")}</pre>
                </div>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <MessageSquare size={15} color="var(--accent-coral)" />
                  Copy-Ready Customer Slack Update
                </h3>
                <button
                  type="button"
                  className="btn btn-sm btn-coral"
                  onClick={() =>
                    copyText("slack-reply", diagnosis.customerSlackUpdate)
                  }
                >
                  {copiedKey === "slack-reply" ? (
                    <>
                      <Check size={13} />
                      Copied Reply!
                    </>
                  ) : (
                    <>
                      <Copy size={13} />
                      Copy Reply
                    </>
                  )}
                </button>
              </div>
              <div className="card-body">
                <div className="code-well">
                  <div className="code-well-header">
                    <span>Draft for {selectedTicket.channel}</span>
                    <span>To: {selectedTicket.reportedBy}</span>
                  </div>
                  <pre style={{ fontFamily: "var(--font-sans)", fontSize: "13px" }}>
                    {diagnosis.customerSlackUpdate}
                  </pre>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
