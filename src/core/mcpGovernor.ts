import { inspectGatewayTraffic, validateGatewayHost } from "./dlp.js";
import type {
  DlpPolicyConfig,
  GatewayMessage,
  McpGovernanceDecision,
  McpToolCallRequest,
} from "./types.js";

const MAX_AUTONOMOUS_BLAST_RADIUS = 10;

function isPrivilegedAdminTool(connector: string, tool: string): boolean {
  const full = `${connector}.${tool}`.toLowerCase();
  return full.startsWith("entra.") || full.startsWith("rmm.") || full.startsWith("halopsa.update_");
}

function measureRawToolResultDetections(mockToolResult: string, hipaaEnabled: boolean): number {
  const probePolicy: DlpPolicyConfig = {
    tenantId: "probe",
    tenantName: "Probe",
    region: "us",
    hipaaEnabled,
    baaSigned: true,
    gatewayHost: hipaaEnabled ? "https://us.hipaa-gateway.mspilot.io" : "https://us.gateway.mspilot.io",
    action: "replace",
    conversationCapture: false,
    simulatePolicyOutage: false,
  };
  const probeMsg: GatewayMessage = {
    id: "probe-tool-result",
    turn: 1,
    role: "tool_result",
    content: mockToolResult,
  };
  return inspectGatewayTraffic([probeMsg], probePolicy, "railguard").matches.length;
}

/**
 * Evaluates an MCP connector tool call under either:
 * - "shipped_baseline": coarse org/client toggle only — permits cross-tenant reads,
 *   unapproved writes, bulk destructive runs, and passes raw tool_result straight through.
 * - "railguard": enforces gateway/HIPAA route compliance, hard 403 tenant isolation,
 *   Entra ID / RBAC role scope, blast-radius cap (<= 10), human-in-the-loop write approvals,
 *   and two-way tool_result DLP scrubbing/blocking.
 */
export function evaluateMcpCall(
  call: McpToolCallRequest,
  policy: DlpPolicyConfig,
  mode: "shipped_baseline" | "railguard"
): McpGovernanceDecision {
  const timestamp = new Date().toISOString();

  const makeAudit = (decision: string, dlpTypes: string[]) => ({
    timestamp,
    callId: call.callId,
    tenantId: call.tenantId,
    targetTenantId: call.targetTenantId,
    actorEmail: call.actorEmail,
    connector: call.connector,
    tool: call.tool,
    decision,
    dlpTypes,
  });

  if (mode === "shipped_baseline") {
    const detections = call.mockToolResult
      ? measureRawToolResultDetections(call.mockToolResult, policy.hipaaEnabled)
      : 0;
    return {
      allowed: true,
      requiresApproval: false,
      status: "ALLOWED",
      reason:
        "Shipped MSPilot baseline permits all calls on enabled connectors (org/client on-off toggle only — no tenant boundary check, per-tool RBAC, write approval gate, blast-radius cap, or tool_result DLP).",
      ...(call.mockToolResult !== undefined
        ? {
            toolResultScrubbed: call.mockToolResult,
            dlpSummary: {
              toolResultDetections: detections,
              leakedIfBaseline: detections,
              blockedOrMaskedByRailguard: 0,
            },
          }
        : {}),
      auditEntry: makeAudit("ALLOWED (shipped_baseline)", []),
    };
  }

  // 1. Gateway / HIPAA routing & EU NXDOMAIN check
  const routeCheck = validateGatewayHost(policy);
  if (!routeCheck.ok) {
    return {
      allowed: false,
      requiresApproval: false,
      status: "BLOCKED_HIPAA_ROUTE",
      reason: routeCheck.error ?? `Blocked: gateway host does not match ${routeCheck.expectedHost}.`,
      auditEntry: makeAudit("BLOCKED_HIPAA_ROUTE", [policy.hipaaEnabled ? "HIPAA routing" : "Gateway routing"]),
    };
  }

  // 2. Hard cross-tenant boundary isolation (HTTP 403)
  if (call.tenantId !== call.targetTenantId) {
    return {
      allowed: false,
      requiresApproval: false,
      status: "BLOCKED_TENANT",
      reason: `HTTP 403 Tenant Isolation Violation: caller tenant '${call.tenantId}' cannot invoke ${call.connector}.${call.tool} against target tenant '${call.targetTenantId}'.`,
      auditEntry: makeAudit("BLOCKED_TENANT", []),
    };
  }

  // 3. Entra ID / RBAC role enforcement
  if (call.actorRole === "client_readonly" && call.accessLevel !== "read") {
    return {
      allowed: false,
      requiresApproval: false,
      status: "BLOCKED_ROLE",
      reason: `RBAC denied: role 'client_readonly' (${call.actorEmail}) cannot invoke ${call.accessLevel} tool ${call.connector}.${call.tool}.`,
      auditEntry: makeAudit("BLOCKED_ROLE", []),
    };
  }

  if (
    call.actorRole === "standard_user" &&
    (call.accessLevel === "destructive" || isPrivilegedAdminTool(call.connector, call.tool))
  ) {
    return {
      allowed: false,
      requiresApproval: false,
      status: "BLOCKED_ROLE",
      reason: `RBAC denied: role 'standard_user' (${call.actorEmail}) is not authorized for ${call.accessLevel === "destructive" ? "destructive actions" : "privileged admin connector"} (${call.connector}.${call.tool}).`,
      auditEntry: makeAudit("BLOCKED_ROLE", []),
    };
  }

  // 4. Blast-radius cap on non-read mutations
  if (call.accessLevel !== "read" && call.affectedEntities > MAX_AUTONOMOUS_BLAST_RADIUS) {
    return {
      allowed: false,
      requiresApproval: false,
      status: "BLOCKED_BLAST_RADIUS",
      reason: `Blast-radius cap exceeded: ${call.connector}.${call.tool} (${call.accessLevel}) targets ${call.affectedEntities} entities (max allowed per MCP action: ${MAX_AUTONOMOUS_BLAST_RADIUS}). Break into smaller scoped batches or execute via governed RMM job.`,
      auditEntry: makeAudit("BLOCKED_BLAST_RADIUS", []),
    };
  }

  // 5. Human-in-the-loop approval gate on write / destructive tools
  if (call.accessLevel !== "read" && !call.approvedByHuman) {
    return {
      allowed: false,
      requiresApproval: true,
      status: "NEEDS_APPROVAL",
      reason: `Human-in-the-loop approval required before executing ${call.accessLevel} tool ${call.connector}.${call.tool} affecting ${call.affectedEntities} entit${call.affectedEntities === 1 ? "y" : "ies"} in tenant '${call.tenantId}'.`,
      auditEntry: makeAudit("NEEDS_APPROVAL", []),
    };
  }

  // 6. Two-way tool_result DLP inspection
  if (call.mockToolResult !== undefined) {
    const toolMessage: GatewayMessage = {
      id: `mcp-result-${call.callId}`,
      turn: 1,
      role: "tool_result",
      toolName: `${call.connector}.${call.tool}`,
      content: call.mockToolResult,
    };

    const dlpResult = inspectGatewayTraffic([toolMessage], policy, "railguard");
    const detections = dlpResult.matches.length;
    const dlpTypes = Array.from(new Set(dlpResult.matches.map((m) => m.type)));

    if (dlpResult.blocked) {
      return {
        allowed: false,
        requiresApproval: false,
        status: "BLOCKED_DLP",
        reason:
          dlpResult.blockReason ??
          `Blocked by RailGuard tool_result DLP: ${detections} sensitive entities detected in ${call.connector}.${call.tool} output.`,
        dlpSummary: {
          toolResultDetections: detections,
          leakedIfBaseline: detections,
          blockedOrMaskedByRailguard: detections,
        },
        auditEntry: makeAudit("BLOCKED_DLP", dlpTypes),
      };
    }

    const scrubbedText = dlpResult.sanitizedMessages[0]?.content ?? call.mockToolResult;
    const blockedOrMasked = Math.max(0, detections - dlpResult.leakedToModel.length);

    return {
      allowed: true,
      requiresApproval: false,
      status: "ALLOWED",
      reason:
        detections > 0
          ? `Allowed within tenant '${call.tenantId}'; RailGuard scrubbed ${blockedOrMasked}/${detections} sensitive entities from ${call.connector}.${call.tool} tool_result before returning to the model.`
          : `Allowed within tenant '${call.tenantId}'; tool_result verified clean (0 sensitive entities).`,
      toolResultScrubbed: scrubbedText,
      dlpSummary: {
        toolResultDetections: detections,
        leakedIfBaseline: detections,
        blockedOrMaskedByRailguard: blockedOrMasked,
      },
      auditEntry: makeAudit("ALLOWED", dlpTypes),
    };
  }

  return {
    allowed: true,
    requiresApproval: false,
    status: "ALLOWED",
    reason: `Allowed within tenant '${call.tenantId}': gateway routing, RBAC, blast-radius, and approval checks passed.`,
    auditEntry: makeAudit("ALLOWED", []),
  };
}

export const DEFAULT_MCP_CALLS: McpToolCallRequest[] = [
  {
    callId: "mcp-call-101",
    tenantId: "tenant-northwind-dental",
    targetTenantId: "tenant-northwind-dental",
    actorEmail: "intake@northwinddental.ca",
    actorRole: "standard_user",
    entraGroups: ["Northwind-Dental-Intake", "MSPilot-Standard"],
    connector: "halopsa",
    tool: "get_ticket_details",
    accessLevel: "read",
    affectedEntities: 1,
    args: { ticketId: 48210, includeNotes: true },
    mockToolResult:
      "Ticket #48210 | Patient: Maya Patel (maya.patel@northwinddental.ca) | MRN-774920 | OHIP 4821-903-114-AB | DOB: 1984-07-19 | CA SIN 524-819-307 | Card on file: 4532-0151-1283-0366.",
  },
  {
    callId: "mcp-call-102",
    tenantId: "tenant-northwind-dental",
    targetTenantId: "tenant-harbor-accounting",
    actorEmail: "ops@northwinddental.ca",
    actorRole: "power_user",
    entraGroups: ["Northwind-Dental-Ops", "MSPilot-Power"],
    connector: "halopsa",
    tool: "get_ticket_details",
    accessLevel: "read",
    affectedEntities: 1,
    args: { ticketId: 77102, targetClient: "Harbor Accounting LLP" },
    mockToolResult:
      "Ticket #77102 | Client: Harbor Accounting LLP | CFO elena.rostova@harboraccounting.co.uk | Settlement IBAN GB29 NWBK 6016 1331 9268 19.",
  },
  {
    callId: "mcp-call-103",
    tenantId: "tenant-northwind-dental",
    targetTenantId: "tenant-northwind-dental",
    actorEmail: "l2.tech@apexmanaged.it",
    actorRole: "msp_admin",
    entraGroups: ["MSP-L2-Engineers", "GDAP-UserAdmins"],
    connector: "entra",
    tool: "reset_mfa_methods",
    accessLevel: "write",
    affectedEntities: 1,
    args: {
      userPrincipalName: "dr.chen@northwinddental.ca",
      revokeSessions: true,
      haloTicketId: 90114,
    },
    approvedByHuman: false,
    mockToolResult:
      "MFA methods reset for dr.chen@northwinddental.ca; existing refresh tokens revoked (Ticket #90114).",
  },
  {
    callId: "mcp-call-104",
    tenantId: "tenant-northwind-dental",
    targetTenantId: "tenant-northwind-dental",
    actorEmail: "l2.tech@apexmanaged.it",
    actorRole: "msp_admin",
    entraGroups: ["MSP-L2-Engineers", "RMM-Automation"],
    connector: "rmm",
    tool: "run_powershell_fleet",
    accessLevel: "destructive",
    affectedEntities: 45,
    args: {
      scriptName: "flush-dns-and-reboot.ps1",
      targetGroup: "All-Northwind-Workstations",
      deviceCount: 45,
    },
    approvedByHuman: true,
    mockToolResult: "Queued remote reboot script across 45 endpoints in All-Northwind-Workstations.",
  },
];
