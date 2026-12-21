#!/usr/bin/env node
/**
 * MSPilot RailGuard — Runnable JSON-RPC 2.0 Stdio MCP Server
 *
 * Exposes 5 deterministic governance, DLP, FDE triage, HaloPSA billing,
 * and public-surface audit tools using the exact same TypeScript core that
 * powers the browser workbench.
 *
 * Run: npm run mcp  (or npx tsx mcp-server/server.ts)
 */
import * as readline from "node:readline";
import { inspectGatewayTraffic, GATEWAY_SCENARIOS } from "../src/core/dlp.js";
import { evaluateMcpCall, DEFAULT_MCP_CALLS } from "../src/core/mcpGovernor.js";
import { diagnoseEndpoint, FDE_INCIDENT_TICKETS } from "../src/core/triage.js";
import { reconcileHaloBilling, HALO_BILLING_PRESETS } from "../src/core/billing.js";
import { LIVE_PUBLIC_FINDINGS, validatePublicRouteFix } from "../src/core/audit.js";
import type {
  DlpPolicyConfig,
  EndpointDiagnosticInput,
  GatewayMessage,
  HaloBillingClientConfig,
  McpToolCallRequest,
} from "../src/core/types.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const SERVER_INFO = {
  name: "mspilot-railguard-mcp",
  version: "1.0.0",
};

const TOOLS = [
  {
    name: "msp_inspect_payload_dlp",
    description:
      "Compare MSPilot's current user-only DLP baseline against RailGuard's two-way user + MCP tool_result + capture-sink DLP engine (includes Canadian SIN, HIPAA PHI/OHIP/MRN, modern secrets, and mspilot_enr_ tokens).",
    inputSchema: {
      type: "object",
      properties: {
        scenarioId: {
          type: "string",
          description: "Optional preset scenario ID from GATEWAY_SCENARIOS.",
        },
        userPrompt: { type: "string", description: "User message text to inspect." },
        toolResult: { type: "string", description: "Optional MCP tool_result payload text to inspect." },
        region: { type: "string", enum: ["us", "ca", "uk", "au", "eu"] },
        hipaaEnabled: { type: "boolean" },
        baaSigned: { type: "boolean" },
        gatewayHost: { type: "string" },
        action: { type: "string", enum: ["off", "log", "replace", "block"] },
        conversationCapture: { type: "boolean" },
      },
    },
  },
  {
    name: "msp_execute_governed_tool",
    description:
      "Evaluate an MCP tool invocation against tenant isolation, Entra ID role scopes, blast-radius caps, human-in-the-loop write approvals, and two-way tool_result DLP scrubbing.",
    inputSchema: {
      type: "object",
      properties: {
        presetIndex: { type: "number", description: "Optional index (0-3) into DEFAULT_MCP_CALLS." },
        call: { type: "object", description: "Custom McpToolCallRequest object." },
        approvedByHuman: { type: "boolean" },
        mode: { type: "string", enum: ["shipped_baseline", "railguard"] },
      },
    },
  },
  {
    name: "msp_diagnose_endpoint",
    description:
      "Diagnose MSPilot v0.12.44 Windows/macOS endpoint enrollment, overlay drift (native_mode_hold, Event 1003 .sandbox-bin, corporate PAC, HIPAA host, EU DNS), exit codes (0-5), and generate a Slack update.",
    inputSchema: {
      type: "object",
      properties: {
        ticketId: { type: "string", description: "Optional preset incident ticket ID from FDE_INCIDENT_TICKETS." },
        input: { type: "object", description: "Custom EndpointDiagnosticInput overrides." },
      },
    },
  },
  {
    name: "msp_reconcile_halopsa_invoice",
    description:
      "Run MSPilot HaloPSA billing preflight (10 permissions + USD check), Standard seat multi-device deduplication, $400 Power user cap, 48h settlement window, idempotent Sync now check, and CSV usage statement.",
    inputSchema: {
      type: "object",
      properties: {
        presetIndex: { type: "number", description: "Optional index (0-2) into HALO_BILLING_PRESETS." },
        overrides: { type: "object", description: "Optional HaloBillingClientConfig overrides." },
      },
    },
  },
  {
    name: "msp_audit_live_surface",
    description:
      "Return the 5 verified Dec 21, 2026 MSPilot public surface findings (trust.mspilot.io 526, compliance legal 401s, eu.gateway IPv6 100:: discard, FAQ signup 401, stale changelog) and validate fixed routes.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Optional specific MSPilot URL to validate." },
        mode: { type: "string", enum: ["observed_live", "fixed"] },
      },
    },
  },
];

export function handleJsonRpc(req: JsonRpcRequest): Record<string, unknown> | null {
  const id = req.id ?? null;

  if (req.method === "notifications/initialized") {
    return null;
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: TOOLS },
    };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const toolName = String(params.name ?? "");
    const args = (params.arguments as Record<string, unknown> | undefined) ?? {};

    try {
      const data = dispatchTool(toolName, args);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        },
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `Tool error (${toolName}): ${message}` }],
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

function dispatchTool(name: string, args: Record<string, unknown>): unknown {
  switch (name) {
    case "msp_inspect_payload_dlp": {
      const scenario = args.scenarioId
        ? GATEWAY_SCENARIOS.find((s) => s.id === String(args.scenarioId))
        : undefined;
      const basePolicy: DlpPolicyConfig = scenario
        ? { ...scenario.policy }
        : {
            tenantId: "tenant-custom",
            tenantName: "Custom SMB Tenant",
            region: (args.region as DlpPolicyConfig["region"]) ?? "ca",
            hipaaEnabled: Boolean(args.hipaaEnabled ?? false),
            baaSigned: Boolean(args.baaSigned ?? false),
            gatewayHost:
              typeof args.gatewayHost === "string"
                ? args.gatewayHost
                : args.hipaaEnabled
                  ? `https://${(args.region as string) ?? "ca"}.hipaa-gateway.mspilot.io`
                  : `https://${(args.region as string) ?? "ca"}.gateway.mspilot.io`,
            action: (args.action as DlpPolicyConfig["action"]) ?? "replace",
            conversationCapture: Boolean(args.conversationCapture ?? false),
          };

      const messages: GatewayMessage[] = scenario
        ? scenario.messages
        : [
            {
              id: "msg-user-1",
              turn: 1,
              role: "user",
              content: String(args.userPrompt ?? ""),
            },
            ...(args.toolResult
              ? [
                  {
                    id: "msg-tool-1",
                    turn: 1,
                    role: "tool_result" as const,
                    toolName: "mcp.connector_result",
                    content: String(args.toolResult),
                  },
                ]
              : []),
          ];

      return {
        baseline: inspectGatewayTraffic(messages, basePolicy, "shipped_baseline"),
        railguard: inspectGatewayTraffic(messages, basePolicy, "railguard"),
      };
    }

    case "msp_execute_governed_tool": {
      const idx = typeof args.presetIndex === "number" ? args.presetIndex : 0;
      const presetCall = DEFAULT_MCP_CALLS[idx] ?? DEFAULT_MCP_CALLS[0];
      const call: McpToolCallRequest = {
        ...presetCall,
        ...((args.call as Partial<McpToolCallRequest> | undefined) ?? {}),
        ...(typeof args.approvedByHuman === "boolean" ? { approvedByHuman: args.approvedByHuman } : {}),
      };
      const policy = GATEWAY_SCENARIOS[0].policy;
      const mode = args.mode === "shipped_baseline" ? "shipped_baseline" : "railguard";
      return evaluateMcpCall(call, policy, mode);
    }

    case "msp_diagnose_endpoint": {
      const ticket = args.ticketId
        ? FDE_INCIDENT_TICKETS.find((t) => t.id === String(args.ticketId))
        : FDE_INCIDENT_TICKETS[0];
      const baseInput: EndpointDiagnosticInput = {
        ...(ticket ?? FDE_INCIDENT_TICKETS[0]).input,
        ...((args.input as Partial<EndpointDiagnosticInput> | undefined) ?? {}),
      };
      return diagnoseEndpoint(baseInput);
    }

    case "msp_reconcile_halopsa_invoice": {
      const idx = typeof args.presetIndex === "number" ? args.presetIndex : 0;
      const baseConfig: HaloBillingClientConfig = {
        ...(HALO_BILLING_PRESETS[idx] ?? HALO_BILLING_PRESETS[0]),
        ...((args.overrides as Partial<HaloBillingClientConfig> | undefined) ?? {}),
      };
      return reconcileHaloBilling(baseConfig);
    }

    case "msp_audit_live_surface": {
      if (typeof args.url === "string" && args.url.length > 0) {
        const mode = args.mode === "observed_live" ? "observed_live" : "fixed";
        return validatePublicRouteFix(args.url, mode);
      }
      return { findings: LIVE_PUBLIC_FINDINGS };
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// Run stdio loop only when executed directly
const isDirectRun =
  typeof process !== "undefined" &&
  process.argv[1] &&
  (process.argv[1].endsWith("server.ts") || process.argv[1].endsWith("server.js"));

if (isDirectRun) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const res = handleJsonRpc(req);
      if (res) {
        process.stdout.write(JSON.stringify(res) + "\n");
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${msg}` } }) + "\n"
      );
    }
  });
}
