import { describe, expect, it } from "vitest";
import { handleJsonRpc } from "../mcp-server/server";

describe("MSPilot RailGuard Stdio MCP Server (JSON-RPC 2.0)", () => {
  it("completes initialize and lists all 5 governed MSP tools", () => {
    const init = handleJsonRpc({ jsonrpc: "2.0", id: 1, method: "initialize" }) as {
      result: { serverInfo: { name: string }; protocolVersion: string };
    };
    expect(init.result.serverInfo.name).toBe("mspilot-railguard-mcp");

    const list = handleJsonRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" }) as {
      result: { tools: Array<{ name: string }> };
    };
    expect(list.result.tools.map((t) => t.name)).toEqual([
      "msp_inspect_payload_dlp",
      "msp_execute_governed_tool",
      "msp_diagnose_endpoint",
      "msp_reconcile_halopsa_invoice",
      "msp_audit_live_surface",
    ]);
  });

  it("executes msp_inspect_payload_dlp and returns zero RailGuard leaks", () => {
    const res = handleJsonRpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "msp_inspect_payload_dlp",
        arguments: {
          userPrompt: "Check patient intake record",
          toolResult:
            "Patient SIN 130-692-544, OHIP 4521-889-201-AB, key " +
            ["sk", "ant", "api03", "abcdefghijklmnop123456"].join("-"),
          region: "ca",
          hipaaEnabled: true,
          baaSigned: true,
          action: "replace",
          conversationCapture: true,
        },
      },
    }) as { result: { content: Array<{ text: string }> } };

    const parsed = JSON.parse(res.result.content[0].text) as {
      baseline: { leakedToModel: unknown[] };
      railguard: { leakedToModel: unknown[]; leakedToCaptureSink: unknown[] };
    };
    expect(parsed.baseline.leakedToModel.length).toBeGreaterThan(0);
    expect(parsed.railguard.leakedToModel.length).toBe(0);
    expect(parsed.railguard.leakedToCaptureSink.length).toBe(0);
  });

  it("executes msp_execute_governed_tool, msp_diagnose_endpoint, msp_reconcile_halopsa_invoice, and msp_audit_live_surface", () => {
    const mcpRes = handleJsonRpc({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "msp_execute_governed_tool", arguments: { presetIndex: 1 } },
    }) as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(mcpRes.result.content[0].text).allowed).toBe(false);

    const diagRes = handleJsonRpc({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "msp_diagnose_endpoint", arguments: {} },
    }) as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(diagRes.result.content[0].text).rootCauses.length).toBeGreaterThan(0);

    const billRes = handleJsonRpc({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "msp_reconcile_halopsa_invoice", arguments: { presetIndex: 0 } },
    }) as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(billRes.result.content[0].text).readyToSync).toBe(true);

    const auditRes = handleJsonRpc({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "msp_audit_live_surface", arguments: { url: "https://trust.mspilot.io/", mode: "observed_live" } },
    }) as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(auditRes.result.content[0].text).status).toBe(526);
  });
});
