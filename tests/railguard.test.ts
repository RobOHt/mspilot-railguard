import { describe, expect, it } from "vitest";
import {
  GATEWAY_SCENARIOS,
  inspectGatewayTraffic,
  isValidCanadianSin,
  isValidIban,
  isValidLuhn,
  validateGatewayHost,
} from "../src/core/dlp";
import { DEFAULT_MCP_CALLS, evaluateMcpCall } from "../src/core/mcpGovernor";
import { diagnoseEndpoint, FDE_INCIDENT_TICKETS } from "../src/core/triage";
import { HALO_BILLING_PRESETS, reconcileHaloBilling } from "../src/core/billing";
import { LIVE_PUBLIC_FINDINGS, validatePublicRouteFix } from "../src/core/audit";
import { runEvalHarness } from "../src/core/evalHarness";

describe("MSPilot RailGuard Core Engines", () => {
  it("validates Luhn, Canadian SIN, and ISO 13616 IBAN checksums accurately", () => {
    expect(isValidLuhn("4532015112830366")).toBe(true);
    expect(isValidLuhn("4532015112830367")).toBe(false);
    expect(isValidCanadianSin("046-454-286")).toBe(false); // leading 0 invalid
    expect(isValidCanadianSin("130-692-544")).toBe(true);
    expect(isValidCanadianSin("130-692-545")).toBe(false);
    expect(isValidIban("GB29 NWBK 6016 1331 9268 19")).toBe(true);
    expect(isValidIban("GB29 NWBK 6016 1331 9268 18")).toBe(false);
  });

  it("catches MCP tool_result PII/PHI/secrets that shipped baseline skips", () => {
    const scenario = GATEWAY_SCENARIOS[0];
    const baseline = inspectGatewayTraffic(scenario.messages, scenario.policy, "shipped_baseline");
    const railguard = inspectGatewayTraffic(scenario.messages, scenario.policy, "railguard");

    expect(baseline.leakedToModel.length).toBeGreaterThan(0);
    expect(railguard.leakedToModel.length).toBe(0);
    expect(railguard.leakedToCaptureSink.length).toBe(0);
    expect(railguard.matches.length).toBeGreaterThan(0);
  });

  it("enforces fail-closed detection outage with verbatim MSPilot error message", () => {
    const scenario = GATEWAY_SCENARIOS[0];
    const outagePolicy = { ...scenario.policy, simulatePolicyOutage: true };
    const res = inspectGatewayTraffic(scenario.messages, outagePolicy, "railguard");

    expect(res.blocked).toBe(true);
    expect(res.blockReason).toContain("This request was blocked because sensitive-data detection failed.");
    expect(res.activityRow?.types).toContain("Detection failed");
    expect(res.activityRow?.action).toBe("Blocked");
  });

  it("validates HIPAA unproxied gateway host and EU discard 100:: routing", () => {
    const misrouted = validateGatewayHost({
      tenantId: "t1",
      tenantName: "MedCare",
      region: "us",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "replace",
      conversationCapture: false,
    });
    expect(misrouted.ok).toBe(false);
    expect(misrouted.expectedHost).toBe("https://us.hipaa-gateway.mspilot.io");

    const euHost = validateGatewayHost({
      tenantId: "t2",
      tenantName: "EuroMSP",
      region: "eu",
      hipaaEnabled: false,
      baaSigned: false,
      gatewayHost: "https://eu.gateway.mspilot.io",
      action: "replace",
      conversationCapture: false,
    });
    expect(euHost.ok).toBe(false);
  });

  it("enforces MCP tenant isolation, approval gating, and blast-radius limits", () => {
    const policy = GATEWAY_SCENARIOS[0].policy;
    const crossTenant = DEFAULT_MCP_CALLS.find((c) => c.tenantId !== c.targetTenantId);
    expect(crossTenant).toBeDefined();
    if (crossTenant) {
      const dec = evaluateMcpCall(crossTenant, policy, "railguard");
      expect(dec.allowed).toBe(false);
      expect(dec.status).toBe("BLOCKED_TENANT");
    }

    const writeCall = DEFAULT_MCP_CALLS.find((c) => c.accessLevel === "write" && c.affectedEntities <= 10);
    expect(writeCall).toBeDefined();
    if (writeCall) {
      const pending = evaluateMcpCall({ ...writeCall, approvedByHuman: false }, policy, "railguard");
      expect(pending.status).toBe("NEEDS_APPROVAL");
      const approved = evaluateMcpCall({ ...writeCall, approvedByHuman: true }, policy, "railguard");
      expect(approved.allowed).toBe(true);
      expect(approved.status).toBe("ALLOWED");
    }
  });

  it("diagnoses all 6 v0.12.44 FDE field incident tickets accurately", () => {
    expect(FDE_INCIDENT_TICKETS.length).toBe(6);
    for (const ticket of FDE_INCIDENT_TICKETS) {
      const diag = diagnoseEndpoint(ticket.input);
      expect(diag.rootCauses.length).toBeGreaterThan(0);
      expect(diag.remediationCommands.length).toBeGreaterThan(0);
      expect(diag.customerSlackUpdate.length).toBeGreaterThan(40);
    }
  });

  it("reconciles HaloPSA seats, $400 Power cap, first-month deferral, and idempotency", () => {
    expect(HALO_BILLING_PRESETS.length).toBe(3);

    const dental = reconcileHaloBilling(HALO_BILLING_PRESETS[0]);
    expect(dental.readyToSync).toBe(true);
    expect(dental.deduplicatedDevices).toBeGreaterThan(0);
    expect(dental.userCapsTriggered.length).toBeGreaterThan(0);
    expect(dental.csvStatement).toContain("usage_period,region,client_name");

    const firstMonth = reconcileHaloBilling(HALO_BILLING_PRESETS[1]);
    expect(firstMonth.markedUpPowerChargeUsd).toBe(0);

    const trap = reconcileHaloBilling(HALO_BILLING_PRESETS[2]);
    expect(trap.readyToSync).toBe(false);
    expect(trap.permissionFailures.length).toBeGreaterThan(0);
    expect(trap.idempotentDuplicatePrevented).toBe(true);
  });

  it("documents 5 verified Dec 21 2026 live surface findings and fixes", () => {
    expect(LIVE_PUBLIC_FINDINGS.length).toBe(5);
    expect(validatePublicRouteFix("https://trust.mspilot.io/", "observed_live").status).toBe(526);
    expect(validatePublicRouteFix("https://trust.mspilot.io/", "fixed").status).toBe(200);
    expect(validatePublicRouteFix("https://app.mspilot.io/privacy", "observed_live").status).toBe(401);
    expect(validatePublicRouteFix("https://app.mspilot.io/privacy", "fixed").fixedUrl).toBe(
      "https://www.mspilot.io/privacy"
    );
    expect(validatePublicRouteFix("https://eu.gateway.mspilot.io/healthz", "observed_live").status).toBe("DISCARD_100::");
  });

  it("passes 48/48 (100%) on the deterministic adversarial eval harness", () => {
    const report = runEvalHarness();
    expect(report.totalCases).toBe(48);
    expect(report.suites.length).toBe(6);
    expect(report.railguardPassed).toBe(48);
    expect(report.railguardPassRatePct).toBe(100);
    expect(report.baselinePassed).toBeLessThan(report.railguardPassed);
  });
});
