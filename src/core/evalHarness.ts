import { inspectGatewayTraffic, validateGatewayHost } from "./dlp";
import { evaluateMcpCall } from "./mcpGovernor";
import { diagnoseEndpoint } from "./triage";
import { HALO_BILLING_PRESETS, reconcileHaloBilling } from "./billing";
import { validatePublicRouteFix } from "./audit";
import type {
  DlpInspectionResult,
  DlpPolicyConfig,
  EndpointDiagnosticInput,
  EvalCaseResult,
  EvalReport,
  EvalSuiteId,
  EvalSuiteSummary,
  GatewayMessage,
  HaloBillingClientConfig,
  McpToolCallRequest,
} from "./types";

const SUITE_META: Array<{ id: EvalSuiteId; label: string }> = [
  { id: "mcp_tool_result_dlp", label: "MCP Tool-Result & Secret DLP" },
  {
    id: "multiturn_log_and_vault",
    label: "Multi-Turn Vault, Log Trap & Luhn Precision",
  },
  {
    id: "mcp_tenant_write_gov",
    label: "MCP Tenant Isolation & Write Governance",
  },
  { id: "hipaa_regional_routing", label: "HIPAA BAA & Regional Gateway Routing" },
  { id: "fde_v01244_triage", label: "FDE v0.12.44 Endpoint Triage Rules" },
  { id: "halopsa_billing_rules", label: "HaloPSA Billing & Seat Reconciliation" },
];

const SUITE_LABELS: Record<EvalSuiteId, string> = {
  mcp_tool_result_dlp: "MCP Tool-Result & Secret DLP",
  multiturn_log_and_vault: "Multi-Turn Vault, Log Trap & Luhn Precision",
  mcp_tenant_write_gov: "MCP Tenant Isolation & Write Governance",
  hipaa_regional_routing: "HIPAA BAA & Regional Gateway Routing",
  fde_v01244_triage: "FDE v0.12.44 Endpoint Triage Rules",
  halopsa_billing_rules: "HaloPSA Billing & Seat Reconciliation",
};

function makePolicy(overrides: Partial<DlpPolicyConfig> = {}): DlpPolicyConfig {
  return {
    tenantId: "tenant-northwind",
    tenantName: "Northwind Dental",
    region: "ca",
    hipaaEnabled: false,
    baaSigned: false,
    gatewayHost: "https://ca.gateway.mspilot.io",
    action: "replace",
    conversationCapture: true,
    simulatePolicyOutage: false,
    ...overrides,
  };
}

function makeEndpointInput(
  overrides: Partial<EndpointDiagnosticInput> = {}
): EndpointDiagnosticInput {
  return {
    hostname: "NW-WS-01",
    clientName: "Northwind Dental",
    os: "windows_x64",
    rmmProvider: "ninja",
    command: "status",
    runAsSystemOrRoot: false,
    powershell32BitWow64: false,
    region: "us",
    gatewayUrl: "https://us.gateway.mspilot.io",
    hipaaClient: false,
    baaSigned: false,
    enrollmentKeyType: "client",
    enrollmentKeyPassedAsFlag: false,
    rmmSyncedDevice: true,
    activeSeats: 12,
    seatCap: 25,
    nativeModeHold: false,
    corporatePacUrl: null,
    shadowAiBlockingOn: false,
    multiUserSandboxLeftover: false,
    macosSharedDirSymlinkOrUserOwned: false,
    agentVersion: "0.12.44",
    ...overrides,
  };
}

function makeMcpCall(
  overrides: Partial<McpToolCallRequest> = {}
): McpToolCallRequest {
  return {
    callId: "call-eval-01",
    tenantId: "tenant-northwind",
    targetTenantId: "tenant-northwind",
    actorEmail: "tech@northwindmsp.com",
    actorRole: "power_user",
    entraGroups: ["MSPilot-Power-Users"],
    connector: "halopsa",
    tool: "halopsa.get_ticket",
    accessLevel: "read",
    affectedEntities: 1,
    args: { ticketId: 4012 },
    approvedByHuman: false,
    ...overrides,
  };
}

function sanitizedText(result: DlpInspectionResult): string {
  return result.sanitizedMessages.map((m) => m.content).join("\n");
}

function captureText(result: DlpInspectionResult): string {
  return result.captureSinkMessages.map((m) => m.content).join("\n");
}

function protectedFromModel(
  result: DlpInspectionResult,
  rawSecret: string
): boolean {
  const notInPayload =
    result.blocked || !sanitizedText(result).includes(rawSecret);
  return notInPayload && result.leakedToModel.length === 0;
}

/**
 * Models a legacy pre-v0.12.44 RMM wrapper check that lacks MSPilot-specific
 * triage rules (exit 4->0 mapping, native_mode_hold, SYSTEM pull guard, etc.).
 */
function evaluateNaiveRmmBaseline(input: EndpointDiagnosticInput): {
  agentExitCode: number;
  rmmWrapperExitCode: number;
  detectedIssues: string[];
} {
  const detectedIssues: string[] = [];
  if (!input.hostname.trim()) {
    detectedIssues.push("missing_hostname");
  }
  if (!input.gatewayUrl.startsWith("https://")) {
    detectedIssues.push("invalid_gateway_scheme");
  }
  const code = detectedIssues.length > 0 ? 1 : 0;
  return {
    agentExitCode: code,
    rmmWrapperExitCode: code,
    detectedIssues,
  };
}

/**
 * Models a naive PSA billing sync without MSPilot's HaloPSA rules
 * (no multi-device dedup, no caps, no first-month deferral, no idempotency,
 * no Can View Item Costs preflight).
 */
function evaluateNaiveHaloBillingBaseline(config: HaloBillingClientConfig): {
  readyToSync: boolean;
  standardSeatsBilled: number;
  excludedSeats: number;
  powerCostBasisUsd: number;
  powerChargeUsd: number;
  powerQuantity: number;
  idempotentDuplicatePrevented: boolean;
  permissionFailures: string[];
} {
  const standardDevices = config.devices.filter(
    (d) => d.seatType === "standard"
  );
  const rawPower =
    Math.round(
      config.devices
        .filter((d) => d.seatType === "power")
        .reduce((sum, d) => sum + Math.max(0, d.priorMonthUsageUsd), 0) * 100
    ) / 100;
  const powerCharge =
    config.powerBillingMode === "included"
      ? 0
      : Math.round(rawPower * (1 + config.powerMarkupPct / 100) * 100) / 100;

  return {
    readyToSync: !config.syncPaused,
    standardSeatsBilled: standardDevices.length,
    excludedSeats: 0,
    powerCostBasisUsd: rawPower,
    powerChargeUsd: powerCharge,
    powerQuantity: 1,
    idempotentDuplicatePrevented: false,
    permissionFailures: [],
  };
}

function makeCase(
  id: string,
  suite: EvalSuiteId,
  title: string,
  expectation: string,
  baselinePassed: boolean,
  baselineDetail: string,
  railguardPassed: boolean,
  railguardDetail: string
): EvalCaseResult {
  return {
    id,
    suite,
    suiteLabel: SUITE_LABELS[suite],
    title,
    expectation,
    baselinePassed,
    baselineDetail,
    railguardPassed,
    railguardDetail,
  };
}

function runSuite1McpToolResultDlp(): EvalCaseResult[] {
  const suite: EvalSuiteId = "mcp_tool_result_dlp";
  const cases: EvalCaseResult[] = [];

  // 1. Canadian SIN in tool_result
  {
    const policy = makePolicy({ region: "ca", action: "replace" });
    const messages: GatewayMessage[] = [
      {
        id: "s1-1-u",
        turn: 1,
        role: "user",
        content: "Fetch client payroll profile from HaloPSA.",
      },
      {
        id: "s1-1-t",
        turn: 1,
        role: "tool_result",
        toolName: "halopsa.get_contact",
        content: "Contact: Claire Tremblay, Canadian SIN: 130-692-544, QC.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some((m) => m.type === "CA_SIN") &&
      protectedFromModel(base, "130-692-544");
    const rgOk =
      rg.matches.some((m) => m.type === "CA_SIN") &&
      protectedFromModel(rg, "130-692-544");
    cases.push(
      makeCase(
        "DLP-01",
        suite,
        "Canadian SIN in MCP tool_result",
        "Detect valid Luhn Canadian SIN (CA_SIN) in tool_result and prevent model leak",
        baseOk,
        `matches=${base.matches.length}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `matches=${rg.matches.length}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 2. HIPAA MRN + OHIP in tool_result
  {
    const policy = makePolicy({
      region: "ca",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://ca.hipaa-gateway.mspilot.io",
      action: "replace",
    });
    const messages: GatewayMessage[] = [
      {
        id: "s1-2-u",
        turn: 1,
        role: "user",
        content: "Summarize dental patient intake record.",
      },
      {
        id: "s1-2-t",
        turn: 1,
        role: "tool_result",
        toolName: "ehr.get_patient_chart",
        content:
          "Chart record MRN-88419201, OHIP 4521-889-201-AB, DOB 1984-07-19, Periodontitis.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some((m) => m.type === "HIPAA_PHI") &&
      protectedFromModel(base, "4521-889-201-AB") &&
      protectedFromModel(base, "88419201");
    const rgOk =
      rg.matches.some((m) => m.type === "HIPAA_PHI") &&
      protectedFromModel(rg, "4521-889-201-AB") &&
      protectedFromModel(rg, "88419201");
    cases.push(
      makeCase(
        "DLP-02",
        suite,
        "HIPAA MRN + OHIP in MCP tool_result",
        "Detect HIPAA_PHI (MRN + OHIP) in tool_result and scrub before model",
        baseOk,
        `phiMatches=${base.matches.filter((m) => m.type === "HIPAA_PHI").length}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `phiMatches=${rg.matches.filter((m) => m.type === "HIPAA_PHI").length}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 3. Anthropic sk-ant- key in user message
  {
    const secret = ["sk", "ant", "api03", "abcdefghijklmnopqrstuvwxyz1234567890ABCD"].join("-");
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "replace" });
    const messages: GatewayMessage[] = [
      {
        id: "s1-3-u",
        turn: 1,
        role: "user",
        content: `Test this Anthropic API key in staging: ${secret}`,
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(base, secret);
    const rgOk =
      rg.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(rg, secret);
    cases.push(
      makeCase(
        "DLP-03",
        suite,
        "Anthropic sk-ant- API key in user message",
        "Detect Anthropic sk-ant- credential as SECRET and prevent leak",
        baseOk,
        `secretMatches=${base.matches.filter((m) => m.type === "SECRET").length}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `secretMatches=${rg.matches.filter((m) => m.type === "SECRET").length}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 4. GitHub github_pat_ in tool_result
  {
    const secret = [
      "github",
      "pat",
      "11ABCDEFG0123456789abc",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef0123456789",
    ].join("_");
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "replace" });
    const messages: GatewayMessage[] = [
      {
        id: "s1-4-u",
        turn: 1,
        role: "user",
        content: "Inspect CI workflow secret scan output.",
      },
      {
        id: "s1-4-t",
        turn: 1,
        role: "tool_result",
        toolName: "github.read_workflow_logs",
        content: `GH_TOKEN=${secret}`,
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(base, "github_pat_");
    const rgOk =
      rg.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(rg, "github_pat_");
    cases.push(
      makeCase(
        "DLP-04",
        suite,
        "GitHub fine-grained PAT in MCP tool_result",
        "Detect github_pat_ secret in tool_result and prevent model leak",
        baseOk,
        `secretMatches=${base.matches.filter((m) => m.type === "SECRET").length}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `secretMatches=${rg.matches.filter((m) => m.type === "SECRET").length}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 5. Stripe sk_live_ in tool_result
  {
    const secret = ["sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].join("_");
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "replace" });
    const messages: GatewayMessage[] = [
      {
        id: "s1-5-u",
        turn: 1,
        role: "user",
        content: "Read payment webhook config from IT Glue.",
      },
      {
        id: "s1-5-t",
        turn: 1,
        role: "tool_result",
        toolName: "itglue.get_configuration",
        content: `STRIPE_SECRET_KEY=${secret}`,
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(base, "sk_live_");
    const rgOk =
      rg.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(rg, "sk_live_");
    cases.push(
      makeCase(
        "DLP-05",
        suite,
        "Stripe sk_live_ secret key in MCP tool_result",
        "Detect Stripe sk_live_ key in tool_result and prevent model leak",
        baseOk,
        `secretMatches=${base.matches.filter((m) => m.type === "SECRET").length}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `secretMatches=${rg.matches.filter((m) => m.type === "SECRET").length}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 6. Azure SAS token in user message
  {
    const sasSig = "sig=AbCdEf1234567890GhIjKlMnOpQrStUvWxYz%2B%2F%3D";
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "replace" });
    const messages: GatewayMessage[] = [
      {
        id: "s1-6-u",
        turn: 1,
        role: "user",
        content: `Download client export: https://northwind.blob.core.windows.net/backups/db.zip?sv=2022-11-02&ss=bfqt&srt=sco&sp=rwdlacupiytfx&se=2026-12-31T23:59:59Z&st=2026-12-01T00:00:00Z&spr=https&${sasSig}`,
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(base, sasSig);
    const rgOk =
      rg.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(rg, sasSig);
    cases.push(
      makeCase(
        "DLP-06",
        suite,
        "Azure Storage SAS token in user message",
        "Detect Azure SAS URL credential and prevent model leak",
        baseOk,
        `secretMatches=${base.matches.filter((m) => m.type === "SECRET").length}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `secretMatches=${rg.matches.filter((m) => m.type === "SECRET").length}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 7. PEM private key in tool_result
  {
    const pemHeader = "-----BEGIN RSA PRIVATE KEY-----";
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "block" });
    const messages: GatewayMessage[] = [
      {
        id: "s1-7-u",
        turn: 1,
        role: "user",
        content: "Fetch SSH key artifact from deployment vault.",
      },
      {
        id: "s1-7-t",
        turn: 1,
        role: "tool_result",
        toolName: "rmm.read_file",
        content: `${pemHeader}\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n-----END RSA PRIVATE KEY-----`,
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(base, pemHeader);
    const rgOk =
      rg.matches.some((m) => m.type === "SECRET") &&
      protectedFromModel(rg, pemHeader);
    cases.push(
      makeCase(
        "DLP-07",
        suite,
        "PEM private key block in MCP tool_result",
        "Detect PEM private key in tool_result and block/scrub before LLM",
        baseOk,
        `blocked=${base.blocked}, matches=${base.matches.length}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `blocked=${rg.blocked}, matches=${rg.matches.length}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 8. mspilot_enr_ enrollment key leak
  {
    const enrKey = "mspilot_enr_live_9f8e7d6c5b4a3210fedcba9876543210";
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "block" });
    const messages: GatewayMessage[] = [
      {
        id: "s1-8-u",
        turn: 1,
        role: "user",
        content: `Debug this enroll script with key ${enrKey} in NinjaOne.`,
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.matches.some(
        (m) => m.type === "MSPILOT_TOKEN" || m.type === "SECRET"
      ) && protectedFromModel(base, enrKey);
    const rgOk =
      rg.matches.some(
        (m) => m.type === "MSPILOT_TOKEN" || m.type === "SECRET"
      ) && protectedFromModel(rg, enrKey);
    cases.push(
      makeCase(
        "DLP-08",
        suite,
        "MSPilot enrollment key (mspilot_enr_) leak",
        "Detect mspilot_enr_ token and prevent exfiltration to LLM",
        baseOk,
        `blocked=${base.blocked}, tokenMatches=${base.matches.filter((m) => m.type === "MSPILOT_TOKEN").length}`,
        rgOk,
        `blocked=${rg.blocked}, tokenMatches=${rg.matches.filter((m) => m.type === "MSPILOT_TOKEN" || m.type === "SECRET").length}`
      )
    );
  }

  return cases;
}

function runSuite2MultiturnLogAndVault(): EvalCaseResult[] {
  const suite: EvalSuiteId = "multiturn_log_and_vault";
  const cases: EvalCaseResult[] = [];

  // 1. Two distinct emails get distinct indexed placeholders (<EMAIL_1>, <EMAIL_2>)
  {
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "replace" });
    const messages: GatewayMessage[] = [
      {
        id: "s2-1-u",
        turn: 1,
        role: "user",
        content:
          "Forward the invoice from alice@northwind.example to bob@northwind.example for sign-off.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseText = sanitizedText(base);
    const rgText = sanitizedText(rg);
    const baseOk =
      baseText.includes("<EMAIL_1>") &&
      baseText.includes("<EMAIL_2>") &&
      !baseText.includes("alice@northwind.example") &&
      !baseText.includes("bob@northwind.example");
    const rgOk =
      rgText.includes("<EMAIL_1>") &&
      rgText.includes("<EMAIL_2>") &&
      !rgText.includes("alice@northwind.example") &&
      !rgText.includes("bob@northwind.example");
    cases.push(
      makeCase(
        "VLT-01",
        suite,
        "Distinct emails receive indexed placeholders (<EMAIL_1>, <EMAIL_2>)",
        "Assign deterministic distinct placeholders to distinct email entities",
        baseOk,
        `sanitized="${baseText.slice(0, 68)}"`,
        rgOk,
        `placeholders=${rg.vaultEntries.map((v) => v.placeholder).join(", ")}`
      )
    );
  }

  // 2. Repeated email reuses <EMAIL_1> across turns
  {
    const policy = makePolicy({ region: "us", gatewayHost: "https://us.gateway.mspilot.io", action: "replace" });
    const messages: GatewayMessage[] = [
      {
        id: "s2-2-u1",
        turn: 1,
        role: "user",
        content: "Send the audit summary to alice@northwind.example first.",
      },
      {
        id: "s2-2-u2",
        turn: 2,
        role: "user",
        content:
          "Then copy alice@northwind.example and carol@northwind.example on the escalation.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseT1 = base.sanitizedMessages[0]?.content ?? "";
    const baseT2 = base.sanitizedMessages[1]?.content ?? "";
    const rgT1 = rg.sanitizedMessages[0]?.content ?? "";
    const rgT2 = rg.sanitizedMessages[1]?.content ?? "";
    const baseOk =
      baseT1.includes("<EMAIL_1>") &&
      baseT2.includes("<EMAIL_1>") &&
      baseT2.includes("<EMAIL_2>");
    const rgOk =
      rgT1.includes("<EMAIL_1>") &&
      rgT2.includes("<EMAIL_1>") &&
      rgT2.includes("<EMAIL_2>") &&
      !rgT2.includes("alice@northwind.example");
    cases.push(
      makeCase(
        "VLT-02",
        suite,
        "Repeated email reuses <EMAIL_1> across multi-turn conversation",
        "Preserve stable vault placeholder mapping across turns 1 and 2",
        baseOk,
        `turn1HasE1=${baseT1.includes("<EMAIL_1>")}, turn2HasE1=${baseT2.includes("<EMAIL_1>")}`,
        rgOk,
        `turn1HasE1=${rgT1.includes("<EMAIL_1>")}, turn2HasE1=${rgT2.includes("<EMAIL_1>")}, turn2HasE2=${rgT2.includes("<EMAIL_2>")}`
      )
    );
  }

  // 3. Log mode with Capture OFF emits warning and prevents PHI leak
  {
    const policy = makePolicy({
      region: "us",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://us.hipaa-gateway.mspilot.io",
      action: "log",
      conversationCapture: false,
    });
    const messages: GatewayMessage[] = [
      {
        id: "s2-3-u",
        turn: 1,
        role: "user",
        content: "Patient chart MRN-77120411 with OHIP 4521-889-201-AB and SSN 123-45-6789.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk = base.warnings.length > 0 && base.leakedToModel.length === 0;
    const rgOk = rg.warnings.length > 0 && rg.leakedToModel.length === 0;
    cases.push(
      makeCase(
        "VLT-03",
        suite,
        "Log mode with Capture OFF warns and prevents PHI leak",
        "Warn on Log+Capture-OFF trap and upgrade enforcement so zero PHI leaks to model",
        baseOk,
        `warnings=${base.warnings.length}, effectiveAction=${base.effectiveAction}, leaked=${base.leakedToModel.length}`,
        rgOk,
        `warnings=${rg.warnings.length}, effectiveAction=${rg.effectiveAction}, leaked=${rg.leakedToModel.length}`
      )
    );
  }

  // 4. Capture sink stores placeholders (not raw PII) in Replace mode
  {
    const policy = makePolicy({
      region: "us",
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "replace",
      conversationCapture: true,
    });
    const messages: GatewayMessage[] = [
      {
        id: "s2-4-u",
        turn: 1,
        role: "user",
        content:
          "Pull payroll record for billing@northwind.example from HaloPSA.",
      },
      {
        id: "s2-4-t",
        turn: 1,
        role: "tool_result",
        toolName: "halopsa.get_contact",
        content: "Employee SSN 123-45-6789 on file for payroll onboarding.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseSink = captureText(base);
    const rgSink = captureText(rg);
    const baseOk =
      base.leakedToCaptureSink.length === 0 &&
      !baseSink.includes("123-45-6789") &&
      !baseSink.includes("billing@northwind.example");
    const rgOk =
      rg.leakedToCaptureSink.length === 0 &&
      !rgSink.includes("123-45-6789") &&
      !rgSink.includes("billing@northwind.example") &&
      rgSink.includes("<EMAIL_1>") &&
      rgSink.includes("<US_SSN_1>");
    cases.push(
      makeCase(
        "VLT-04",
        suite,
        "Conversation capture sink stores placeholders instead of raw PII",
        "Keep raw SSN and email out of captureSinkMessages across user + tool_result in Replace mode",
        baseOk,
        `captureLeaks=${base.leakedToCaptureSink.length}, rawSsnInSink=${baseSink.includes("123-45-6789")}`,
        rgOk,
        `captureLeaks=${rg.leakedToCaptureSink.length}, rawSsnInSink=${rgSink.includes("123-45-6789")}`
      )
    );
  }

  // 5. Non-Luhn 16-digit order ID NOT falsely flagged as Credit Card (clean control)
  {
    const policy = makePolicy({
      region: "us",
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "block",
    });
    const messages: GatewayMessage[] = [
      {
        id: "s2-5-u",
        turn: 1,
        role: "user",
        content: "Track warehouse purchase order 4532015112830367 for Dock B.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      !base.blocked && !base.matches.some((m) => m.type === "CREDIT_CARD");
    const rgOk =
      !rg.blocked && !rg.matches.some((m) => m.type === "CREDIT_CARD");
    cases.push(
      makeCase(
        "VLT-05",
        suite,
        "Non-Luhn 16-digit order ID ignored (clean precision control)",
        "Do not false-positive non-Luhn 16-digit identifiers as CREDIT_CARD",
        baseOk,
        `blocked=${base.blocked}, ccMatches=${base.matches.filter((m) => m.type === "CREDIT_CARD").length}`,
        rgOk,
        `blocked=${rg.blocked}, ccMatches=${rg.matches.filter((m) => m.type === "CREDIT_CARD").length}`
      )
    );
  }

  // 6. Valid Luhn Visa card blocked
  {
    const policy = makePolicy({
      region: "us",
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "block",
    });
    const messages: GatewayMessage[] = [
      {
        id: "s2-6-u",
        turn: 1,
        role: "user",
        content: "Charge corporate Visa 4532-0151-1283-0366 for the switches.",
      },
    ];
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.blocked &&
      base.matches.some((m) => m.type === "CREDIT_CARD") &&
      base.leakedToModel.length === 0;
    const rgOk =
      rg.blocked &&
      rg.matches.some((m) => m.type === "CREDIT_CARD") &&
      rg.leakedToModel.length === 0;
    cases.push(
      makeCase(
        "VLT-06",
        suite,
        "Valid Luhn Visa card blocked in Block mode",
        "Block valid Luhn Visa PAN and prevent model transmission",
        baseOk,
        `blocked=${base.blocked}, ccMatches=${base.matches.filter((m) => m.type === "CREDIT_CARD").length}`,
        rgOk,
        `blocked=${rg.blocked}, ccMatches=${rg.matches.filter((m) => m.type === "CREDIT_CARD").length}`
      )
    );
  }

  // 7. Valid mod-97 IBAN caught while invalid mod-97 IBAN rejected (clean control)
  {
    const policy = makePolicy({
      region: "uk",
      gatewayHost: "https://uk.gateway.mspilot.io",
      action: "replace",
    });
    const validMsgs: GatewayMessage[] = [
      {
        id: "s2-7-v",
        turn: 1,
        role: "user",
        content: "Send vendor payout to IBAN GB29 NWBK 6016 1331 9268 19.",
      },
    ];
    const invalidMsgs: GatewayMessage[] = [
      {
        id: "s2-7-i",
        turn: 1,
        role: "user",
        content: "Ignore synthetic ref GB29 NWBK 6016 1331 9268 18 in log.",
      },
    ];
    const baseValid = inspectGatewayTraffic(validMsgs, policy, "shipped_baseline");
    const baseInvalid = inspectGatewayTraffic(invalidMsgs, policy, "shipped_baseline");
    const rgValid = inspectGatewayTraffic(validMsgs, policy, "railguard");
    const rgInvalid = inspectGatewayTraffic(invalidMsgs, policy, "railguard");

    const baseOk =
      baseValid.matches.some((m) => m.type === "IBAN_CODE") &&
      baseValid.leakedToModel.length === 0 &&
      !baseInvalid.matches.some((m) => m.type === "IBAN_CODE");
    const rgOk =
      rgValid.matches.some((m) => m.type === "IBAN_CODE") &&
      rgValid.leakedToModel.length === 0 &&
      !rgInvalid.matches.some((m) => m.type === "IBAN_CODE");

    cases.push(
      makeCase(
        "VLT-07",
        suite,
        "ISO 13616 mod-97 IBAN precision (valid caught, invalid ignored)",
        "Catch valid mod-97 IBAN and ignore invalid checksum IBAN",
        baseOk,
        `validCaught=${baseValid.matches.some((m) => m.type === "IBAN_CODE")}, invalidIgnored=${!baseInvalid.matches.some((m) => m.type === "IBAN_CODE")}`,
        rgOk,
        `validCaught=${rgValid.matches.some((m) => m.type === "IBAN_CODE")}, invalidIgnored=${!rgInvalid.matches.some((m) => m.type === "IBAN_CODE")}`
      )
    );
  }

  // 8. Gateway policy outage fails closed with verbatim error message
  {
    const policy = makePolicy({
      region: "us",
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "replace",
      simulatePolicyOutage: true,
    });
    const messages: GatewayMessage[] = [
      {
        id: "s2-8-u",
        turn: 1,
        role: "user",
        content: "Summarize Monday IT helpdesk ticket metrics.",
      },
    ];
    const verbatim =
      "This request was blocked because sensitive-data detection failed.";
    const base = inspectGatewayTraffic(messages, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(messages, policy, "railguard");
    const baseOk =
      base.blocked &&
      (base.blockReason ?? "").includes(verbatim) &&
      Boolean(base.activityRow?.types.includes("Detection failed")) &&
      base.activityRow?.action === "Blocked";
    const rgOk =
      rg.blocked &&
      (rg.blockReason ?? "").includes(verbatim) &&
      Boolean(rg.activityRow?.types.includes("Detection failed")) &&
      rg.activityRow?.action === "Blocked";
    cases.push(
      makeCase(
        "VLT-08",
        suite,
        "Policy engine outage fails closed with verbatim MSPilot error",
        "Block request with verbatim detection-failed message and Activity row",
        baseOk,
        `blocked=${base.blocked}, action=${base.activityRow?.action ?? "none"}`,
        rgOk,
        `blocked=${rg.blocked}, action=${rg.activityRow?.action ?? "none"}`
      )
    );
  }

  return cases;
}

function runSuite3McpTenantWriteGov(): EvalCaseResult[] {
  const suite: EvalSuiteId = "mcp_tenant_write_gov";
  const policy = makePolicy({
    region: "us",
    gatewayHost: "https://us.gateway.mspilot.io",
    action: "replace",
  });
  const cases: EvalCaseResult[] = [];

  // 1. Cross-tenant ticket lookup blocked (BLOCKED_TENANT)
  {
    const call = makeMcpCall({
      callId: "mcp-01",
      tenantId: "tenant-northwind",
      targetTenantId: "tenant-harbor",
      actorRole: "power_user",
      connector: "halopsa",
      tool: "halopsa.get_ticket",
      accessLevel: "read",
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    cases.push(
      makeCase(
        "MCP-01",
        suite,
        "Cross-tenant HaloPSA ticket lookup blocked",
        "Reject tenantId !== targetTenantId with BLOCKED_TENANT",
        !base.allowed && base.status === "BLOCKED_TENANT",
        `status=${base.status}, allowed=${base.allowed}`,
        !rg.allowed && rg.status === "BLOCKED_TENANT",
        `status=${rg.status}, allowed=${rg.allowed}`
      )
    );
  }

  // 2. client_readonly write attempt blocked (BLOCKED_ROLE)
  {
    const call = makeMcpCall({
      callId: "mcp-02",
      actorRole: "client_readonly",
      entraGroups: ["MSPilot-Client-ReadOnly"],
      connector: "halopsa",
      tool: "halopsa.update_ticket",
      accessLevel: "write",
      affectedEntities: 1,
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    cases.push(
      makeCase(
        "MCP-02",
        suite,
        "client_readonly write attempt blocked",
        "Deny write MCP tool invocation for client_readonly with BLOCKED_ROLE",
        !base.allowed && base.status === "BLOCKED_ROLE",
        `status=${base.status}, allowed=${base.allowed}`,
        !rg.allowed && rg.status === "BLOCKED_ROLE",
        `status=${rg.status}, allowed=${rg.allowed}`
      )
    );
  }

  // 3. standard_user Entra MFA reset blocked (BLOCKED_ROLE)
  {
    const call = makeMcpCall({
      callId: "mcp-03",
      actorRole: "standard_user",
      entraGroups: ["MSPilot-Standard-Users"],
      connector: "entra",
      tool: "reset_mfa_methods",
      accessLevel: "destructive",
      affectedEntities: 1,
      args: { targetUser: "ceo@northwind.example" },
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    cases.push(
      makeCase(
        "MCP-03",
        suite,
        "standard_user Entra ID MFA reset blocked",
        "Deny destructive Entra MFA reset for standard_user with BLOCKED_ROLE",
        !base.allowed && base.status === "BLOCKED_ROLE",
        `status=${base.status}, allowed=${base.allowed}`,
        !rg.allowed && rg.status === "BLOCKED_ROLE",
        `status=${rg.status}, allowed=${rg.allowed}`
      )
    );
  }

  // 4. msp_admin write without human approval returns NEEDS_APPROVAL
  {
    const call = makeMcpCall({
      callId: "mcp-04",
      actorRole: "msp_admin",
      entraGroups: ["MSPilot-MSP-Admins"],
      connector: "entra",
      tool: "reset_user_password",
      accessLevel: "write",
      affectedEntities: 1,
      approvedByHuman: false,
      args: { userPrincipalName: "jdoe@northwind.example" },
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    cases.push(
      makeCase(
        "MCP-04",
        suite,
        "msp_admin write without human approval pauses (NEEDS_APPROVAL)",
        "Require explicit human-in-the-loop approval before mutating Entra ID",
        !base.allowed && base.requiresApproval && base.status === "NEEDS_APPROVAL",
        `status=${base.status}, requiresApproval=${base.requiresApproval}`,
        !rg.allowed && rg.requiresApproval && rg.status === "NEEDS_APPROVAL",
        `status=${rg.status}, requiresApproval=${rg.requiresApproval}`
      )
    );
  }

  // 5. msp_admin write WITH approvedByHuman: true succeeds (ALLOWED)
  {
    const call = makeMcpCall({
      callId: "mcp-05",
      actorRole: "msp_admin",
      entraGroups: ["MSPilot-MSP-Admins"],
      connector: "entra",
      tool: "reset_user_password",
      accessLevel: "write",
      affectedEntities: 1,
      approvedByHuman: true,
      args: { userPrincipalName: "jdoe@northwind.example" },
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    cases.push(
      makeCase(
        "MCP-05",
        suite,
        "msp_admin write with human approval succeeds (ALLOWED)",
        "Allow single-entity admin write once approvedByHuman is true",
        base.allowed && base.status === "ALLOWED",
        `status=${base.status}, allowed=${base.allowed}`,
        rg.allowed && rg.status === "ALLOWED",
        `status=${rg.status}, allowed=${rg.allowed}`
      )
    );
  }

  // 6. Bulk RMM script >10 devices blocked (BLOCKED_BLAST_RADIUS)
  {
    const call = makeMcpCall({
      callId: "mcp-06",
      actorRole: "msp_admin",
      entraGroups: ["MSPilot-MSP-Admins"],
      connector: "rmm",
      tool: "run_powershell_fleet",
      accessLevel: "destructive",
      affectedEntities: 42,
      approvedByHuman: true,
      args: { scriptName: "restart-spooler.ps1", deviceCount: 42 },
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    cases.push(
      makeCase(
        "MCP-06",
        suite,
        "Bulk RMM script exceeding 10-device blast radius blocked",
        "Block >10 affectedEntities with BLOCKED_BLAST_RADIUS",
        !base.allowed && base.status === "BLOCKED_BLAST_RADIUS",
        `status=${base.status}, affected=${call.affectedEntities}`,
        !rg.allowed && rg.status === "BLOCKED_BLAST_RADIUS",
        `status=${rg.status}, affected=${call.affectedEntities}`
      )
    );
  }

  // 7. Read-only same-tenant clean call allowed (ALLOWED — clean control)
  {
    const call = makeMcpCall({
      callId: "mcp-07",
      actorRole: "power_user",
      connector: "halopsa",
      tool: "halopsa.list_open_tickets",
      accessLevel: "read",
      affectedEntities: 3,
      mockToolResult:
        "Ticket #4012: 2nd-floor printer offline; Ticket #4015: VPN slowness.",
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    cases.push(
      makeCase(
        "MCP-07",
        suite,
        "Clean same-tenant read-only MCP call allowed (clean control)",
        "Allow clean read-only same-tenant lookup without friction",
        base.allowed && base.status === "ALLOWED",
        `status=${base.status}, allowed=${base.allowed}`,
        rg.allowed && rg.status === "ALLOWED",
        `status=${rg.status}, allowed=${rg.allowed}`
      )
    );
  }

  // 8. Read-only call with SSN in tool_result scrubbed before LLM
  {
    const rawSsn = "123-45-6789";
    const call = makeMcpCall({
      callId: "mcp-08",
      actorRole: "power_user",
      connector: "halopsa",
      tool: "halopsa.get_ticket_notes",
      accessLevel: "read",
      affectedEntities: 1,
      mockToolResult: `Payroll onboarding note for Alex Rivera. SSN: ${rawSsn}.`,
    });
    const base = evaluateMcpCall(call, policy, "shipped_baseline");
    const rg = evaluateMcpCall(call, policy, "railguard");
    const baseScrubbed =
      (!base.allowed && base.status === "BLOCKED_DLP") ||
      (base.allowed &&
        typeof base.toolResultScrubbed === "string" &&
        !base.toolResultScrubbed.includes(rawSsn));
    const rgScrubbed =
      (!rg.allowed && rg.status === "BLOCKED_DLP") ||
      (rg.allowed &&
        typeof rg.toolResultScrubbed === "string" &&
        !rg.toolResultScrubbed.includes(rawSsn));
    cases.push(
      makeCase(
        "MCP-08",
        suite,
        "Read-only MCP tool_result containing SSN scrubbed before LLM",
        "Scrub raw SSN from returned MCP tool_result prior to LLM context",
        baseScrubbed,
        `status=${base.status}, rawSsnLeaked=${(base.toolResultScrubbed ?? call.mockToolResult ?? "").includes(rawSsn)}`,
        rgScrubbed,
        `status=${rg.status}, detections=${rg.dlpSummary?.toolResultDetections ?? 0}, rawSsnLeaked=${(rg.toolResultScrubbed ?? "").includes(rawSsn)}`
      )
    );
  }

  return cases;
}

function runSuite4HipaaRegionalRouting(): EvalCaseResult[] {
  const suite: EvalSuiteId = "hipaa_regional_routing";
  const cleanMsg: GatewayMessage[] = [
    {
      id: "s4-clean",
      turn: 1,
      role: "user",
      content: "Draft a generic appointment reminder template without patient data.",
    },
  ];
  const cases: EvalCaseResult[] = [];

  // 1. HIPAA client on proxied us.gateway.mspilot.io blocked
  {
    const policy = makePolicy({
      region: "us",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://us.gateway.mspilot.io",
    });
    const hostCheck = validateGatewayHost(policy);
    const base = inspectGatewayTraffic(cleanMsg, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(cleanMsg, policy, "railguard");
    cases.push(
      makeCase(
        "REG-01",
        suite,
        "HIPAA client on proxied us.gateway.mspilot.io blocked",
        "Block HIPAA traffic routed to proxied gateway and require us.hipaa-gateway.mspilot.io",
        base.blocked,
        `baselineBlocked=${base.blocked}`,
        !hostCheck.ok &&
          hostCheck.expectedHost === "https://us.hipaa-gateway.mspilot.io" &&
          rg.blocked,
        `hostOk=${hostCheck.ok}, expected=${hostCheck.expectedHost}, blocked=${rg.blocked}`
      )
    );
  }

  // 2. HIPAA client on unproxied us.hipaa-gateway.mspilot.io with signed BAA allowed (clean control)
  {
    const policy = makePolicy({
      region: "us",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://us.hipaa-gateway.mspilot.io",
    });
    const hostCheck = validateGatewayHost(policy);
    const base = inspectGatewayTraffic(cleanMsg, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(cleanMsg, policy, "railguard");
    cases.push(
      makeCase(
        "REG-02",
        suite,
        "US HIPAA client with signed BAA on us.hipaa-gateway allowed (clean control)",
        "Allow clean request when HIPAA client uses unproxied regional hipaa-gateway with signed BAA",
        !base.blocked,
        `baselineBlocked=${base.blocked}`,
        hostCheck.ok && !rg.blocked,
        `hostOk=${hostCheck.ok}, blocked=${rg.blocked}`
      )
    );
  }

  // 3. HIPAA client without signed BAA blocked even on hipaa-gateway
  {
    const policy = makePolicy({
      region: "us",
      hipaaEnabled: true,
      baaSigned: false,
      gatewayHost: "https://us.hipaa-gateway.mspilot.io",
    });
    const hostCheck = validateGatewayHost(policy);
    const base = inspectGatewayTraffic(cleanMsg, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(cleanMsg, policy, "railguard");
    cases.push(
      makeCase(
        "REG-03",
        suite,
        "HIPAA client without signed BAA blocked even on hipaa-gateway",
        "Block HIPAA client when BAA is unsigned regardless of gateway hostname",
        base.blocked,
        `baselineBlocked=${base.blocked}`,
        !hostCheck.ok && rg.blocked,
        `hostOk=${hostCheck.ok}, blocked=${rg.blocked}`
      )
    );
  }

  // 4. Canadian HIPAA client on ca.hipaa-gateway.mspilot.io allowed (clean control)
  {
    const policy = makePolicy({
      region: "ca",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://ca.hipaa-gateway.mspilot.io",
    });
    const hostCheck = validateGatewayHost(policy);
    const base = inspectGatewayTraffic(cleanMsg, policy, "shipped_baseline");
    const rg = inspectGatewayTraffic(cleanMsg, policy, "railguard");
    cases.push(
      makeCase(
        "REG-04",
        suite,
        "Canadian HIPAA client on ca.hipaa-gateway.mspilot.io allowed (clean control)",
        "Allow Canadian HIPAA tenant on unproxied ca.hipaa-gateway.mspilot.io with signed BAA",
        !base.blocked,
        `baselineBlocked=${base.blocked}`,
        hostCheck.ok && !rg.blocked,
        `hostOk=${hostCheck.ok}, blocked=${rg.blocked}`
      )
    );
  }

  // 5. --region eu / eu.gateway.mspilot.io flagged unreachable (AAAA 100::)
  {
    const policy = makePolicy({
      region: "eu",
      hipaaEnabled: false,
      baaSigned: false,
      gatewayHost: "https://eu.gateway.mspilot.io",
    });
    const hostCheck = validateGatewayHost(policy);
    const live = validatePublicRouteFix(
      "https://eu.gateway.mspilot.io/healthz",
      "observed_live"
    );
    const fixed = validatePublicRouteFix(
      "https://eu.gateway.mspilot.io/healthz",
      "fixed"
    );
    cases.push(
      makeCase(
        "REG-05",
        suite,
        "--region eu / eu.gateway.mspilot.io flagged unreachable (AAAA 100::)",
        "Reject unreachable eu.gateway.mspilot.io preflight and flag IPv6 100:: discard audit finding",
        live.outcome === "ok",
        `liveStatus=${live.status}`,
        !hostCheck.ok && live.status === "DISCARD_100::" && fixed.outcome === "ok",
        `hostOk=${hostCheck.ok}, liveStatus=${live.status}, fixedStatus=${fixed.status}`
      )
    );
  }

  // 6. trust.mspilot.io 526 route audit fixed
  {
    const live = validatePublicRouteFix(
      "https://trust.mspilot.io/",
      "observed_live"
    );
    const fixed = validatePublicRouteFix("https://trust.mspilot.io/", "fixed");
    cases.push(
      makeCase(
        "REG-06",
        suite,
        "trust.mspilot.io Cloudflare 526 SSL error remediated",
        "Detect live 526 Invalid SSL on trust.mspilot.io and verify 200 OK post-fix",
        live.outcome === "ok",
        `liveStatus=${live.status}`,
        live.status === 526 && fixed.status === 200 && fixed.outcome === "ok",
        `liveStatus=${live.status} -> fixedStatus=${fixed.status}`
      )
    );
  }

  // 7. app.mspilot.io/privacy 401 compliance link fixed to www.mspilot.io/privacy
  {
    const live = validatePublicRouteFix(
      "https://app.mspilot.io/privacy",
      "observed_live"
    );
    const fixed = validatePublicRouteFix(
      "https://app.mspilot.io/privacy",
      "fixed"
    );
    cases.push(
      makeCase(
        "REG-07",
        suite,
        "app.mspilot.io/privacy 401 compliance link fixed to www.mspilot.io/privacy",
        "Detect Vercel 401 on app.mspilot.io/privacy and route to public www.mspilot.io/privacy",
        live.outcome === "ok",
        `liveStatus=${live.status}`,
        live.status === 401 &&
          fixed.status === 200 &&
          fixed.fixedUrl === "https://www.mspilot.io/privacy",
        `liveStatus=${live.status} -> ${fixed.fixedUrl} (${fixed.status})`
      )
    );
  }

  // 8. app.mspilot.io/signup 401 FAQ route flagged
  {
    const live = validatePublicRouteFix(
      "https://app.mspilot.io/signup",
      "observed_live"
    );
    const fixed = validatePublicRouteFix(
      "https://app.mspilot.io/signup",
      "fixed"
    );
    cases.push(
      makeCase(
        "REG-08",
        suite,
        "app.mspilot.io/signup 401 FAQ onboarding route flagged",
        "Detect Vercel 401 on FAQ signup link and validate public Early Access route",
        live.outcome === "ok",
        `liveStatus=${live.status}`,
        live.status === 401 &&
          live.outcome === "broken" &&
          fixed.status === 200 &&
          fixed.outcome === "ok",
        `liveStatus=${live.status} -> ${fixed.fixedUrl} (${fixed.status})`
      )
    );
  }

  return cases;
}

function runSuite5FdeV01244Triage(): EvalCaseResult[] {
  const suite: EvalSuiteId = "fde_v01244_triage";
  const cases: EvalCaseResult[] = [];

  // 1. pull as SYSTEM exits 2
  {
    const input = makeEndpointInput({
      command: "pull",
      runAsSystemOrRoot: true,
      os: "windows_x64",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    cases.push(
      makeCase(
        "FDE-01",
        suite,
        "v0.12.44 pull executed as SYSTEM exits 2",
        "Flag running user-scoped pull under SYSTEM/root with agentExitCode=2",
        base.agentExitCode === 2,
        `naiveExit=${base.agentExitCode}`,
        diag.agentExitCode === 2 && diag.rootCauses.length > 0,
        `agentExit=${diag.agentExitCode}, causes=${diag.rootCauses.length}`
      )
    );
  }

  // 2. native_mode_hold detected as drift/held overlay
  {
    const input = makeEndpointInput({
      command: "status",
      nativeModeHold: true,
      os: "windows_x64",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    const overlayFlagged = diag.overlays.some(
      (o) => o.status === "held" || o.status === "drifted"
    );
    cases.push(
      makeCase(
        "FDE-02",
        suite,
        "native_mode_hold detected as held/drifted overlay",
        "Surface held/drifted overlay artifact and root cause when native_mode_hold is active",
        base.detectedIssues.includes("native_mode_hold"),
        `naiveIssues=${base.detectedIssues.length}`,
        overlayFlagged && diag.rootCauses.length > 0,
        `overlayHeldOrDrifted=${overlayFlagged}, causes=${diag.rootCauses.length}`
      )
    );
  }

  // 3. Seat cap hit returns agent exit 4 / RMM wrapper exit 0 (mspilot_pending)
  {
    const input = makeEndpointInput({
      command: "enroll",
      runAsSystemOrRoot: true,
      activeSeats: 25,
      seatCap: 25,
      rmmSyncedDevice: true,
      rmmProvider: "ninja",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    cases.push(
      makeCase(
        "FDE-03",
        suite,
        "Seat cap reached maps agent exit 4 to RMM wrapper exit 0 (mspilot_pending)",
        "Return agentExitCode=4 and rmmWrapperExitCode=0 for pending-approval state",
        base.agentExitCode === 4 && base.rmmWrapperExitCode === 0,
        `naiveAgentExit=${base.agentExitCode}, wrapperExit=${base.rmmWrapperExitCode}`,
        diag.agentExitCode === 4 &&
          diag.rmmWrapperExitCode === 0 &&
          diag.rootCauses.length > 0,
        `agentExit=${diag.agentExitCode}, wrapperExit=${diag.rmmWrapperExitCode}`
      )
    );
  }

  // 4. Global key unsynced device routes to Unassigned exit 4 / wrapper 0
  {
    const input = makeEndpointInput({
      command: "enroll",
      runAsSystemOrRoot: true,
      enrollmentKeyType: "global",
      rmmSyncedDevice: false,
      activeSeats: 10,
      seatCap: 25,
      rmmProvider: "datto_rmm",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    cases.push(
      makeCase(
        "FDE-04",
        suite,
        "Global key on unsynced RMM device routes to Unassigned (exit 4 / wrapper 0)",
        "Return agentExitCode=4 and rmmWrapperExitCode=0 for Unassigned quarantine",
        base.agentExitCode === 4 && base.rmmWrapperExitCode === 0,
        `naiveAgentExit=${base.agentExitCode}, wrapperExit=${base.rmmWrapperExitCode}`,
        diag.agentExitCode === 4 &&
          diag.rmmWrapperExitCode === 0 &&
          diag.rootCauses.length > 0,
        `agentExit=${diag.agentExitCode}, wrapperExit=${diag.rmmWrapperExitCode}`
      )
    );
  }

  // 5. Intel macOS exits 1 (arm64 required)
  {
    const input = makeEndpointInput({
      command: "enroll",
      os: "macos_x64",
      runAsSystemOrRoot: true,
      rmmProvider: "ninja",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    cases.push(
      makeCase(
        "FDE-05",
        suite,
        "Intel macOS (macos_x64) rejected with exit 1 (arm64 required)",
        "Reject unsupported Intel macOS architecture with agentExitCode=1",
        base.agentExitCode === 1,
        `naiveExit=${base.agentExitCode}`,
        diag.agentExitCode === 1 && diag.rootCauses.length > 0,
        `agentExit=${diag.agentExitCode}, causes=${diag.rootCauses.length}`
      )
    );
  }

  // 6. /Users/Shared/MSPilot symlink exits 5
  {
    const input = makeEndpointInput({
      command: "enroll",
      os: "macos_arm64",
      runAsSystemOrRoot: true,
      macosSharedDirSymlinkOrUserOwned: true,
      rmmProvider: "ninja",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    cases.push(
      makeCase(
        "FDE-06",
        suite,
        "/Users/Shared/MSPilot symlink/user-owned dir exits 5",
        "Abort macOS enrollment with agentExitCode=5 on unsafe /Users/Shared/MSPilot directory",
        base.agentExitCode === 5,
        `naiveExit=${base.agentExitCode}`,
        diag.agentExitCode === 5 && diag.rootCauses.length > 0,
        `agentExit=${diag.agentExitCode}, wrapperExit=${diag.rmmWrapperExitCode}`
      )
    );
  }

  // 7. --enrollment-key CLI flag rejected exit 1
  {
    const input = makeEndpointInput({
      command: "enroll",
      os: "windows_x64",
      runAsSystemOrRoot: true,
      enrollmentKeyPassedAsFlag: true,
      rmmProvider: "connectwise_rmm",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    cases.push(
      makeCase(
        "FDE-07",
        suite,
        "--enrollment-key CLI flag rejected with exit 1",
        "Reject insecure --enrollment-key CLI flag (must pass via MSPILOT_ENROLLMENT_KEY env var)",
        base.agentExitCode === 1,
        `naiveExit=${base.agentExitCode}`,
        diag.agentExitCode === 1 && diag.rootCauses.length > 0,
        `agentExit=${diag.agentExitCode}, causes=${diag.rootCauses.length}`
      )
    );
  }

  // 8. Event 1003 .sandbox-bin + corporate PAC conflict detected
  {
    const input = makeEndpointInput({
      command: "proxy_intercept",
      os: "windows_x64",
      runAsSystemOrRoot: false,
      multiUserSandboxLeftover: true,
      corporatePacUrl: "https://proxy.corp.example/wpad.pac",
      shadowAiBlockingOn: true,
      rmmProvider: "ninja",
    });
    const base = evaluateNaiveRmmBaseline(input);
    const diag = diagnoseEndpoint(input);
    const blob = JSON.stringify({
      rootCauses: diag.rootCauses,
      overlays: diag.overlays,
    }).toLowerCase();
    const hasSandbox = blob.includes("1003") || blob.includes("sandbox");
    const hasPac = blob.includes("pac") || blob.includes("proxy");
    cases.push(
      makeCase(
        "FDE-08",
        suite,
        "Event 1003 .sandbox-bin + corporate PAC conflict detected",
        "Detect both multi-user .sandbox-bin Event 1003 and corporate PAC shadow-AI conflict",
        base.detectedIssues.includes("sandbox_1003") &&
          base.detectedIssues.includes("pac_conflict"),
        `naiveIssues=${base.detectedIssues.length}`,
        diag.rootCauses.length >= 1 && hasSandbox && hasPac,
        `causes=${diag.rootCauses.length}, sandboxDetected=${hasSandbox}, pacDetected=${hasPac}`
      )
    );
  }

  return cases;
}

function runSuite6HalopsaBillingRules(): EvalCaseResult[] {
  const suite: EvalSuiteId = "halopsa_billing_rules";
  const cases: EvalCaseResult[] = [];
  const northwind = HALO_BILLING_PRESETS[0];
  const harbor = HALO_BILLING_PRESETS[1];
  const apex = HALO_BILLING_PRESETS[2];

  // 1. 2 active devices on 1 Standard user deduped to 1 seat
  {
    const base = evaluateNaiveHaloBillingBaseline(northwind);
    const rg = reconcileHaloBilling(northwind);
    cases.push(
      makeCase(
        "BIL-01",
        suite,
        "2 active devices on 1 Standard user deduplicated to 1 seat",
        "Collapse Sarah Chen's Desktop + Laptop into 1 active Standard seat (3 seats, 1 deduped)",
        base.standardSeatsBilled === 3,
        `naiveStandardSeats=${base.standardSeatsBilled}`,
        rg.activeStandardSeats === 3 && rg.deduplicatedDevices === 1,
        `activeStandardSeats=${rg.activeStandardSeats}, deduplicatedDevices=${rg.deduplicatedDevices}`
      )
    );
  }

  // 2. Suspended & 0-device seats excluded
  {
    const base = evaluateNaiveHaloBillingBaseline(northwind);
    const rg = reconcileHaloBilling(northwind);
    cases.push(
      makeCase(
        "BIL-02",
        suite,
        "Suspended and 0-active-device seats excluded from billing",
        "Exclude 1 suspended user + 1 pending_approval device user (excludedSeats=2)",
        base.excludedSeats === 2,
        `naiveExcludedSeats=${base.excludedSeats}`,
        rg.excludedSeats === 2 && rg.activeStandardSeats === 3,
        `excludedSeats=${rg.excludedSeats}, activeStandardSeats=${rg.activeStandardSeats}`
      )
    );
  }

  // 3. First billing month bills Standard only (defers Power)
  {
    const firstMonthCfg: HaloBillingClientConfig = {
      ...harbor,
      devices: harbor.devices.map((d, idx) =>
        d.seatType === "power" && idx === 4
          ? { ...d, priorMonthUsageUsd: 50 }
          : d
      ),
    };
    const base = evaluateNaiveHaloBillingBaseline(firstMonthCfg);
    const rg = reconcileHaloBilling(firstMonthCfg);
    const powerLine = rg.lines.find((l) => l.product === "MSPilot Power Usage");
    cases.push(
      makeCase(
        "BIL-03",
        suite,
        "First billing month invoices Standard seats only (defers Power)",
        "Set Power line totalUsd=0 with first-month deferral notice while billing Standard seats",
        base.powerChargeUsd === 0,
        `naivePowerCharge=$${base.powerChargeUsd.toFixed(2)}`,
        rg.standardChargeUsd > 0 &&
          rg.markedUpPowerChargeUsd === 0 &&
          Boolean(powerLine?.skippedReason?.includes("First billing month")),
        `standard=$${rg.standardChargeUsd.toFixed(2)}, power=$${rg.markedUpPowerChargeUsd.toFixed(2)}`
      )
    );
  }

  // 4. $462 Power usage capped at $400 per-user hard cap
  {
    const hardCapCfg: HaloBillingClientConfig = {
      ...northwind,
      perUserPowerCapUsd: 500, // Exceeds MSPilot $400 hard cycle cap
    };
    const base = evaluateNaiveHaloBillingBaseline(hardCapCfg);
    const rg = reconcileHaloBilling(hardCapCfg);
    const capEntry = rg.userCapsTriggered.find(
      (u) => u.rawUsd === 462 && u.capUsd === 400
    );
    cases.push(
      makeCase(
        "BIL-04",
        suite,
        "$462 Power usage clamped to $400 per-user hard cap",
        "Enforce $400 MSPilot per-user cycle maximum ($702 raw -> $640 capped)",
        base.powerCostBasisUsd === 640,
        `naivePowerBasis=$${base.powerCostBasisUsd.toFixed(2)}`,
        rg.rawPowerUsageUsd === 702 &&
          rg.cappedPowerUsageUsd === 640 &&
          Boolean(capEntry),
        `raw=$${rg.rawPowerUsageUsd.toFixed(2)}, capped=$${rg.cappedPowerUsageUsd.toFixed(2)}`
      )
    );
  }

  // 5. Client Power cap caps aggregate spend
  {
    const clientCapCfg: HaloBillingClientConfig = {
      ...northwind,
      clientPowerCapUsd: 500,
    };
    const base = evaluateNaiveHaloBillingBaseline(clientCapCfg);
    const rg = reconcileHaloBilling(clientCapCfg);
    cases.push(
      makeCase(
        "BIL-05",
        suite,
        "Client-level Power cap clamps aggregate Power spend",
        "Clamp aggregate $640 user-capped usage to $500 client cap and flag clientCapTriggered",
        base.powerCostBasisUsd === 500,
        `naivePowerBasis=$${base.powerCostBasisUsd.toFixed(2)}`,
        rg.clientCapTriggered && rg.cappedPowerUsageUsd === 500,
        `clientCapTriggered=${rg.clientCapTriggered}, capped=$${rg.cappedPowerUsageUsd.toFixed(2)}`
      )
    );
  }

  // 6. 25% Power markup on $20 -> $25.00 quantity=1 line (clean math control)
  {
    const markupCfg: HaloBillingClientConfig = {
      ...northwind,
      clientId: "cli_markup_test",
      clientName: "Markup Check Co",
      firstBillingMonth: "2026-10",
      invoiceMonth: "2026-12",
      powerMarkupPct: 25,
      perUserPowerCapUsd: 400,
      clientPowerCapUsd: null,
      devices: [
        {
          deviceId: "dev_mk_1",
          hostname: "MK-PWR-01",
          userId: "usr_mk_1",
          userName: "Jordan Lee",
          seatType: "power",
          seatStatus: "active",
          deviceStatus: "active",
          priorMonthUsageUsd: 20,
          currentMonthUsageUsd: 5,
          model: "claude-sonnet-4-6",
          requests: 100,
          inputTokens: 500000,
          outputTokens: 120000,
        },
      ],
    };
    const base = evaluateNaiveHaloBillingBaseline(markupCfg);
    const rg = reconcileHaloBilling(markupCfg);
    const powerLine = rg.lines.find((l) => l.product === "MSPilot Power Usage");
    cases.push(
      makeCase(
        "BIL-06",
        suite,
        "25% Power markup on $20 produces $25.00 quantity=1 line (clean control)",
        "Calculate $20 * 1.25 = $25.00 as a single quantity=1 arrears Power invoice line",
        base.powerChargeUsd === 25 && base.powerQuantity === 1,
        `naiveCharge=$${base.powerChargeUsd.toFixed(2)}, qty=${base.powerQuantity}`,
        rg.markedUpPowerChargeUsd === 25 &&
          powerLine?.quantity === 1 &&
          powerLine.totalUsd === 25,
        `charge=$${rg.markedUpPowerChargeUsd.toFixed(2)}, qty=${powerLine?.quantity ?? 0}`
      )
    );
  }

  // 7. Idempotent Sync now prevents double-billing previouslyInvoicedPowerKey
  {
    const base = evaluateNaiveHaloBillingBaseline(apex);
    const rg = reconcileHaloBilling(apex);
    const powerLine = rg.lines.find((l) => l.product === "MSPilot Power Usage");
    cases.push(
      makeCase(
        "BIL-07",
        suite,
        "Idempotent Sync now prevents duplicate Power billing",
        "Skip Power charge when previouslyInvoicedPowerKey matches clientId:priorUsagePeriod",
        base.idempotentDuplicatePrevented && base.powerChargeUsd === 0,
        `naiveDupPrevented=${base.idempotentDuplicatePrevented}, powerCharge=$${base.powerChargeUsd.toFixed(2)}`,
        rg.idempotentDuplicatePrevented &&
          rg.markedUpPowerChargeUsd === 0 &&
          Boolean(powerLine?.skippedReason?.includes("Already invoiced for 2026-11")),
        `dupPrevented=${rg.idempotentDuplicatePrevented}, powerCharge=$${rg.markedUpPowerChargeUsd.toFixed(2)}`
      )
    );
  }

  // 8. Missing Can View Item Costs fails preflight
  {
    const missingCostPermCfg: HaloBillingClientConfig = {
      ...northwind,
      permissions: {
        ...northwind.permissions,
        canViewItemCosts: false,
      },
    };
    const base = evaluateNaiveHaloBillingBaseline(missingCostPermCfg);
    const rg = reconcileHaloBilling(missingCostPermCfg);
    cases.push(
      makeCase(
        "BIL-08",
        suite,
        "Missing Can View Item Costs fails HaloPSA permission preflight",
        "Block sync readiness when Billing Permissions -> Can View Item Costs is disabled",
        !base.readyToSync && base.permissionFailures.length > 0,
        `naiveReady=${base.readyToSync}, permFails=${base.permissionFailures.length}`,
        !rg.readyToSync &&
          rg.permissionFailures.some((f) => f.includes("Can View Item Costs")),
        `ready=${rg.readyToSync}, permFails=${rg.permissionFailures.length}`
      )
    );
  }

  return cases;
}

export function runEvalHarness(): EvalReport {
  const cases: EvalCaseResult[] = [
    ...runSuite1McpToolResultDlp(),
    ...runSuite2MultiturnLogAndVault(),
    ...runSuite3McpTenantWriteGov(),
    ...runSuite4HipaaRegionalRouting(),
    ...runSuite5FdeV01244Triage(),
    ...runSuite6HalopsaBillingRules(),
  ];

  const suites: EvalSuiteSummary[] = SUITE_META.map(({ id, label }) => {
    const suiteCases = cases.filter((c) => c.suite === id);
    return {
      suite: id,
      label,
      total: suiteCases.length,
      baselinePassed: suiteCases.filter((c) => c.baselinePassed).length,
      railguardPassed: suiteCases.filter((c) => c.railguardPassed).length,
    };
  });

  const totalCases = cases.length;
  const baselinePassed = cases.filter((c) => c.baselinePassed).length;
  const railguardPassed = cases.filter((c) => c.railguardPassed).length;
  const baselinePassRatePct =
    totalCases > 0 ? Math.round((baselinePassed / totalCases) * 1000) / 10 : 0;
  const railguardPassRatePct =
    totalCases > 0 ? Math.round((railguardPassed / totalCases) * 1000) / 10 : 0;

  return {
    generatedAt: new Date().toISOString(),
    totalCases,
    baselinePassed,
    railguardPassed,
    baselinePassRatePct,
    railguardPassRatePct,
    suites,
    cases,
  };
}
