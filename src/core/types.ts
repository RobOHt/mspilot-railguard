export type RegionCode = "us" | "ca" | "uk" | "au" | "eu";

export type DlpAction = "off" | "log" | "replace" | "block";

export type SensitiveEntityType =
  | "CREDIT_CARD"
  | "US_SSN"
  | "CA_SIN"
  | "EMAIL_ADDRESS"
  | "IBAN_CODE"
  | "SECRET"
  | "HIPAA_PHI"
  | "MSPILOT_TOKEN";

export type MessageRole = "user" | "tool_result" | "assistant" | "system";

export interface GatewayMessage {
  id: string;
  turn: number;
  role: MessageRole;
  toolName?: string;
  content: string;
}

export interface DlpMatch {
  type: SensitiveEntityType;
  subtype: string;
  rawPreview: string;
  start: number;
  end: number;
  messageId: string;
  role: MessageRole;
  placeholder: string;
  validChecksum?: boolean;
}

export interface DlpPolicyConfig {
  tenantId: string;
  tenantName: string;
  region: RegionCode;
  hipaaEnabled: boolean;
  baaSigned: boolean;
  gatewayHost: string;
  action: DlpAction;
  conversationCapture: boolean;
  simulatePolicyOutage?: boolean;
}

export interface ActivityRow {
  timestamp: string;
  device: string;
  app: "Claude Desktop" | "ChatGPT" | "Claude Code" | "Codex";
  types: string[];
  action: "Blocked" | "Replaced" | "Logged" | "Allowed";
  layer: "user_message" | "tool_result" | "gateway_routing" | "policy_engine";
}

export interface DlpInspectionResult {
  engine: "shipped_baseline" | "railguard";
  effectiveAction: DlpAction;
  blocked: boolean;
  blockReason?: string;
  warnings: string[];
  matches: DlpMatch[];
  leakedToModel: DlpMatch[];
  leakedToCaptureSink: DlpMatch[];
  sanitizedMessages: GatewayMessage[];
  captureSinkMessages: GatewayMessage[];
  vaultEntries: Array<{ placeholder: string; type: SensitiveEntityType; maskedValue: string }>;
  activityRow: ActivityRow | null;
}

export type McpAccessLevel = "read" | "write" | "destructive";

export interface McpToolCallRequest {
  callId: string;
  tenantId: string;
  targetTenantId: string;
  actorEmail: string;
  actorRole: "standard_user" | "power_user" | "msp_admin" | "client_readonly";
  entraGroups: string[];
  connector: string;
  tool: string;
  accessLevel: McpAccessLevel;
  affectedEntities: number;
  args: Record<string, unknown>;
  approvedByHuman?: boolean;
  mockToolResult?: string;
}

export interface McpGovernanceDecision {
  allowed: boolean;
  requiresApproval: boolean;
  status: "ALLOWED" | "NEEDS_APPROVAL" | "BLOCKED_TENANT" | "BLOCKED_ROLE" | "BLOCKED_BLAST_RADIUS" | "BLOCKED_HIPAA_ROUTE" | "BLOCKED_DLP";
  reason: string;
  toolResultScrubbed?: string;
  dlpSummary?: {
    toolResultDetections: number;
    leakedIfBaseline: number;
    blockedOrMaskedByRailguard: number;
  };
  auditEntry: {
    timestamp: string;
    callId: string;
    tenantId: string;
    targetTenantId: string;
    actorEmail: string;
    connector: string;
    tool: string;
    decision: string;
    dlpTypes: string[];
  };
}

export interface GatewayScenario {
  id: string;
  title: string;
  badge: string;
  summary: string;
  device: string;
  app: "Claude Desktop" | "ChatGPT" | "Claude Code" | "Codex";
  policy: DlpPolicyConfig;
  messages: GatewayMessage[];
  mcpCall?: McpToolCallRequest;
}

// --- Tab 2: FDE Endpoint & Fleet Triage (v0.12.44) ---

export type EndpointOs = "windows_x64" | "macos_arm64" | "macos_x64" | "linux_x64";
export type RmmProvider =
  | "ninja"
  | "connectwise_rmm"
  | "datto_rmm"
  | "level_io"
  | "immybot"
  | "syncro"
  | "n_sight"
  | "none";

export interface EndpointDiagnosticInput {
  hostname: string;
  clientName: string;
  os: EndpointOs;
  rmmProvider: RmmProvider;
  command: "enroll" | "pull" | "apply" | "status" | "proxy_intercept";
  runAsSystemOrRoot: boolean;
  powershell32BitWow64: boolean;
  region: RegionCode;
  gatewayUrl: string;
  hipaaClient: boolean;
  baaSigned: boolean;
  enrollmentKeyType: "client" | "global";
  enrollmentKeyPassedAsFlag: boolean;
  rmmSyncedDevice: boolean;
  activeSeats: number;
  seatCap: number;
  nativeModeHold: boolean;
  corporatePacUrl: string | null;
  shadowAiBlockingOn: boolean;
  multiUserSandboxLeftover: boolean;
  macosSharedDirSymlinkOrUserOwned: boolean;
  agentVersion: string;
}

export interface EndpointOverlayArtifact {
  app: string;
  path: string;
  status: "managed" | "drifted" | "held" | "conflict";
  snippet: string;
}

export interface EndpointDiagnosis {
  agentExitCode: 0 | 1 | 2 | 3 | 4 | 5;
  rmmWrapperExitCode: 0 | 1 | 2 | 3 | 5;
  statusLabel: string;
  severity: "ok" | "warning" | "critical";
  rootCauses: Array<{
    code: string;
    title: string;
    evidence: string;
    remediation: string;
  }>;
  overlays: EndpointOverlayArtifact[];
  remediationCommands: string[];
  customerSlackUpdate: string;
}

export interface FdeIncidentTicket {
  id: string;
  channel: string;
  reportedBy: string;
  reportedAt: string;
  vagueReport: string;
  input: EndpointDiagnosticInput;
}

// --- Tab 3: HaloPSA Billing & Seat Reconciler ---

export interface DeviceSeatRecord {
  deviceId: string;
  hostname: string;
  userId: string;
  userName: string;
  seatType: "standard" | "power";
  seatStatus: "active" | "suspended";
  deviceStatus: "active" | "disabled" | "pending_approval";
  priorMonthUsageUsd: number;
  currentMonthUsageUsd: number;
  model: string;
  requests: number;
  inputTokens: number;
  outputTokens: number;
}

export interface HaloPermissionState {
  clientsReadOnly: boolean;
  usersReadOnly: boolean;
  allowAllClients: boolean;
  itemsReadModify: boolean;
  billingDetailsReadModify: boolean;
  invoicesReadCreateModify: boolean;
  contractsReadModify: boolean;
  canViewItemPrices: boolean;
  canViewItemCosts: boolean;
  appBillingScopes: boolean;
}

export interface HaloBillingClientConfig {
  clientId: string;
  clientName: string;
  region: RegionCode;
  currency: "USD" | "CAD";
  firstBillingMonth: string; // YYYY-MM
  invoiceMonth: string; // YYYY-MM
  hoursSinceMonthEnd: number;
  standardSeatPriceUsd: number;
  standardBillingMode: "bill_customer" | "included";
  powerBillingMode: "bill_customer" | "included";
  powerMarkupPct: number;
  perUserPowerCapUsd: number;
  clientPowerCapUsd: number | null;
  mspilotCreatesInvoices: boolean;
  syncPaused: boolean;
  previouslyInvoicedPowerKey: string | null;
  permissions: HaloPermissionState;
  devices: DeviceSeatRecord[];
}

export interface HaloInvoiceLine {
  product: "MSPilot Standard Seats" | "MSPilot Power Usage";
  quantity: number;
  unitPriceUsd: number;
  totalUsd: number;
  description: string;
  skippedReason?: string;
}

export interface HaloBillingReconciliation {
  readyToSync: boolean;
  invoiceDate: string;
  priorUsagePeriod: string;
  settlementReady: boolean;
  activeStandardSeats: number;
  deduplicatedDevices: number;
  excludedSeats: number;
  activePowerSeats: number;
  rawPowerUsageUsd: number;
  cappedPowerUsageUsd: number;
  userCapsTriggered: Array<{ userName: string; rawUsd: number; capUsd: number }>;
  clientCapTriggered: boolean;
  markedUpPowerChargeUsd: number;
  standardChargeUsd: number;
  totalInvoiceUsd: number;
  mspGrossMarginUsd: number;
  idempotentDuplicatePrevented: boolean;
  permissionFailures: string[];
  warnings: string[];
  lines: HaloInvoiceLine[];
  csvStatement: string;
}

// --- Tab 4: Live Public Surface Audit & 48-Case Eval Harness ---

export interface LiveSurfaceFinding {
  id: string;
  severity: "critical" | "high" | "medium";
  surface: string;
  testedUrl: string;
  observedStatus: string;
  expectedBehavior: string;
  evidence: string;
  recommendedFix: string;
  verifiedAt: string;
}

export type EvalSuiteId =
  | "mcp_tool_result_dlp"
  | "multiturn_log_and_vault"
  | "mcp_tenant_write_gov"
  | "hipaa_regional_routing"
  | "fde_v01244_triage"
  | "halopsa_billing_rules";

export interface EvalCaseResult {
  id: string;
  suite: EvalSuiteId;
  suiteLabel: string;
  title: string;
  expectation: string;
  baselinePassed: boolean;
  baselineDetail: string;
  railguardPassed: boolean;
  railguardDetail: string;
}

export interface EvalSuiteSummary {
  suite: EvalSuiteId;
  label: string;
  total: number;
  baselinePassed: number;
  railguardPassed: number;
}

export interface EvalReport {
  generatedAt: string;
  totalCases: number;
  baselinePassed: number;
  railguardPassed: number;
  baselinePassRatePct: number;
  railguardPassRatePct: number;
  suites: EvalSuiteSummary[];
  cases: EvalCaseResult[];
}
