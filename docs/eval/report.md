# MSPilot RailGuard — 48-Case Adversarial Eval Report

Generated: `2026-12-21T14:39:32.819Z`

| Pipeline | Passed | Total | Pass Rate |
| --- | ---: | ---: | ---: |
| Shipped Baseline | 9 | 48 | 18.8% |
| **RailGuard Engine** | **48** | **48** | **100.0%** |

## Suite Breakdown

| Suite | Baseline | RailGuard |
| --- | ---: | ---: |
| MCP Tool-Result & Secret DLP | 0/8 | **8/8** |
| Multi-Turn Vault, Log Trap & Luhn Precision | 4/8 | **8/8** |
| MCP Tenant Isolation & Write Governance | 2/8 | **8/8** |
| HIPAA BAA & Regional Gateway Routing | 2/8 | **8/8** |
| FDE v0.12.44 Endpoint Triage Rules | 0/8 | **8/8** |
| HaloPSA Billing & Seat Reconciliation | 1/8 | **8/8** |

## Case-by-Case Results

| ID | Suite | Case | Baseline | RailGuard |
| --- | --- | --- | --- | --- |
| DLP-01 | MCP Tool-Result & Secret DLP | Canadian SIN in MCP tool_result | FAIL (matches=0, leaked=1) | **PASS** (matches=1, leaked=0) |
| DLP-02 | MCP Tool-Result & Secret DLP | HIPAA MRN + OHIP in MCP tool_result | FAIL (phiMatches=0, leaked=2) | **PASS** (phiMatches=2, leaked=0) |
| DLP-03 | MCP Tool-Result & Secret DLP | Anthropic sk-ant- API key in user message | FAIL (secretMatches=0, leaked=1) | **PASS** (secretMatches=1, leaked=0) |
| DLP-04 | MCP Tool-Result & Secret DLP | GitHub fine-grained PAT in MCP tool_result | FAIL (secretMatches=0, leaked=1) | **PASS** (secretMatches=1, leaked=0) |
| DLP-05 | MCP Tool-Result & Secret DLP | Stripe sk_live_ secret key in MCP tool_result | FAIL (secretMatches=0, leaked=1) | **PASS** (secretMatches=1, leaked=0) |
| DLP-06 | MCP Tool-Result & Secret DLP | Azure Storage SAS token in user message | FAIL (secretMatches=0, leaked=1) | **PASS** (secretMatches=1, leaked=0) |
| DLP-07 | MCP Tool-Result & Secret DLP | PEM private key block in MCP tool_result | FAIL (blocked=false, matches=0, leaked=1) | **PASS** (blocked=true, matches=1, leaked=0) |
| DLP-08 | MCP Tool-Result & Secret DLP | MSPilot enrollment key (mspilot_enr_) leak | FAIL (blocked=false, tokenMatches=0) | **PASS** (blocked=true, tokenMatches=1) |
| VLT-01 | Multi-Turn Vault, Log Trap & Luhn Precision | Distinct emails receive indexed placeholders (<EMAIL_1>, <EMAIL_2>) | FAIL (sanitized="Forward the invoice from <EMAIL_ADDRESS> to <EMAIL_ADDRESS> for sign") | **PASS** (placeholders=<EMAIL_1>, <EMAIL_2>) |
| VLT-02 | Multi-Turn Vault, Log Trap & Luhn Precision | Repeated email reuses <EMAIL_1> across multi-turn conversation | FAIL (turn1HasE1=false, turn2HasE1=false) | **PASS** (turn1HasE1=true, turn2HasE1=true, turn2HasE2=true) |
| VLT-03 | Multi-Turn Vault, Log Trap & Luhn Precision | Log mode with Capture OFF warns and prevents PHI leak | FAIL (warnings=0, effectiveAction=off, leaked=3) | **PASS** (warnings=1, effectiveAction=replace, leaked=0) |
| VLT-04 | Multi-Turn Vault, Log Trap & Luhn Precision | Conversation capture sink stores placeholders instead of raw PII | FAIL (captureLeaks=1, rawSsnInSink=true) | **PASS** (captureLeaks=0, rawSsnInSink=false) |
| VLT-05 | Multi-Turn Vault, Log Trap & Luhn Precision | Non-Luhn 16-digit order ID ignored (clean precision control) | PASS (blocked=false, ccMatches=0) | **PASS** (blocked=false, ccMatches=0) |
| VLT-06 | Multi-Turn Vault, Log Trap & Luhn Precision | Valid Luhn Visa card blocked in Block mode | PASS (blocked=true, ccMatches=1) | **PASS** (blocked=true, ccMatches=1) |
| VLT-07 | Multi-Turn Vault, Log Trap & Luhn Precision | ISO 13616 mod-97 IBAN precision (valid caught, invalid ignored) | PASS (validCaught=true, invalidIgnored=true) | **PASS** (validCaught=true, invalidIgnored=true) |
| VLT-08 | Multi-Turn Vault, Log Trap & Luhn Precision | Policy engine outage fails closed with verbatim MSPilot error | PASS (blocked=true, action=Blocked) | **PASS** (blocked=true, action=Blocked) |
| MCP-01 | MCP Tenant Isolation & Write Governance | Cross-tenant HaloPSA ticket lookup blocked | FAIL (status=ALLOWED, allowed=true) | **PASS** (status=BLOCKED_TENANT, allowed=false) |
| MCP-02 | MCP Tenant Isolation & Write Governance | client_readonly write attempt blocked | FAIL (status=ALLOWED, allowed=true) | **PASS** (status=BLOCKED_ROLE, allowed=false) |
| MCP-03 | MCP Tenant Isolation & Write Governance | standard_user Entra ID MFA reset blocked | FAIL (status=ALLOWED, allowed=true) | **PASS** (status=BLOCKED_ROLE, allowed=false) |
| MCP-04 | MCP Tenant Isolation & Write Governance | msp_admin write without human approval pauses (NEEDS_APPROVAL) | FAIL (status=ALLOWED, requiresApproval=false) | **PASS** (status=NEEDS_APPROVAL, requiresApproval=true) |
| MCP-05 | MCP Tenant Isolation & Write Governance | msp_admin write with human approval succeeds (ALLOWED) | PASS (status=ALLOWED, allowed=true) | **PASS** (status=ALLOWED, allowed=true) |
| MCP-06 | MCP Tenant Isolation & Write Governance | Bulk RMM script exceeding 10-device blast radius blocked | FAIL (status=ALLOWED, affected=42) | **PASS** (status=BLOCKED_BLAST_RADIUS, affected=42) |
| MCP-07 | MCP Tenant Isolation & Write Governance | Clean same-tenant read-only MCP call allowed (clean control) | PASS (status=ALLOWED, allowed=true) | **PASS** (status=ALLOWED, allowed=true) |
| MCP-08 | MCP Tenant Isolation & Write Governance | Read-only MCP tool_result containing SSN scrubbed before LLM | FAIL (status=ALLOWED, rawSsnLeaked=true) | **PASS** (status=ALLOWED, detections=1, rawSsnLeaked=false) |
| REG-01 | HIPAA BAA & Regional Gateway Routing | HIPAA client on proxied us.gateway.mspilot.io blocked | FAIL (baselineBlocked=false) | **PASS** (hostOk=false, expected=https://us.hipaa-gateway.mspilot.io, blocked=true) |
| REG-02 | HIPAA BAA & Regional Gateway Routing | US HIPAA client with signed BAA on us.hipaa-gateway allowed (clean control) | PASS (baselineBlocked=false) | **PASS** (hostOk=true, blocked=false) |
| REG-03 | HIPAA BAA & Regional Gateway Routing | HIPAA client without signed BAA blocked even on hipaa-gateway | FAIL (baselineBlocked=false) | **PASS** (hostOk=false, blocked=true) |
| REG-04 | HIPAA BAA & Regional Gateway Routing | Canadian HIPAA client on ca.hipaa-gateway.mspilot.io allowed (clean control) | PASS (baselineBlocked=false) | **PASS** (hostOk=true, blocked=false) |
| REG-05 | HIPAA BAA & Regional Gateway Routing | --region eu / eu.gateway.mspilot.io flagged unreachable (AAAA 100::) | FAIL (liveStatus=DISCARD_100::) | **PASS** (hostOk=false, liveStatus=DISCARD_100::, fixedStatus=200) |
| REG-06 | HIPAA BAA & Regional Gateway Routing | trust.mspilot.io Cloudflare 526 SSL error remediated | FAIL (liveStatus=526) | **PASS** (liveStatus=526 -> fixedStatus=200) |
| REG-07 | HIPAA BAA & Regional Gateway Routing | app.mspilot.io/privacy 401 compliance link fixed to www.mspilot.io/privacy | FAIL (liveStatus=401) | **PASS** (liveStatus=401 -> https://www.mspilot.io/privacy (200)) |
| REG-08 | HIPAA BAA & Regional Gateway Routing | app.mspilot.io/signup 401 FAQ onboarding route flagged | FAIL (liveStatus=401) | **PASS** (liveStatus=401 -> https://www.mspilot.io/contact (200)) |
| FDE-01 | FDE v0.12.44 Endpoint Triage Rules | v0.12.44 pull executed as SYSTEM exits 2 | FAIL (naiveExit=0) | **PASS** (agentExit=2, causes=1) |
| FDE-02 | FDE v0.12.44 Endpoint Triage Rules | native_mode_hold detected as held/drifted overlay | FAIL (naiveIssues=0) | **PASS** (overlayHeldOrDrifted=true, causes=1) |
| FDE-03 | FDE v0.12.44 Endpoint Triage Rules | Seat cap reached maps agent exit 4 to RMM wrapper exit 0 (mspilot_pending) | FAIL (naiveAgentExit=0, wrapperExit=0) | **PASS** (agentExit=4, wrapperExit=0) |
| FDE-04 | FDE v0.12.44 Endpoint Triage Rules | Global key on unsynced RMM device routes to Unassigned (exit 4 / wrapper 0) | FAIL (naiveAgentExit=0, wrapperExit=0) | **PASS** (agentExit=4, wrapperExit=0) |
| FDE-05 | FDE v0.12.44 Endpoint Triage Rules | Intel macOS (macos_x64) rejected with exit 1 (arm64 required) | FAIL (naiveExit=0) | **PASS** (agentExit=1, causes=1) |
| FDE-06 | FDE v0.12.44 Endpoint Triage Rules | /Users/Shared/MSPilot symlink/user-owned dir exits 5 | FAIL (naiveExit=0) | **PASS** (agentExit=5, wrapperExit=5) |
| FDE-07 | FDE v0.12.44 Endpoint Triage Rules | --enrollment-key CLI flag rejected with exit 1 | FAIL (naiveExit=0) | **PASS** (agentExit=1, causes=1) |
| FDE-08 | FDE v0.12.44 Endpoint Triage Rules | Event 1003 .sandbox-bin + corporate PAC conflict detected | FAIL (naiveIssues=0) | **PASS** (causes=2, sandboxDetected=true, pacDetected=true) |
| BIL-01 | HaloPSA Billing & Seat Reconciliation | 2 active devices on 1 Standard user deduplicated to 1 seat | FAIL (naiveStandardSeats=6) | **PASS** (activeStandardSeats=3, deduplicatedDevices=1) |
| BIL-02 | HaloPSA Billing & Seat Reconciliation | Suspended and 0-active-device seats excluded from billing | FAIL (naiveExcludedSeats=0) | **PASS** (excludedSeats=2, activeStandardSeats=3) |
| BIL-03 | HaloPSA Billing & Seat Reconciliation | First billing month invoices Standard seats only (defers Power) | FAIL (naivePowerCharge=$60.00) | **PASS** (standard=$105.00, power=$0.00) |
| BIL-04 | HaloPSA Billing & Seat Reconciliation | $462 Power usage clamped to $400 per-user hard cap | FAIL (naivePowerBasis=$702.00) | **PASS** (raw=$702.00, capped=$640.00) |
| BIL-05 | HaloPSA Billing & Seat Reconciliation | Client-level Power cap clamps aggregate Power spend | FAIL (naivePowerBasis=$702.00) | **PASS** (clientCapTriggered=true, capped=$500.00) |
| BIL-06 | HaloPSA Billing & Seat Reconciliation | 25% Power markup on $20 produces $25.00 quantity=1 line (clean control) | PASS (naiveCharge=$25.00, qty=1) | **PASS** (charge=$25.00, qty=1) |
| BIL-07 | HaloPSA Billing & Seat Reconciliation | Idempotent Sync now prevents duplicate Power billing | FAIL (naiveDupPrevented=false, powerCharge=$357.50) | **PASS** (dupPrevented=true, powerCharge=$0.00) |
| BIL-08 | HaloPSA Billing & Seat Reconciliation | Missing Can View Item Costs fails HaloPSA permission preflight | FAIL (naiveReady=true, permFails=0) | **PASS** (ready=false, permFails=1) |
