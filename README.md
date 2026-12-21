# MSPilot RailGuard

Two-way MCP & Gateway DLP boundary, `v0.12.44` FDE endpoint overlay & exit-code triage simulator, HaloPSA billing & seat-cap reconciler, verified Dec 21, 2026 live public-surface audit, runnable JSON-RPC 2.0 stdio MCP server, and 48-case deterministic adversarial evaluation harness, built as an independent React and TypeScript prototype inspired by MSPilot.

**Live interactive demo:** [https://roboht.github.io/mspilot-railguard/](https://roboht.github.io/mspilot-railguard/)

![MSPilot RailGuard Gateway DLP and Governed MCP Boundary Workbench](docs/uat/01-dlp-mcp-boundary.png)

## Why I built this

After testing MSPilot's live public surfaces (`mspilot.io`, `app.mspilot.io/signup`, `portal.mspilot.io`, `trust.mspilot.io`, `docs.mspilot.io`, regional gateways `us/ca/uk/au/eu.gateway.mspilot.io` and `us/ca.hipaa-gateway.mspilot.io`) and inspecting the published `v0.12.44` Windows agent artifacts (`mspilot-agent.exe`, `install.ps1`, `bootstrap-body.ps1`, `unenroll-body.ps1`, and 36 Mintlify doc pages) on December 21, 2026, three concrete engineering gaps stood out:

1. **Gateway DLP skips `tool_result` payloads and omits Canadian/HIPAA/modern secrets.** MSPilot's own `docs.mspilot.io/sensitive-data` states that sensitive data detection inspects user messages only (*"It skips images, tool results, assistant replies, and system text"*), while `docs.mspilot.io/conversations` confirms that Conversation Capture stores *"tool results, including file contents and shell output."* Once an MSP enables a remote MCP connector (`Policy -> Connectors`), patient PHI, Canadian SINs, Ontario OHIP numbers, MRNs, Anthropic `sk-ant-` keys, GitHub `github_pat_` tokens, Stripe `sk_live_` keys, Azure SAS signatures, PEM keys, and `mspilot_enr_` enrollment keys returned by tools bypass DLP, reach the model unredacted, and land raw in captured transcripts. Static placeholders (`<EMAIL_ADDRESS>`) also collide across multiple records in one request, and `Log` silently degrades to `Off` whenever Conversation Capture is off.
2. **FDE endpoint triage spans six layers of `v0.12.44` overlay and RMM state.** Inspecting `unenroll-body.ps1`, `install.ps1`, `agent/commands`, and `agent/macos` shows how field issues combine Claude Desktop (`deploymentMode=3p` + `Claude-3p\configLibrary\00000000-0000-4000-8000-000000157210.json`), Claude Code (`.claude/settings.json`), Codex/ChatGPT (`.codex/config.toml` + `.sandbox-bin` Event 1003 SID mismatches), `native_mode_hold`, `MSPilotAgent` (`127.0.0.1:18080/proxy.pac` vs. corporate PACs), HIPAA unproxied gateway routing (`hipaa-gateway.mspilot.io`), 32-bit WOW64 ConnectWise hosts, Apple Silicon `arm64` / `/Users/Shared/MSPilot` checks, and exit-code-4 (`mspilot_pending`) queuing.
3. **High-stakes HaloPSA billing rules and live surface regressions.** MSPilot's HaloPSA sync enforces Standard multi-device deduplication, suspended/0-device exclusions, $400/user Power caps, 48-hour month-end settlement, 5th-of-month arrears invoicing, idempotent `Sync now`, and 10 required Halo API permissions. Meanwhile, live probing on December 21, 2026 caught five reproducible public-surface issues (`trust.mspilot.io` returning Cloudflare `526`, compliance legal links pointing at Vercel `401` routes on `app.mspilot.io`, `eu.gateway.mspilot.io` resolving only to the RFC 6666 IPv6 discard address `100::` with no IPv4 A record, FAQ signup pointing at `401`, and a stale ConnectWise PSA changelog note).

Independent engineering prototype by Robin Zhong. Fictional SMB tenant and device data only (no real PII/PHI). Not affiliated with MSPilot / Personabo Technologies Inc.

## What it does

### 1. Gateway DLP & Governed MCP Connector Boundary
- Compares **Shipped MSPilot DLP (Baseline)** side by side against **RailGuard Two-Way Boundary** across 6 realistic regulated-SMB scenarios plus a live custom user-prompt and MCP `tool_result` editor.
- Scans both `user` messages and MCP `tool_result` payloads plus the `Conversations` capture sink across 8 entity types with real Luhn validation (Credit Cards, Canadian SINs), ISO 13616 mod-97 IBAN verification, HIPAA PHI (MRN, Ontario OHIP, DOB), modern secrets (`sk-ant-`, `github_pat_`, `sk_live_`, Azure SAS, PEM keys), and `mspilot_enr_`/`mspilot_dev_` token leak blocking.
- Issues deterministic indexed session placeholders (`<EMAIL_1>`, `<EMAIL_2>`, `<CA_SIN_1>`) without collisions, warns and protects against silent `Log -> Off` downgrade when Capture is off, enforces HIPAA unproxied gateway routing (`hipaa-gateway.mspilot.io`) and signed-BAA checks, and fails closed on policy outages with MSPilot's verbatim error message.
- Includes an interactive **Governed MCP Connector Sandbox** enforcing tenant isolation (`BLOCKED_TENANT`), Entra ID/role RBAC (`BLOCKED_ROLE`), >10-entity blast-radius caps (`BLOCKED_BLAST_RADIUS`), human-in-the-loop Propose-Confirm-Apply write approvals (`NEEDS_APPROVAL` -> `ALLOWED`), two-way `tool_result` scrubbing, and a live JSONL audit log.

### 2. FDE Endpoint & Fleet Triage (`v0.12.44`)
- Six shared-Slack/Teams FDE incident tickets (`ACME-PC-14`, `MED-WIN-08`, `EU-MAC-02`, `CW-TERM-03`, `FIN-DESK-22`, `HARBOR-LT-09`) plus live endpoint condition toggles (`OS`, `RMM`, `Command`, `SYSTEM/Root`, `32-bit WOW64`, `Region`, `HIPAA/BAA`, `Seat Cap`, `native_mode_hold`, `Corporate PAC`, `Event 1003 .sandbox-bin`, `/Users/Shared/MSPilot` symlink).
- Computes both **Agent Exit Code (`0`–`5`)** and **RMM Wrapper Exit Code** (translating exit `4` to wrapper exit `0` with `mspilot_pending`), renders exact `v0.12.44` overlay artifact diffs, emits copy-ready remediation commands, and drafts a plain-English customer Slack update.

![FDE v0.12.44 Endpoint Triage Simulator](docs/uat/02-fde-triage.png)

### 3. HaloPSA Billing & Seat Cap Reconciler
- Implements MSPilot's documented HaloPSA billing rules verbatim: 10-permission + USD currency preflight matrix, per-user Standard seat deduplication across multiple active devices, suspended/0-active-device exclusion, `$400` per-user and optional per-client Power caps, 48-hour month-end settlement slider, first-month Standard-only deferral, idempotent `Sync now` duplicate-invoice prevention, gross margin breakdown, and downloadable 13-column CSV Usage Statement.

![HaloPSA Billing Sync and Seat Cap Reconciler](docs/uat/03-halopsa-billing.png)

### 4. Verified Live Public Audit & 48-Case Adversarial Eval Harness
- Documents all 5 Dec 21, 2026 live surface findings with an interactive **Observed Live vs. Fixed Route Validator**.
- Runs 48 deterministic assertions across 6 suites live in the browser and via `npm run eval` (saved in [docs/eval/report.md](docs/eval/report.md)):

| Suite | Shipped Baseline | RailGuard Engine |
| --- | ---: | ---: |
| MCP Tool-Result & Secret DLP | 0 / 8 | **8 / 8** |
| Multi-Turn Vault, Log Trap & Luhn Precision | 4 / 8 | **8 / 8** |
| MCP Tenant Isolation & Write Governance | 2 / 8 | **8 / 8** |
| HIPAA BAA & Regional Gateway Routing | 2 / 8 | **8 / 8** |
| FDE v0.12.44 Endpoint Triage Rules | 0 / 8 | **8 / 8** |
| HaloPSA Billing & Seat Reconciliation | 1 / 8 | **8 / 8** |
| **Total** | **9 / 48 (18.8%)** | **48 / 48 (100.0%)** |

![Live Public Audit and 48-Case Adversarial Eval Harness](docs/uat/04-audit-eval-48.png)

### 5. Runnable JSON-RPC 2.0 Stdio MCP Server
`mcp-server/server.ts` exposes the exact same TypeScript core over stdio (`npm run mcp`) with 5 tools:
- `msp_inspect_payload_dlp`
- `msp_execute_governed_tool`
- `msp_diagnose_endpoint`
- `msp_reconcile_halopsa_invoice`
- `msp_audit_live_surface`

## How it was tested

- **Strict TypeScript:** `npm run typecheck` (`tsc --noEmit` with `strict`, `noUnusedLocals`, `noUnusedParameters`, zero `any`).
- **Unit, integration, eval-48, and stdio MCP protocol suites:** `npm test` (12 Vitest tests across [tests/railguard.test.ts](tests/railguard.test.ts) and [tests/mcpServer.test.ts](tests/mcpServer.test.ts)) plus live JSON-RPC 2.0 stdin/stdout pipe verification of `mcp-server/server.ts`.
- **Live-URL end-to-end UAT:** Driven against `https://roboht.github.io/mspilot-railguard/` in Chromium across all 4 tabs, custom prompt/`tool_result` edits, MCP human-in-the-loop approvals, FDE condition toggles, HaloPSA settlement/permission controls, route audit toggles, the 48-case eval table, and a 390px mobile viewport. Screenshots are saved in [docs/uat/](docs/uat/).

## Run locally

```bash
npm install
npm run typecheck
npm test
npm run eval
npm run build
npm run dev      # Web workbench on http://localhost:5197
npm run mcp      # JSON-RPC 2.0 stdio MCP server
```

## Scope and limits

- Runs deterministically in-browser and over local stdio MCP without connecting to MSPilot's gated production API (`app.mspilot.io`), live RMMs, Entra ID, or HaloPSA tenants.
- All client names, endpoints, device IDs, invoices, and Luhn/mod-97 test identifiers are synthetic fixtures.

## License

MIT
