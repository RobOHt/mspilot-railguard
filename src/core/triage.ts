import type {
  EndpointDiagnosis,
  EndpointDiagnosticInput,
  EndpointOverlayArtifact,
  FdeIncidentTicket,
} from "./types.js";

interface RootCauseEntry {
  code: string;
  title: string;
  evidence: string;
  remediation: string;
  exitCode?: 1 | 2 | 3 | 4 | 5;
  severity: "warning" | "critical";
  commands: string[];
}

const EXIT_CODE_PRECEDENCE: Array<2 | 5 | 1 | 3 | 4> = [2, 5, 1, 3, 4];

function expectedGatewayFor(input: EndpointDiagnosticInput): string {
  if (input.hipaaClient) {
    const hipaaRegion = input.region === "ca" ? "ca" : "us";
    return `https://${hipaaRegion}.hipaa-gateway.mspilot.io`;
  }
  const activeRegion = input.region === "eu" ? "uk" : input.region;
  return `https://${activeRegion}.gateway.mspilot.io`;
}

function buildOverlays(
  input: EndpointDiagnosticInput,
  agentExitCode: 0 | 1 | 2 | 3 | 4 | 5
): EndpointOverlayArtifact[] {
  const isWindows = input.os === "windows_x64";
  const isMac = input.os === "macos_arm64" || input.os === "macos_x64";
  const expectedHost = expectedGatewayFor(input);
  const fatalFailure = agentExitCode === 1 || agentExitCode === 2 || agentExitCode === 3 || agentExitCode === 5;
  const pendingApproval = agentExitCode === 4;

  const baseOverlayStatus: EndpointOverlayArtifact["status"] = input.nativeModeHold
    ? "held"
    : fatalFailure || pendingApproval
      ? "drifted"
      : "managed";

  if (isWindows) {
    const codexStatus: EndpointOverlayArtifact["status"] = input.multiUserSandboxLeftover
      ? "conflict"
      : baseOverlayStatus;

    const pacStatus: EndpointOverlayArtifact["status"] =
      input.shadowAiBlockingOn && input.corporatePacUrl
        ? "conflict"
        : input.nativeModeHold
          ? "held"
          : fatalFailure
            ? "drifted"
            : "managed";

    return [
      {
        app: "Claude Code",
        path: "%USERPROFILE%\\.claude\\settings.json",
        status: baseOverlayStatus,
        snippet: input.nativeModeHold
          ? `// native_mode_hold active — pull skipped overlay sync\n{\n  "env": {\n    "ANTHROPIC_BASE_URL": "<unmanaged_direct_api>"\n  }\n}`
          : `{\n  "env": {\n    "ANTHROPIC_BASE_URL": "${input.gatewayUrl}",\n    "MSPILOT_AGENT_VERSION": "${input.agentVersion}"\n  }\n}`,
      },
      {
        app: "Claude Desktop",
        path: "%APPDATA%\\Claude\\Claude-3p\\configLibrary\\00000000-0000-4000-8000-000000157210.json",
        status: baseOverlayStatus,
        snippet: input.nativeModeHold
          ? `// Held by native_mode_hold (mspilot-mode.exe)\n{ "managed": false, "gateway": "${expectedHost}" }`
          : fatalFailure || pendingApproval
            ? `// Overlay not yet applied (agent exit ${agentExitCode})\n{ "managed": false, "targetGateway": "${input.gatewayUrl}" }`
            : `{\n  "managedBy": "MSPilot v${input.agentVersion}",\n  "gatewayUrl": "${input.gatewayUrl}",\n  "tenant": "${input.clientName}"\n}`,
      },
      {
        app: "Codex / ChatGPT",
        path: "%USERPROFILE%\\.codex\\config.toml",
        status: codexStatus,
        snippet: input.multiUserSandboxLeftover
          ? `# CodexSandboxService Event 1003: logged-in user does not match recorded sandbox owner\n# Stale dir: C:\\Users\\<prior_user>\\.codex\\.sandbox-bin\nmodel_provider = "mspilot"\nbase_url = "${input.gatewayUrl}/openai/v1"`
          : `model_provider = "mspilot"\n[model_providers.mspilot]\nbase_url = "${input.gatewayUrl}/openai/v1"`,
      },
      {
        app: "Shadow AI Proxy (WinINET)",
        path: "HKLM\\...\\Internet Settings\\AutoConfigURL (%ProgramData%\\MSPilotSystem\\intercept.json)",
        status: pacStatus,
        snippet:
          input.shadowAiBlockingOn && input.corporatePacUrl
            ? `// CONFLICT: AutoConfigURL fighting between Shadow AI PAC and corporate PAC\nAutoConfigURL = "http://127.0.0.1:18080/proxy.pac"\n// Baseline saved in %ProgramData%\\MSPilotSystem\\intercept.json:\n// priorAutoConfigURL = "${input.corporatePacUrl}"`
            : input.shadowAiBlockingOn
              ? `AutoConfigURL = "http://127.0.0.1:18080/proxy.pac"\n// Baseline tracked in %ProgramData%\\MSPilotSystem\\intercept.json`
              : `// Shadow AI blocking disabled\nAutoConfigURL = "${input.corporatePacUrl ?? "<none>"}"`,
      },
    ];
  }

  if (isMac) {
    return [
      {
        app: "MSPilot Agent (macOS)",
        path: "/Library/Application Support/MSPilot/mspilot-agent",
        status: input.macosSharedDirSymlinkOrUserOwned || input.os === "macos_x64" ? "conflict" : baseOverlayStatus,
        snippet:
          input.os === "macos_x64"
            ? `# refused: Apple Silicon (arm64) required\narch: x86_64 (unsupported by MSPilot v${input.agentVersion})`
            : input.macosSharedDirSymlinkOrUserOwned
              ? `# refused (exit 5): /Users/Shared/MSPilot is a symlink or user-owned\n# Expected owner: root:wheel (0755)`
              : `# MSPilot v${input.agentVersion} (arm64)\ngateway = "${input.gatewayUrl}"\nshared_dir = "/Users/Shared/MSPilot"`,
      },
      {
        app: "Claude Code (macOS)",
        path: "~/.claude/settings.json",
        status: baseOverlayStatus,
        snippet: `{\n  "env": {\n    "ANTHROPIC_BASE_URL": "${input.gatewayUrl}"\n  }\n}`,
      },
      {
        app: "Codex CLI (macOS)",
        path: "~/.codex/config.toml",
        status: baseOverlayStatus,
        snippet: `model_provider = "mspilot"\n[model_providers.mspilot]\nbase_url = "${input.gatewayUrl}/openai/v1"`,
      },
      {
        app: "Shadow AI Intercept (macOS)",
        path: "macOS Network Proxy (Not Shipped)",
        status: input.shadowAiBlockingOn ? "conflict" : "managed",
        snippet: input.shadowAiBlockingOn
          ? `# Shadow AI local proxy intercept (127.0.0.1:18080/proxy.pac) is Windows-only.\n# Use DNS/SASE or MDM web content filtering on macOS.`
          : `# Shadow AI local proxy disabled on macOS.`,
      },
    ];
  }

  // Linux x64
  return [
    {
      app: "MSPilot Agent (Linux)",
      path: "/usr/local/bin/mspilot-agent (Unsupported OS)",
      status: "conflict",
      snippet: `# refused (exit 1): no supported Linux agent in MSPilot docs (v${input.agentVersion})`,
    },
  ];
}

function buildSlackUpdate(
  input: EndpointDiagnosticInput,
  causes: RootCauseEntry[],
  agentExitCode: 0 | 1 | 2 | 3 | 4 | 5
): string {
  if (causes.length === 0) {
    return `Hi team — quick check on ${input.hostname} (${input.clientName}): MSPilot v${input.agentVersion} is enrolled, healthy, and syncing managed AI settings cleanly against ${input.gatewayUrl}. No action needed on your end.`;
  }

  const summaries: string[] = [];
  for (const c of causes) {
    switch (c.code) {
      case "EXIT_2_PULL_AS_SYSTEM":
        summaries.push(
          "the policy sync job ran under the system service account instead of the signed-in user session"
        );
        break;
      case "EXIT_2_MACOS_ENROLL_NON_ROOT":
        summaries.push("the Mac enrollment command ran without administrator (root) privileges");
        break;
      case "EXIT_2_IMMYBOT_MACOS_UNSUPPORTED":
        summaries.push("the ImmyBot deployment package only supports Windows, so this Mac needs our MDM/macOS installer");
        break;
      case "EXIT_1_MACOS_INTEL_UNSUPPORTED":
        summaries.push("this Mac has an Intel processor, and the MSPilot desktop agent currently requires Apple Silicon (M1 or newer)");
        break;
      case "EXIT_1_LINUX_UNSUPPORTED":
        summaries.push("Linux workstations do not currently have a supported MSPilot desktop agent");
        break;
      case "EXIT_1_KEY_PASSED_AS_CLI_FLAG":
        summaries.push("the deployment script passed the enrollment key as a command argument instead of an environment variable");
        break;
      case "EXIT_1_POWERSHELL_32BIT_WOW64":
        summaries.push("the RMM tool ran the Windows installer in 32-bit compatibility mode, which prevented it from updating 64-bit app paths");
        break;
      case "EXIT_5_MACOS_SHARED_DIR_UNSAFE":
        summaries.push("a shared MSPilot folder on the Mac had unsafe folder permissions and was blocked as a security precaution");
        break;
      case "EXIT_3_EU_GATEWAY_UNREACHABLE":
        summaries.push("the device was pointed to an EU gateway address that is not live; we need to switch it to an active regional gateway (such as UK)");
        break;
      case "EXIT_3_HIPAA_GATEWAY_OR_BAA_INVALID":
        summaries.push(
          input.baaSigned
            ? "this HIPAA-regulated workstation was pointed to the standard gateway instead of the dedicated HIPAA gateway"
            : "HIPAA onboarding requires the signed BAA and the dedicated HIPAA gateway URL before the device can connect"
        );
        break;
      case "EXIT_3_GATEWAY_REGION_MISMATCH":
        summaries.push("the workstation was configured for a different region than the tenant's portal region");
        break;
      case "EXIT_4_SEAT_CAP_PENDING":
        summaries.push(
          `all ${input.seatCap} licensed seats for ${input.clientName} are currently in use, so ${input.hostname} was automatically queued for seat approval`
        );
        break;
      case "EXIT_4_GLOBAL_KEY_UNASSIGNED":
        summaries.push(
          `${input.hostname} enrolled with the shared MSP key and is sitting in the Unassigned queue waiting to be linked to ${input.clientName}`
        );
        break;
      case "DRIFT_NATIVE_MODE_HOLD":
        summaries.push("the device was still paused in Native Mode from earlier troubleshooting, which stopped managed AI protections from reapplying");
        break;
      case "DRIFT_CODEX_SANDBOX_EVENT_1003":
        summaries.push("a leftover Codex sandbox folder from a previous user profile on this shared machine blocked ChatGPT/Codex from starting");
        break;
      case "DRIFT_CORPORATE_PAC_CONFLICT":
        summaries.push("Shadow AI local proxy blocking clashed with the company's existing VPN/corporate proxy script");
        break;
      case "DRIFT_MACOS_NO_SHADOW_AI_INTERCEPT":
        summaries.push("Shadow AI browser proxy blocking is Windows-only, so we will cover this Mac through our DNS/web filter instead");
        break;
      default:
        summaries.push(c.title.toLowerCase());
    }
  }

  const userActionNote =
    agentExitCode === 4
      ? "Once we approve the seat/assignment in the portal (takes ~2 minutes), the user will be good to go without reinstalling."
      : input.os === "macos_x64" || input.os === "linux_x64"
        ? "Let us know if you'd like to move this user to a supported device or set up an alternative workflow."
        : "We are pushing the fix now and will verify managed protections are active right after — no reinstall needed from the user.";

  return `Hi team — we found the issue on ${input.hostname} (${input.clientName}): ${summaries.join("; and ")}. ${userActionNote}`;
}

/**
 * Deterministic FDE endpoint & fleet triage simulator for MSPilot agent v0.12.44
 * (mspilot-agent.exe, install.ps1, unenroll-body.ps1, agent/commands.md, agent/macos.md).
 */
export function diagnoseEndpoint(input: EndpointDiagnosticInput): EndpointDiagnosis {
  const causes: RootCauseEntry[] = [];
  const normalizedUrl = input.gatewayUrl.trim().replace(/\/+$/, "").toLowerCase();
  const expectedHost = expectedGatewayFor(input);

  // --- Exit 2 checks ---
  if (input.command === "pull" && input.runAsSystemOrRoot) {
    causes.push({
      code: "EXIT_2_PULL_AS_SYSTEM",
      title: "pull refused under SYSTEM/root context (exit 2)",
      evidence: `mspilot-agent v${input.agentVersion} exited 2: refused: pull must run as the logged-on user, not SYSTEM.`,
      remediation:
        "Run `mspilot-agent pull` inside the active logged-on user session (or via RMM 'Run as Logged-on User') so user-profile overlays can be written.",
      exitCode: 2,
      severity: "critical",
      commands:
        input.os === "windows_x64"
          ? [
              `# Run in logged-on user context (NOT NT AUTHORITY\\SYSTEM):`,
              `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" pull`,
            ]
          : [`# Run as logged-on user (NOT root):`, `"/Library/Application Support/MSPilot/mspilot-agent" pull`],
    });
  }

  if (input.os === "macos_arm64" && input.command === "enroll" && !input.runAsSystemOrRoot) {
    causes.push({
      code: "EXIT_2_MACOS_ENROLL_NON_ROOT",
      title: "macOS enroll requires root privilege (exit 2)",
      evidence: `mspilot-agent v${input.agentVersion} exited 2: refused: enroll must run as root (per agent/macos.md).`,
      remediation: "Re-run macOS enrollment as root via MDM/RMM script or `sudo -E`.",
      exitCode: 2,
      severity: "critical",
      commands: [
        `export MSPILOT_ENROLLMENT_KEY="<client_mspilot_enr_key>"`,
        `sudo -E "/Library/Application Support/MSPilot/mspilot-agent" enroll --gateway "${expectedHost}"`,
      ],
    });
  }

  if ((input.os === "macos_arm64" || input.os === "macos_x64") && input.rmmProvider === "immybot") {
    causes.push({
      code: "EXIT_2_IMMYBOT_MACOS_UNSUPPORTED",
      title: "ImmyBot installer is Windows-only (exit 2)",
      evidence: `MSPilot's ImmyBot installer is Windows only and cannot deploy to ${input.os} (${input.hostname}).`,
      remediation: "Use an MDM (Jamf/Kandji/Intune) or macOS-capable RMM root script to deploy the macOS agent.",
      exitCode: 2,
      severity: "critical",
      commands: [
        `# Deploy via macOS MDM or NinjaOne/Datto macOS root script instead of ImmyBot:`,
        `sudo -E "/Library/Application Support/MSPilot/mspilot-agent" enroll --gateway "${expectedHost}"`,
      ],
    });
  }

  // --- Exit 5 checks ---
  if ((input.os === "macos_arm64" || input.os === "macos_x64") && input.macosSharedDirSymlinkOrUserOwned) {
    causes.push({
      code: "EXIT_5_MACOS_SHARED_DIR_UNSAFE",
      title: "/Users/Shared/MSPilot is a symlink or user-owned (exit 5)",
      evidence:
        "mspilot-agent exited 5: refused because /Users/Shared/MSPilot is a symlink or owned by a non-root user (privilege escalation guard).",
      remediation:
        "Remove the untrusted /Users/Shared/MSPilot symlink/folder, recreate it owned by root:wheel (0755), and re-enroll as root.",
      exitCode: 5,
      severity: "critical",
      commands: [
        `sudo rm -rf /Users/Shared/MSPilot`,
        `sudo mkdir -p /Users/Shared/MSPilot && sudo chown root:wheel /Users/Shared/MSPilot && sudo chmod 755 /Users/Shared/MSPilot`,
        `sudo -E "/Library/Application Support/MSPilot/mspilot-agent" enroll`,
      ],
    });
  }

  // --- Exit 1 checks ---
  if (input.os === "macos_x64") {
    causes.push({
      code: "EXIT_1_MACOS_INTEL_UNSUPPORTED",
      title: "Intel macOS (x86_64) unsupported — Apple Silicon required (exit 1)",
      evidence: "mspilot-agent exited 1: refused: Apple Silicon (arm64) required (per docs.mspilot.io/agent/macos.md).",
      remediation:
        "Exclude Intel Macs from MSPilot agent deployment policies or transition the user to an Apple Silicon Mac / Windows x64 endpoint.",
      exitCode: 1,
      severity: "critical",
      commands: [`uname -m  # returns x86_64; MSPilot macOS agent requires arm64`],
    });
  }

  if (input.os === "linux_x64") {
    causes.push({
      code: "EXIT_1_LINUX_UNSUPPORTED",
      title: "Linux endpoints have no supported MSPilot agent (exit 1)",
      evidence: "mspilot-agent exited 1: no supported Linux agent in MSPilot docs (Windows x64 and macOS arm64 only).",
      remediation: "Exclude Linux endpoints from RMM MSPilot deployment policies.",
      exitCode: 1,
      severity: "critical",
      commands: [`# No supported Linux agent in MSPilot v${input.agentVersion}; exclude from deployment policy.`],
    });
  }

  if (input.enrollmentKeyPassedAsFlag) {
    causes.push({
      code: "EXIT_1_KEY_PASSED_AS_CLI_FLAG",
      title: "--enrollment-key flag rejected as unknown argument (exit 1)",
      evidence:
        "mspilot-agent enroll failed with exit 1: `--enrollment-key` fails as unknown argument; must pass key via MSPILOT_ENROLLMENT_KEY env var.",
      remediation:
        "Pass the enrollment key exclusively via the MSPILOT_ENROLLMENT_KEY environment variable rather than a CLI flag.",
      exitCode: 1,
      severity: "critical",
      commands:
        input.os === "windows_x64"
          ? [
              `$env:MSPILOT_ENROLLMENT_KEY = "<client_mspilot_enr_key>"`,
              `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" enroll --gateway "${expectedHost}"`,
              `Remove-Item Env:MSPILOT_ENROLLMENT_KEY`,
            ]
          : [
              `export MSPILOT_ENROLLMENT_KEY="<client_mspilot_enr_key>"`,
              `sudo -E "/Library/Application Support/MSPilot/mspilot-agent" enroll --gateway "${expectedHost}"`,
              `unset MSPILOT_ENROLLMENT_KEY`,
            ],
    });
  }

  if (input.powershell32BitWow64 && input.os === "windows_x64") {
    causes.push({
      code: "EXIT_1_POWERSHELL_32BIT_WOW64",
      title: "32-bit PowerShell (WOW64) host breaks Program Files & Appx paths (exit 1)",
      evidence: `RMM (${input.rmmProvider}) ran PowerShell in 32-bit WOW64 mode, redirecting Program Files and Appx queries away from native 64-bit hives.`,
      remediation:
        "Relaunch install.ps1 through 64-bit native PowerShell (`%SystemRoot%\\Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe`) before running enrollment.",
      exitCode: 1,
      severity: "critical",
      commands: [
        `if (-not [Environment]::Is64BitProcess) { & "$env:WINDIR\\Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit $LASTEXITCODE }`,
      ],
    });
  }

  // --- Exit 3 checks (EU 100:: discard, HIPAA gateway/BAA, regional host mismatch) ---
  const isEuGateway =
    input.region === "eu" ||
    normalizedUrl.includes("eu.gateway.mspilot.io") ||
    normalizedUrl.includes("eu.hipaa-gateway.mspilot.io");

  if (isEuGateway) {
    causes.push({
      code: "EXIT_3_EU_GATEWAY_UNREACHABLE",
      title: "eu.gateway.mspilot.io resolves only to IPv6 discard 100:: (exit 3)",
      evidence:
        "enroll_error (exit 3): DNS returned only AAAA 100:: (RFC 6666 discard prefix, no IPv4 A record) for eu.gateway.mspilot.io (verified Dec 21, 2026; omitted from portal.mspilot.io/signin).",
      remediation:
        "Switch enrollment to an active regional gateway (https://uk.gateway.mspilot.io, us, ca, or au) matching the tenant's portal region.",
      exitCode: 3,
      severity: "critical",
      commands:
        input.os === "windows_x64"
          ? [
              `Resolve-DnsName uk.gateway.mspilot.io`,
              `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" enroll --gateway "https://uk.gateway.mspilot.io"`,
            ]
          : [
              `dig +short uk.gateway.mspilot.io`,
              `sudo -E "/Library/Application Support/MSPilot/mspilot-agent" enroll --gateway "https://uk.gateway.mspilot.io"`,
            ],
    });
  } else if (
    input.hipaaClient &&
    (!input.baaSigned ||
      !normalizedUrl.includes(".hipaa-gateway.mspilot.io") ||
      (input.region !== "us" && input.region !== "ca"))
  ) {
    const hipaaDetail = !input.baaSigned
      ? "BAA is unsigned"
      : `gatewayUrl '${input.gatewayUrl}' does not target the dedicated unproxied HIPAA Azure Container Apps endpoint '${expectedHost}'`;
    causes.push({
      code: "EXIT_3_HIPAA_GATEWAY_OR_BAA_INVALID",
      title: "HIPAA client gateway misroute or unsigned BAA (exit 3)",
      evidence: `enroll_error wrong_region / hipaa_gateway_required (exit 3): ${hipaaDetail} (per docs.mspilot.io/trust/compliance.md).`,
      remediation: `Execute the MSPilot HIPAA BAA and re-enroll ${input.hostname} against the unproxied endpoint ${expectedHost}.`,
      exitCode: 3,
      severity: "critical",
      commands:
        input.os === "windows_x64"
          ? [
              `# After BAA is executed in MSPilot portal, re-enroll against unproxied HIPAA gateway:`,
              `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" enroll --gateway "${expectedHost}"`,
            ]
          : [
              `# After BAA is executed in MSPilot portal, re-enroll against unproxied HIPAA gateway:`,
              `sudo -E "/Library/Application Support/MSPilot/mspilot-agent" enroll --gateway "${expectedHost}"`,
            ],
    });
  } else if (normalizedUrl !== expectedHost) {
    causes.push({
      code: "EXIT_3_GATEWAY_REGION_MISMATCH",
      title: "Gateway URL does not match tenant region (exit 3)",
      evidence: `enroll_error wrong_region (exit 3): endpoint configured for '${input.gatewayUrl}', expected '${expectedHost}'.`,
      remediation: `Update gateway URL to '${expectedHost}' and re-run enrollment.`,
      exitCode: 3,
      severity: "critical",
      commands:
        input.os === "windows_x64"
          ? [`& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" enroll --gateway "${expectedHost}"`]
          : [`sudo -E "/Library/Application Support/MSPilot/mspilot-agent" enroll --gateway "${expectedHost}"`],
    });
  }

  // --- Exit 4 (agent) -> Exit 0 (RMM wrapper printing mspilot_pending) ---
  if (input.activeSeats >= input.seatCap) {
    causes.push({
      code: "EXIT_4_SEAT_CAP_PENDING",
      title: "Seat cap reached — queued for pending approval (agent exit 4, RMM exit 0)",
      evidence: `Active seats (${input.activeSeats}/${input.seatCap}) reached cap; mspilot-agent returned exit 4 while install.ps1 RMM wrapper exited 0 printing 'mspilot_pending'.`,
      remediation:
        "Approve the queued device in MSPilot Portal (Devices -> Pending Approval) or raise the client seat cap, then run `mspilot-agent pull` as the logged-on user.",
      exitCode: 4,
      severity: "warning",
      commands: [
        `# In MSPilot Portal: Clients -> ${input.clientName} -> Raise seat cap (> ${input.seatCap}) & approve ${input.hostname}`,
        `# Then verify on endpoint as logged-on user:`,
        input.os === "windows_x64"
          ? `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" status`
          : `"/Library/Application Support/MSPilot/mspilot-agent" status`,
      ],
    });
  }

  if (input.enrollmentKeyType === "global" && !input.rmmSyncedDevice) {
    causes.push({
      code: "EXIT_4_GLOBAL_KEY_UNASSIGNED",
      title: "Global enrollment key on unsynced RMM device — landed in Devices -> Unassigned",
      evidence: `Enrolled with global key without a matching synced RMM asset (rmmSyncedDevice=false); device placed in Devices -> Unassigned (mspilot_pending).`,
      remediation: `Assign ${input.hostname} from Devices -> Unassigned to ${input.clientName} in MSPilot Portal, or deploy with a client-scoped mspilot_enr_ key after syncing RMM.`,
      exitCode: 4,
      severity: "warning",
      commands: [
        `# In MSPilot Portal: Devices -> Unassigned -> Assign '${input.hostname}' to '${input.clientName}'`,
        `# Or re-enroll with a client-scoped MSPILOT_ENROLLMENT_KEY after RMM sync completes.`,
      ],
    });
  }

  // --- Overlay / Runtime Drift Diagnostics (may occur even on exit 0) ---
  if (input.nativeModeHold) {
    causes.push({
      code: "DRIFT_NATIVE_MODE_HOLD",
      title: "native_mode_hold active — pull never reapplies overlays",
      evidence:
        "mspilot-agent pull returned `native_mode_hold` and skipped applying Claude/Codex/ChatGPT overlays (left behind by mspilot-mode.exe or incomplete unenroll-body.ps1).",
      remediation:
        "Exit Native Mode via `mspilot-mode.exe --managed` (or clear the native mode hold flag) and run `mspilot-agent pull` as the logged-on user.",
      severity: "critical",
      commands:
        input.os === "windows_x64"
          ? [
              `& "$env:ProgramFiles\\MSPilot\\mspilot-mode.exe" --managed`,
              `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" pull`,
              `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" status`,
            ]
          : [
              `"/Library/Application Support/MSPilot/mspilot-agent" pull --clear-hold`,
              `"/Library/Application Support/MSPilot/mspilot-agent" status`,
            ],
    });
  }

  if (input.multiUserSandboxLeftover) {
    causes.push({
      code: "DRIFT_CODEX_SANDBOX_EVENT_1003",
      title: "CodexSandboxService Event 1003 — stale .sandbox-bin owner mismatch",
      evidence:
        "Windows Event 1003 from CodexSandboxService: `logged-in user does not match the recorded sandbox owner` caused by leftover `Users\\<name>\\.codex\\.sandbox-bin` on multi-user workstation.",
      remediation:
        "Stop CodexSandboxService, remove stale `C:\\Users\\*\\.codex\\.sandbox-bin` directories from inactive profiles, restart the service, and run `mspilot-agent pull` as the active user.",
      severity: "critical",
      commands: [
        `Stop-Service -Name CodexSandboxService -Force`,
        `Get-ChildItem "C:\\Users\\*\\.codex\\.sandbox-bin" -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force`,
        `Start-Service -Name CodexSandboxService`,
        `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" pull`,
      ],
    });
  }

  if (input.shadowAiBlockingOn && input.os !== "windows_x64") {
    causes.push({
      code: "DRIFT_MACOS_NO_SHADOW_AI_INTERCEPT",
      title: "Shadow AI local proxy intercept is Windows-only",
      evidence: `Shadow AI blocking is enabled in policy, but MSPilot's local PAC intercept service (127.0.0.1:18080/proxy.pac) does not exist on ${input.os}.`,
      remediation:
        "Enforce Shadow AI domain controls on macOS via DNS filtering, SASE, or MDM web content filtering rather than MSPilot local proxy intercept.",
      severity: "warning",
      commands: [`# Configure Shadow AI domain blocks in MDM / DNS filter; MSPilot PAC intercept is Windows-only.`],
    });
  } else if (input.shadowAiBlockingOn && input.corporatePacUrl) {
    causes.push({
      code: "DRIFT_CORPORATE_PAC_CONFLICT",
      title: "Shadow AI PAC conflicts with corporate AutoConfigURL",
      evidence: `Shadow AI intercept (http://127.0.0.1:18080/proxy.pac) conflicts with existing corporate PAC (${input.corporatePacUrl}); prior AutoConfigURL baseline is stored in %ProgramData%\\MSPilotSystem\\intercept.json.`,
      remediation:
        "Audit `%ProgramData%\\MSPilotSystem\\intercept.json` to confirm upstream PAC chaining, exempt MSPilot gateway hosts in the corporate PAC, or disable local PAC override where corporate proxy/SASE already governs Shadow AI.",
      severity: "warning",
      commands: [
        `Get-Content "$env:ProgramData\\MSPilotSystem\\intercept.json"`,
        `Get-ItemProperty "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name AutoConfigURL`,
        `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" status`,
      ],
    });
  }

  // Compute agentExitCode via strict precedence
  let agentExitCode: 0 | 1 | 2 | 3 | 4 | 5 = 0;
  for (const code of EXIT_CODE_PRECEDENCE) {
    if (causes.some((c) => c.exitCode === code)) {
      agentExitCode = code;
      break;
    }
  }

  // MSPilot RMM wrapper converts exit 4 (pending approval) to exit 0 printing `mspilot_pending`
  const rmmWrapperExitCode: 0 | 1 | 2 | 3 | 5 = agentExitCode === 4 ? 0 : agentExitCode;

  const hasCritical = causes.some((c) => c.severity === "critical");
  const hasWarning = causes.some((c) => c.severity === "warning");
  const severity: EndpointDiagnosis["severity"] = hasCritical ? "critical" : hasWarning ? "warning" : "ok";

  let statusLabel: string;
  if (agentExitCode === 2) {
    statusLabel = "Refused — Privilege / Context Error (Exit 2)";
  } else if (agentExitCode === 5) {
    statusLabel = "Refused — Unsafe macOS Shared Directory (Exit 5)";
  } else if (agentExitCode === 1) {
    statusLabel = "Failed — Platform / Invocation Error (Exit 1)";
  } else if (agentExitCode === 3) {
    statusLabel = "Failed — Gateway Routing / DNS / HIPAA Error (Exit 3)";
  } else if (agentExitCode === 4) {
    statusLabel = "Pending Approval — mspilot_pending (Agent Exit 4 / RMM Exit 0)";
  } else if (input.nativeModeHold) {
    statusLabel = "Overlay Drift — native_mode_hold Active (Exit 0)";
  } else if (input.multiUserSandboxLeftover) {
    statusLabel = "Runtime Conflict — CodexSandboxService Event 1003 (Exit 0)";
  } else if (hasWarning) {
    statusLabel = "Warning — Proxy / Platform Policy Drift (Exit 0)";
  } else {
    statusLabel = "Healthy — Enrolled & Overlays Managed (Exit 0)";
  }

  const remediationCommands = Array.from(
    new Set(
      causes.length > 0
        ? causes.flatMap((c) => c.commands)
        : [
            input.os === "windows_x64"
              ? `& "$env:ProgramFiles\\MSPilot\\mspilot-agent.exe" status`
              : `"/Library/Application Support/MSPilot/mspilot-agent" status`,
          ]
    )
  );

  return {
    agentExitCode,
    rmmWrapperExitCode,
    statusLabel,
    severity,
    rootCauses: causes.map(({ code, title, evidence, remediation }) => ({
      code,
      title,
      evidence,
      remediation,
    })),
    overlays: buildOverlays(input, agentExitCode),
    remediationCommands,
    customerSlackUpdate: buildSlackUpdate(input, causes, agentExitCode),
  };
}

export const FDE_INCIDENT_TICKETS: FdeIncidentTicket[] = [
  {
    id: "FDE-101",
    channel: "#acme-msp-support",
    reportedBy: "Jordan (Apex MSP Tier 2)",
    reportedAt: "2026-12-21T09:14:00Z",
    vagueReport:
      "ACME-PC-14 shows enrolled in the portal, but Claude Desktop and Claude Code are bypassing DLP rules after a tech toggled Native Mode during troubleshooting last week.",
    input: {
      hostname: "ACME-PC-14",
      clientName: "Acme Manufacturing",
      os: "windows_x64",
      rmmProvider: "ninja",
      command: "pull",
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
      nativeModeHold: true,
      corporatePacUrl: null,
      shadowAiBlockingOn: false,
      multiUserSandboxLeftover: false,
      macosSharedDirSymlinkOrUserOwned: false,
      agentVersion: "0.12.44",
    },
  },
  {
    id: "FDE-102",
    channel: "#medcare-onboarding",
    reportedBy: "Priya (MedCare Clinic IT)",
    reportedAt: "2026-12-21T10:02:00Z",
    vagueReport:
      "New exam-room workstation MED-WIN-08 keeps throwing enroll_error in NinjaOne right after we turned HIPAA mode on for MedCare Clinic.",
    input: {
      hostname: "MED-WIN-08",
      clientName: "MedCare Family Clinic",
      os: "windows_x64",
      rmmProvider: "ninja",
      command: "enroll",
      runAsSystemOrRoot: true,
      powershell32BitWow64: false,
      region: "us",
      gatewayUrl: "https://us.gateway.mspilot.io",
      hipaaClient: true,
      baaSigned: false,
      enrollmentKeyType: "client",
      enrollmentKeyPassedAsFlag: false,
      rmmSyncedDevice: true,
      activeSeats: 8,
      seatCap: 20,
      nativeModeHold: false,
      corporatePacUrl: null,
      shadowAiBlockingOn: false,
      multiUserSandboxLeftover: false,
      macosSharedDirSymlinkOrUserOwned: false,
      agentVersion: "0.12.44",
    },
  },
  {
    id: "FDE-103",
    channel: "#eurofin-rollout",
    reportedBy: "Lukas (EuroFin MSP)",
    reportedAt: "2026-12-21T10:45:00Z",
    vagueReport:
      "Apple Silicon MacBook Pro EU-MAC-02 fails enrollment immediately with exit 3. We pointed Datto RMM to eu.gateway.mspilot.io since the client is in Germany.",
    input: {
      hostname: "EU-MAC-02",
      clientName: "EuroFin Advisory GmbH",
      os: "macos_arm64",
      rmmProvider: "datto_rmm",
      command: "enroll",
      runAsSystemOrRoot: true,
      powershell32BitWow64: false,
      region: "eu",
      gatewayUrl: "https://eu.gateway.mspilot.io",
      hipaaClient: false,
      baaSigned: false,
      enrollmentKeyType: "client",
      enrollmentKeyPassedAsFlag: false,
      rmmSyncedDevice: true,
      activeSeats: 4,
      seatCap: 15,
      nativeModeHold: false,
      corporatePacUrl: null,
      shadowAiBlockingOn: false,
      multiUserSandboxLeftover: false,
      macosSharedDirSymlinkOrUserOwned: false,
      agentVersion: "0.12.44",
    },
  },
  {
    id: "FDE-104",
    channel: "#cw-rmm-escalations",
    reportedBy: "Marcus (Apex MSP)",
    reportedAt: "2026-12-21T11:20:00Z",
    vagueReport:
      "Shared Windows terminal host CW-TERM-03 failed our ConnectWise RMM install script, and now ChatGPT Codex refuses to launch for the afternoon shift with a sandbox owner error.",
    input: {
      hostname: "CW-TERM-03",
      clientName: "Summit Logistics",
      os: "windows_x64",
      rmmProvider: "connectwise_rmm",
      command: "enroll",
      runAsSystemOrRoot: true,
      powershell32BitWow64: true,
      region: "us",
      gatewayUrl: "https://us.gateway.mspilot.io",
      hipaaClient: false,
      baaSigned: false,
      enrollmentKeyType: "client",
      enrollmentKeyPassedAsFlag: false,
      rmmSyncedDevice: true,
      activeSeats: 18,
      seatCap: 30,
      nativeModeHold: false,
      corporatePacUrl: null,
      shadowAiBlockingOn: false,
      multiUserSandboxLeftover: true,
      macosSharedDirSymlinkOrUserOwned: false,
      agentVersion: "0.12.44",
    },
  },
  {
    id: "FDE-105",
    channel: "#finserve-security",
    reportedBy: "Hannah (FinServe Helpdesk)",
    reportedAt: "2026-12-21T12:10:00Z",
    vagueReport:
      "Ever since we switched Shadow AI blocking on for FIN-DESK-22, internal banking portals break whenever VPN reconnects — WinINET proxy settings keep flipping.",
    input: {
      hostname: "FIN-DESK-22",
      clientName: "FinServe Wealth UK",
      os: "windows_x64",
      rmmProvider: "datto_rmm",
      command: "proxy_intercept",
      runAsSystemOrRoot: false,
      powershell32BitWow64: false,
      region: "uk",
      gatewayUrl: "https://uk.gateway.mspilot.io",
      hipaaClient: false,
      baaSigned: false,
      enrollmentKeyType: "client",
      enrollmentKeyPassedAsFlag: false,
      rmmSyncedDevice: true,
      activeSeats: 19,
      seatCap: 40,
      nativeModeHold: false,
      corporatePacUrl: "https://pac.finserve.internal/corp.pac",
      shadowAiBlockingOn: true,
      multiUserSandboxLeftover: false,
      macosSharedDirSymlinkOrUserOwned: false,
      agentVersion: "0.12.44",
    },
  },
  {
    id: "FDE-106",
    channel: "#harbor-deployments",
    reportedBy: "Devon (Tier 1 Tech)",
    reportedAt: "2026-12-21T13:05:00Z",
    vagueReport:
      "Syncro RMM returned exit code 0 on HARBOR-LT-09 so we closed the ticket, but the user still has no managed AI access and the laptop isn't listed under Harbor Accounting.",
    input: {
      hostname: "HARBOR-LT-09",
      clientName: "Harbor Accounting LLP",
      os: "windows_x64",
      rmmProvider: "syncro",
      command: "enroll",
      runAsSystemOrRoot: true,
      powershell32BitWow64: false,
      region: "ca",
      gatewayUrl: "https://ca.gateway.mspilot.io",
      hipaaClient: false,
      baaSigned: false,
      enrollmentKeyType: "global",
      enrollmentKeyPassedAsFlag: false,
      rmmSyncedDevice: false,
      activeSeats: 25,
      seatCap: 25,
      nativeModeHold: false,
      corporatePacUrl: null,
      shadowAiBlockingOn: false,
      multiUserSandboxLeftover: false,
      macosSharedDirSymlinkOrUserOwned: false,
      agentVersion: "0.12.44",
    },
  },
];
