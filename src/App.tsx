import { useMemo, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Cpu,
  Receipt,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { runEvalHarness } from "./core/evalHarness";
import { DlpMcpTab } from "./components/DlpMcpTab";
import { FdeTriageTab } from "./components/FdeTriageTab";
import { HaloBillingTab } from "./components/HaloBillingTab";
import { AuditEvalTab } from "./components/AuditEvalTab";

type TabId = "dlp" | "triage" | "billing" | "audit";

interface TabDef {
  id: TabId;
  label: string;
  badge: string;
  icon: typeof ShieldCheck;
}

const TABS: TabDef[] = [
  { id: "dlp", label: "Gateway DLP & MCP", badge: "2-Way", icon: ShieldCheck },
  { id: "triage", label: "FDE Triage (v0.12.44)", badge: "6 Tickets", icon: Terminal },
  { id: "billing", label: "HaloPSA Billing", badge: "48h Rules", icon: Receipt },
  { id: "audit", label: "Live Audit & 48-Case Eval", badge: "48/48", icon: Activity },
];

function RailGuardLogoMark() {
  return (
    <svg
      width="22"
      height="22"
      viewBox="0 0 24 24"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      {/* Geometric chip perimeter */}
      <rect
        x="4.5"
        y="4.5"
        width="15"
        height="15"
        rx="3"
        stroke="#E06D53"
        strokeWidth="1.6"
      />
      {/* Chip pins */}
      <path
        d="M9 1.75V4.5M15 1.75V4.5M9 19.5V22.25M15 19.5V22.25M1.75 9H4.5M1.75 15H4.5M19.5 9H22.25M19.5 15H22.25"
        stroke="#8B93A5"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
      {/* Two-way boundary rails inside chip */}
      <path
        d="M8.5 9.5H15.5M13.5 7.5L15.5 9.5L13.5 11.5"
        stroke="#F3F4F6"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M15.5 14.5H8.5M10.5 12.5L8.5 14.5L10.5 16.5"
        stroke="#34D399"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("dlp");

  const evalReport = useMemo(() => runEvalHarness(), []);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="topbar-row">
            <div className="brand-group">
              <div className="brand-mark">
                <RailGuardLogoMark />
              </div>
              <div className="brand-titles">
                <div className="brand-title-row">
                  <h1 className="brand-name">
                    MSPilot <span>RailGuard</span>
                  </h1>
                  <span className="proto-badge">
                    Independent prototype · v0.12.44 specs
                  </span>
                </div>
                <p className="brand-subtitle">
                  Two-way MCP &amp; Gateway DLP boundary, FDE endpoint triage, HaloPSA billing reconciler &amp; adversarial eval workbench
                </p>
              </div>
            </div>

            <div className="topbar-kpis">
              <button
                type="button"
                className="kpi-pill kpi-pill-emerald kpi-pill-clickable"
                onClick={() => setActiveTab("audit")}
                title="Open 48-Case Deterministic Eval Harness"
              >
                <span className="pulse-dot" />
                <CheckCircle2 size={14} />
                <span className="mono tabular">
                  {evalReport.railguardPassed}/{evalReport.totalCases} Eval Pass
                </span>
              </button>
              <span
                className="kpi-pill kpi-pill-coral"
                title="Runnable local stdio MCP server included via npm run mcp"
              >
                <Cpu size={14} />
                <span className="mono">Stdio MCP Ready</span>
              </span>
            </div>
          </div>

          <nav className="tab-nav" aria-label="Primary workbench views">
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              const badgeText =
                tab.id === "audit"
                  ? `${evalReport.railguardPassed}/${evalReport.totalCases}`
                  : tab.badge;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  className={`tab-btn ${isActive ? "active" : ""}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  <Icon size={15} />
                  <span>{tab.label}</span>
                  <span className="tab-badge">{badgeText}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main className="main-container">
        {activeTab === "dlp" && <DlpMcpTab />}
        {activeTab === "triage" && <FdeTriageTab />}
        {activeTab === "billing" && <HaloBillingTab />}
        {activeTab === "audit" && <AuditEvalTab report={evalReport} />}
      </main>

      <footer className="footer">
        <div className="footer-inner">
          <div>
            <strong>Scope &amp; Provenance:</strong> Deterministic browser simulation paired with a runnable local stdio MCP server (
            <code className="mono">npm run mcp</code>) and 48-case adversarial harness (
            <code className="mono">npm run eval</code>). All SMB tenants, tickets, PII/PHI tokens, and invoices are fictional synthetic fixtures.
          </div>
          <div>
            Independent engineering prototype by <strong>Robin Zhong</strong> · Not affiliated with MSPilot or Personabo Technologies Inc.
          </div>
        </div>
      </footer>
    </div>
  );
}
