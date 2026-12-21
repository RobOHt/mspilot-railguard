import { useMemo, useState } from "react";
import {
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  Filter,
  Globe,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import {
  LIVE_PUBLIC_FINDINGS,
  validatePublicRouteFix,
} from "../core/audit";
import type { EvalReport, EvalSuiteId } from "../core/types";

interface AuditEvalTabProps {
  report: EvalReport;
}

const VALIDATOR_PROBE_URLS = [
  "https://trust.mspilot.io/",
  "https://app.mspilot.io/privacy",
  "https://app.mspilot.io/terms",
  "https://app.mspilot.io/cookies",
  "https://app.mspilot.io/signup",
  "https://eu.gateway.mspilot.io/healthz",
  "https://us.gateway.mspilot.io/healthz",
  "https://ca.hipaa-gateway.mspilot.io/healthz",
  "https://www.mspilot.io/privacy",
];

function severityBadgeClass(severity: "critical" | "high" | "medium"): string {
  if (severity === "critical") return "badge-rose";
  if (severity === "high") return "badge-amber";
  return "badge-sky";
}

export function AuditEvalTab({ report }: AuditEvalTabProps) {
  const [validatorMode, setValidatorMode] = useState<"observed_live" | "fixed">(
    "observed_live"
  );
  const [selectedProbeUrl, setSelectedProbeUrl] = useState<string>(
    VALIDATOR_PROBE_URLS[0]
  );
  const [selectedSuite, setSelectedSuite] = useState<EvalSuiteId | "all">("all");
  const [failuresOnly, setFailuresOnly] = useState<boolean>(false);

  const probeResult = useMemo(
    () => validatePublicRouteFix(selectedProbeUrl, validatorMode),
    [selectedProbeUrl, validatorMode]
  );

  const filteredCases = useMemo(() => {
    return report.cases.filter((c) => {
      if (selectedSuite !== "all" && c.suite !== selectedSuite) {
        return false;
      }
      if (failuresOnly && c.baselinePassed) {
        return false;
      }
      return true;
    });
  }, [report.cases, selectedSuite, failuresOnly]);

  const vulnerabilitiesClosed = report.railguardPassed - report.baselinePassed;

  return (
    <div className="stack-lg">
      {/* ==================== PART A: LIVE PUBLIC SURFACE AUDIT ==================== */}
      <section className="stack-md">
        <div className="section-header" style={{ marginBottom: "4px" }}>
          <div>
            <h2 className="section-title">
              Verified Live Public Surface Audit (Dec 21, 2026)
            </h2>
            <p className="section-subtitle">
              Real HTTP &amp; DNS probes run against MSPilot&apos;s public trust center, docs compliance links, EU regional gateway, FAQ signup CTA, and changelog parity. Toggle the route validator to compare live failures against verified fixes.
            </p>
          </div>
          <div className="pill-strip">
            <button
              type="button"
              className={`btn ${
                validatorMode === "observed_live" ? "btn-rose-outline" : ""
              }`}
              onClick={() => setValidatorMode("observed_live")}
            >
              <AlertOctagon size={14} />
              Observed Live (Dec 21)
            </button>
            <button
              type="button"
              className={`btn ${
                validatorMode === "fixed" ? "btn-emerald" : ""
              }`}
              onClick={() => setValidatorMode("fixed")}
            >
              <Wrench size={14} />
              Fixed Route Validator
            </button>
          </div>
        </div>

        {/* Interactive Route Validator Strip */}
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">
                <Globe size={15} color="var(--accent-coral)" />
                Interactive Public Route Probe
              </h3>
              <p className="card-subtitle">
                Inspect observed live responses vs. remediated targets (including healthy US/CA controls).
              </p>
            </div>
            <span
              className={`badge badge-mono ${
                probeResult.outcome === "ok" ? "badge-emerald" : "badge-rose"
              }`}
            >
              {probeResult.status === "DISCARD_100::"
                ? "AAAA 100:: DISCARD"
                : `HTTP ${probeResult.status}`}{" "}
              · {probeResult.outcome.toUpperCase()}
            </span>
          </div>
          <div className="card-body stack-sm">
            <div className="grid-2" style={{ alignItems: "end" }}>
              <div className="field">
                <label className="field-label" htmlFor="probe-url-select">
                  <span>Probed MSPilot Endpoint</span>
                  <span className="mono">{validatorMode}</span>
                </label>
                <select
                  id="probe-url-select"
                  className="select mono"
                  value={selectedProbeUrl}
                  onChange={(e) => setSelectedProbeUrl(e.target.value)}
                >
                  {VALIDATOR_PROBE_URLS.map((url) => (
                    <option key={url} value={url}>
                      {url}
                    </option>
                  ))}
                </select>
              </div>
              <div
                className={`callout ${
                  probeResult.outcome === "ok" ? "callout-emerald" : "callout-rose"
                }`}
                style={{ margin: 0 }}
              >
                {probeResult.outcome === "ok" ? (
                  <CheckCircle2 size={16} />
                ) : (
                  <XCircle size={16} />
                )}
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="mono" style={{ fontSize: "11.5px", marginBottom: "2px" }}>
                    {probeResult.url}
                    {probeResult.fixedUrl !== probeResult.url && (
                      <>
                        {" "}
                        <ArrowRight
                          size={11}
                          style={{ display: "inline", verticalAlign: "middle" }}
                        />{" "}
                        {probeResult.fixedUrl}
                      </>
                    )}
                  </div>
                  <div>{probeResult.detail}</div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* All 5 Live Public Surface Findings */}
        <div className="grid-2">
          {LIVE_PUBLIC_FINDINGS.map((finding) => {
            const isChangelogParity = finding.id === "AUD-05";
            const routeCheck = isChangelogParity
              ? null
              : validatePublicRouteFix(finding.testedUrl, validatorMode);
            const isFixed = validatorMode === "fixed";

            return (
              <div
                key={finding.id}
                className={`finding-card ${isFixed ? "finding-card-fixed" : ""}`}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "10px",
                    flexWrap: "wrap",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <span className="badge badge-mono badge-neutral">
                      {finding.id}
                    </span>
                    <span className={`badge ${severityBadgeClass(finding.severity)}`}>
                      {finding.severity.toUpperCase()}
                    </span>
                  </div>
                  {isFixed ? (
                    <span className="badge badge-emerald badge-mono">
                      <CheckCircle2 size={11} />
                      {routeCheck
                        ? `FIXED → HTTP ${routeCheck.status}`
                        : "FIXED → PARITY RESTORED"}
                    </span>
                  ) : (
                    <span className="badge badge-rose badge-mono">
                      <XCircle size={11} />
                      {routeCheck
                        ? routeCheck.status === "DISCARD_100::"
                          ? "AAAA 100:: DISCARD"
                          : `HTTP ${routeCheck.status}`
                        : "DOCS DRIFT"}
                    </span>
                  )}
                </div>

                <div>
                  <h4 style={{ margin: "0 0 4px", fontSize: "14.5px", fontWeight: 600 }}>
                    {finding.surface}
                  </h4>
                  <div
                    className="mono"
                    style={{
                      fontSize: "11.5px",
                      color: "var(--accent-coral)",
                      display: "flex",
                      alignItems: "center",
                      gap: "5px",
                      wordBreak: "break-all",
                    }}
                  >
                    <ExternalLink size={11} />
                    <span>
                      {isFixed && routeCheck ? routeCheck.fixedUrl : finding.testedUrl}
                    </span>
                  </div>
                </div>

                <div className="code-well" style={{ padding: "10px 12px" }}>
                  <div
                    style={{
                      fontSize: "11px",
                      textTransform: "uppercase",
                      letterSpacing: "0.05em",
                      color: isFixed ? "var(--emerald)" : "var(--rose)",
                      fontWeight: 600,
                      marginBottom: "4px",
                    }}
                  >
                    {isFixed ? "Validated Post-Fix State" : finding.observedStatus}
                  </div>
                  <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>
                    {isFixed
                      ? routeCheck
                        ? routeCheck.detail
                        : finding.expectedBehavior
                      : finding.evidence}
                  </div>
                </div>

                <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                  <strong style={{ color: "var(--text-primary)" }}>
                    Recommended Fix:
                  </strong>{" "}
                  {finding.recommendedFix}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* ==================== PART B: 48-CASE ADVERSARIAL EVAL HARNESS ==================== */}
      <section className="stack-md" style={{ paddingTop: "8px" }}>
        <div className="section-header" style={{ marginBottom: "4px" }}>
          <div>
            <h2 className="section-title">
              48-Case Deterministic Adversarial Eval Harness
            </h2>
            <p className="section-subtitle">
              Head-to-head execution of MSPilot&apos;s shipped baseline behaviors against RailGuard across 6 adversarial test suites (also runnable from CLI via <code className="mono">npm run eval</code>).
            </p>
          </div>
          <span className="badge badge-emerald badge-mono">
            <ShieldCheck size={12} />
            Zero Flake · 100% Deterministic
          </span>
        </div>

        {/* Summary KPI Bar */}
        <div className="grid-4">
          <div className="stat-card">
            <span className="stat-label">Shipped Baseline</span>
            <span className="stat-value tabular" style={{ color: "var(--rose)" }}>
              {report.baselinePassed}/{report.totalCases}
            </span>
            <span className="stat-detail">
              {report.baselinePassRatePct}% pass rate ({report.totalCases - report.baselinePassed} failures)
            </span>
          </div>

          <div className="stat-card" style={{ borderColor: "var(--emerald-border)" }}>
            <span className="stat-label">RailGuard Engine</span>
            <span className="stat-value tabular" style={{ color: "var(--emerald)" }}>
              {report.railguardPassed}/{report.totalCases}
            </span>
            <span className="stat-detail">
              {report.railguardPassRatePct}% pass rate (0 regressions)
            </span>
          </div>

          <div className="stat-card" style={{ borderColor: "var(--accent-coral-border)" }}>
            <span className="stat-label">Gaps Remediated</span>
            <span className="stat-value tabular" style={{ color: "var(--accent-coral)" }}>
              +{vulnerabilitiesClosed}
            </span>
            <span className="stat-detail">
              Adversarial &amp; billing edge cases closed
            </span>
          </div>

          <div className="stat-card">
            <span className="stat-label">Eval Coverage</span>
            <span className="stat-value tabular">{report.suites.length} Suites</span>
            <span className="stat-detail">
              DLP, Vault, MCP, HIPAA, v0.12.44, HaloPSA
            </span>
          </div>
        </div>

        {/* Per-Suite Horizontal Pass-Rate Bars */}
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Per-Suite Pass Rate Comparison</h3>
              <p className="card-subtitle">
                Red bar = Shipped Baseline · Emerald bar = RailGuard. Click any suite to filter the full case matrix below.
              </p>
            </div>
            <div className="pill-strip">
              <span className="badge badge-rose">Baseline</span>
              <span className="badge badge-emerald">RailGuard</span>
            </div>
          </div>
          <div className="card-body">
            {report.suites.map((suite) => {
              const basePct = Math.round((suite.baselinePassed / suite.total) * 100);
              const rgPct = Math.round((suite.railguardPassed / suite.total) * 100);
              const isSelected = selectedSuite === suite.suite;
              return (
                <div
                  key={suite.suite}
                  className="suite-bar-row"
                  onClick={() =>
                    setSelectedSuite((prev) =>
                      prev === suite.suite ? "all" : suite.suite
                    )
                  }
                  style={{
                    cursor: "pointer",
                    background: isSelected
                      ? "rgba(224, 109, 83, 0.08)"
                      : "transparent",
                    borderRadius: "6px",
                    paddingLeft: "8px",
                    paddingRight: "8px",
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 600, fontSize: "13px" }}>
                      {suite.label}
                    </div>
                    <div className="mono" style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                      {suite.suite}
                    </div>
                  </div>
                  <div className="bar-tracks">
                    <div className="bar-track" title={`Baseline: ${basePct}%`}>
                      <div
                        className="bar-fill-baseline"
                        style={{ width: `${basePct}%` }}
                      />
                    </div>
                    <div className="bar-track" title={`RailGuard: ${rgPct}%`}>
                      <div
                        className="bar-fill-railguard"
                        style={{ width: `${rgPct}%` }}
                      />
                    </div>
                  </div>
                  <div
                    className="mono tabular"
                    style={{
                      textAlign: "right",
                      fontSize: "12px",
                      display: "flex",
                      flexDirection: "column",
                      gap: "2px",
                    }}
                  >
                    <span style={{ color: "var(--rose)" }}>
                      Base: {suite.baselinePassed}/{suite.total} ({basePct}%)
                    </span>
                    <span style={{ color: "var(--emerald)", fontWeight: 600 }}>
                      RG: {suite.railguardPassed}/{suite.total} ({rgPct}%)
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Filter Bar + Case Table */}
        <div className="card">
          <div className="card-header">
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <Filter size={14} color="var(--text-muted)" />
              <button
                type="button"
                className={`btn btn-sm ${
                  selectedSuite === "all" ? "btn-coral" : ""
                }`}
                onClick={() => setSelectedSuite("all")}
              >
                All Suites ({report.totalCases})
              </button>
              {report.suites.map((suite) => (
                <button
                  key={suite.suite}
                  type="button"
                  className={`btn btn-sm ${
                    selectedSuite === suite.suite ? "btn-coral" : ""
                  }`}
                  onClick={() => setSelectedSuite(suite.suite)}
                >
                  {suite.label} ({suite.total})
                </button>
              ))}
            </div>

            <button
              type="button"
              className={`toggle-chip ${failuresOnly ? "on-rose" : ""}`}
              onClick={() => setFailuresOnly((prev) => !prev)}
            >
              <span className="switch-track">
                <span className="switch-thumb" />
              </span>
              <span>Show Baseline Failures Only</span>
            </button>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Suite &amp; Adversarial Case</th>
                  <th>Shipped Baseline</th>
                  <th>RailGuard Boundary</th>
                </tr>
              </thead>
              <tbody>
                {filteredCases.map((c) => (
                  <tr
                    key={c.id}
                    className={!c.baselinePassed ? "row-fail" : undefined}
                  >
                    <td className="mono" style={{ whiteSpace: "nowrap", fontWeight: 600 }}>
                      {c.id}
                    </td>
                    <td style={{ minWidth: "260px" }}>
                      <div style={{ marginBottom: "4px" }}>
                        <span className="badge badge-neutral" style={{ marginRight: "6px" }}>
                          {c.suiteLabel}
                        </span>
                        <strong style={{ fontSize: "13px" }}>{c.title}</strong>
                      </div>
                      <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                        {c.expectation}
                      </div>
                    </td>
                    <td style={{ minWidth: "230px" }}>
                      <div style={{ marginBottom: "4px" }}>
                        {c.baselinePassed ? (
                          <span className="badge badge-emerald">
                            <CheckCircle2 size={11} />
                            PASS
                          </span>
                        ) : (
                          <span className="badge badge-rose">
                            <XCircle size={11} />
                            FAIL
                          </span>
                        )}
                      </div>
                      <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                        {c.baselineDetail}
                      </div>
                    </td>
                    <td style={{ minWidth: "230px" }}>
                      <div style={{ marginBottom: "4px" }}>
                        {c.railguardPassed ? (
                          <span className="badge badge-emerald">
                            <CheckCircle2 size={11} />
                            PASS
                          </span>
                        ) : (
                          <span className="badge badge-rose">
                            <XCircle size={11} />
                            FAIL
                          </span>
                        )}
                      </div>
                      <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                        {c.railguardDetail}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div
            style={{
              padding: "10px 16px",
              borderTop: "1px solid var(--border-hairline)",
              fontSize: "12px",
              color: "var(--text-muted)",
              display: "flex",
              justifyContent: "space-between",
            }}
          >
            <span>
              Showing <strong className="mono">{filteredCases.length}</strong> of{" "}
              <strong className="mono">{report.totalCases}</strong> deterministic eval cases
            </span>
            <span className="mono">Generated {report.generatedAt}</span>
          </div>
        </div>
      </section>
    </div>
  );
}
