import * as fs from "node:fs";
import * as path from "node:path";
import { runEvalHarness } from "../src/core/evalHarness.js";

const report = runEvalHarness();
const root = process.cwd();

fs.mkdirSync(path.join(root, "docs", "eval"), { recursive: true });
fs.mkdirSync(path.join(root, "public"), { recursive: true });

fs.writeFileSync(path.join(root, "public", "eval-report.json"), JSON.stringify(report, null, 2), "utf8");

const lines: string[] = [
  "# MSPilot RailGuard — 48-Case Adversarial Eval Report",
  "",
  `Generated: \`${report.generatedAt}\``,
  "",
  "| Pipeline | Passed | Total | Pass Rate |",
  "| --- | ---: | ---: | ---: |",
  `| Shipped Baseline | ${report.baselinePassed} | ${report.totalCases} | ${report.baselinePassRatePct.toFixed(1)}% |`,
  `| **RailGuard Engine** | **${report.railguardPassed}** | **${report.totalCases}** | **${report.railguardPassRatePct.toFixed(1)}%** |`,
  "",
  "## Suite Breakdown",
  "",
  "| Suite | Baseline | RailGuard |",
  "| --- | ---: | ---: |",
  ...report.suites.map(
    (s) => `| ${s.label} | ${s.baselinePassed}/${s.total} | **${s.railguardPassed}/${s.total}** |`
  ),
  "",
  "## Case-by-Case Results",
  "",
  "| ID | Suite | Case | Baseline | RailGuard |",
  "| --- | --- | --- | --- | --- |",
  ...report.cases.map(
    (c) =>
      `| ${c.id} | ${c.suiteLabel} | ${c.title} | ${c.baselinePassed ? "PASS" : "FAIL"} (${c.baselineDetail}) | **${c.railguardPassed ? "PASS" : "FAIL"}** (${c.railguardDetail}) |`
  ),
  "",
];

fs.writeFileSync(path.join(root, "docs", "eval", "report.md"), lines.join("\n"), "utf8");

console.log(
  `Eval complete: Baseline ${report.baselinePassed}/${report.totalCases} (${report.baselinePassRatePct.toFixed(1)}%) vs RailGuard ${report.railguardPassed}/${report.totalCases} (${report.railguardPassRatePct.toFixed(1)}%)`
);
if (report.railguardPassed !== report.totalCases) {
  process.exit(1);
}
