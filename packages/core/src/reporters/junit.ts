// packages/core/src/reporters/junit.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | JUnit XML report formatter
//
// Output is byte-identical to python/evalvcr/src/evalvcr/report.py:to_junit.
// Numbers are rounded half-up on integers (never toFixed) so both runtimes
// agree on ties.

import type { ReportCaseV1, ReportV1, SecurityFindingV1 } from "../types.js";

const FINDINGS_SUITE = "evalvcr.findings";

// Characters XML 1.0 does not allow, even escaped.
const INVALID_XML_CHARS = /[^\t\n\r -퟿-�\u{10000}-\u{10FFFF}]/gu;

function escapeXml(value: unknown): string {
  return String(value ?? "")
    .replace(INVALID_XML_CHARS, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function fixed(value: number, digits: number): string {
  const safe = Number.isFinite(value) ? value : 0;
  const scale = 10 ** digits;
  const scaled = Math.floor(Math.abs(safe) * scale + 0.5);
  const whole = Math.floor(scaled / scale);
  const frac = String(scaled % scale).padStart(digits, "0");
  const sign = safe < 0 && scaled !== 0 ? "-" : "";
  return `${sign}${whole}.${frac}`;
}

function seconds(ms: number): string {
  return fixed((Number.isFinite(ms) ? ms : 0) / 1000, 3);
}

function isFailingFinding(finding: SecurityFindingV1): boolean {
  return finding.severity === "error" || finding.severity === "warning";
}

function caseFailure(testCase: ReportCaseV1, threshold: number): string {
  const trialError = (testCase.trials ?? []).find((t) => t.error)?.error;
  const message = trialError
    ? `Trial error: ${trialError.replace(/\r?\n/g, " ")}`
    : `Average score ${fixed(testCase.averageScore, 4)} is below threshold ${fixed(threshold, 4)}`;
  const details: string[] = [];
  for (const trial of testCase.trials ?? []) {
    const scores = (trial.scores ?? [])
      .map((s) => `${s.name}=${fixed(s.score, 4)}`)
      .join(", ");
    details.push(
      `trial ${trial.trialIndex}: score=${fixed(trial.score, 4)}${scores ? ` (${scores})` : ""}`
    );
    if (trial.error) details.push(`  error: ${trial.error}`);
  }
  return `      <failure type="evalvcr.case" message="${escapeXml(message)}">${escapeXml(details.join("\n"))}</failure>\n`;
}

function findingBody(finding: SecurityFindingV1): string {
  const lines = [finding.message];
  if (finding.file) lines.push(`file: ${finding.file}`);
  if (finding.suite) lines.push(`suite: ${finding.suite}`);
  if (finding.caseName) lines.push(`case: ${finding.caseName}`);
  if (finding.evidence) lines.push(`evidence: ${finding.evidence}`);
  if (finding.remediation) lines.push(`remediation: ${finding.remediation}`);
  return lines.join("\n");
}

export function toJunit(report: ReportV1): string {
  const suites = report.suites ?? [];
  const findings = report.findings ?? [];
  const failingFindings = findings.filter(isFailingFinding).length;
  const caseCount = suites.reduce((n, s) => n + s.cases.length, 0);
  const caseFailures = suites.reduce(
    (n, s) => n + s.cases.filter((c) => !c.passed).length,
    0
  );

  let out = '<?xml version="1.0" encoding="UTF-8"?>\n';
  out += `<testsuites name="evalvcr" tests="${caseCount + findings.length}" failures="${caseFailures + failingFindings}" errors="0" time="${seconds(report.durationMs)}">\n`;

  for (const suite of suites) {
    const failed = suite.cases.filter((c) => !c.passed).length;
    out += `  <testsuite name="${escapeXml(suite.name)}" tests="${suite.cases.length}" failures="${failed}" errors="0" skipped="0" time="${seconds(suite.durationMs)}" file="${escapeXml(suite.file)}">\n`;
    for (const testCase of suite.cases) {
      const open = `    <testcase name="${escapeXml(testCase.name)}" classname="${escapeXml(suite.name)}" time="${seconds(testCase.durationMs)}"`;
      if (testCase.passed) {
        out += `${open}/>\n`;
      } else {
        out += `${open}>\n${caseFailure(testCase, suite.threshold)}    </testcase>\n`;
      }
    }
    out += "  </testsuite>\n";
  }

  if (findings.length > 0) {
    out += `  <testsuite name="${FINDINGS_SUITE}" tests="${findings.length}" failures="${failingFindings}" errors="0" skipped="0" time="0.000">\n`;
    for (const finding of findings) {
      const name = finding.caseName
        ? `${finding.ruleId} (${finding.caseName})`
        : finding.ruleId;
      const open = `    <testcase name="${escapeXml(name)}" classname="${FINDINGS_SUITE}" time="0.000"`;
      const body = escapeXml(findingBody(finding));
      if (isFailingFinding(finding)) {
        out += `${open}>\n      <failure type="${escapeXml(finding.severity)}" message="${escapeXml(finding.message)}">${body}</failure>\n    </testcase>\n`;
      } else {
        out += `${open}>\n      <system-out>${body}</system-out>\n    </testcase>\n`;
      }
    }
    out += "  </testsuite>\n";
  }

  out += "</testsuites>\n";
  return out;
}
