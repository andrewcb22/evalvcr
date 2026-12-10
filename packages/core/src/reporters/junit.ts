// packages/core/src/reporters/junit.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | JUnit XML report formatter
//
// Output is byte-identical to python/evalvcr/src/evalvcr/report.py:to_junit.
// Numbers are rounded half-up on integers (never toFixed) so both runtimes
// agree on ties. Scaled values are first trimmed to 15 significant digits so
// binary noise (0.00015 * 1e4 = 1.4999999999999998) does not break a tie.
//
// The report is read defensively: a field with the wrong type is treated as
// missing, the same way in both runtimes, so a hand-edited or partial
// ReportV1 never crashes `export` or makes the two outputs diverge.

import type { ReportV1 } from "../types.js";

const FINDINGS_SUITE = "evalvcr.findings";
// Scaled integers are clamped here so the arithmetic stays exact and
// String() never switches to exponent notation.
const MAX_SCALED = Number.MAX_SAFE_INTEGER;

// Characters XML 1.0 does not allow, even escaped.
const INVALID_XML_CHARS = /[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu;

type Obj = Record<string, unknown>;

function isObj(value: unknown): value is Obj {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function objects(value: unknown): Obj[] {
  return Array.isArray(value) ? value.filter(isObj) : [];
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function num(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function int(value: unknown): string {
  return typeof value === "number" && Number.isSafeInteger(value) ? String(value) : "0";
}

function escapeXml(value: unknown): string {
  return text(value)
    .replace(/\r\n?/g, "\n")
    .replace(INVALID_XML_CHARS, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

// Attribute values are kept on one line.
function escapeAttr(value: unknown): string {
  return escapeXml(value).replace(/\n/g, " ");
}

function roundHalfUp(value: number): number {
  if (value >= MAX_SCALED) return MAX_SCALED;
  return Math.min(Math.floor(Number(value.toPrecision(15)) + 0.5), MAX_SCALED);
}

// `shift` moves the decimal point left after rounding, so milliseconds are
// rounded as integers before they become seconds.
function fixed(value: unknown, digits: number, shift = 0): string {
  const safe = num(value);
  const scaled = roundHalfUp(Math.abs(safe) * 10 ** (digits - shift));
  const scale = 10 ** digits;
  const whole = Math.floor(scaled / scale);
  const frac = String(scaled % scale).padStart(digits, "0");
  const sign = safe < 0 && scaled !== 0 ? "-" : "";
  return `${sign}${whole}.${frac}`;
}

// JUnit times cannot be negative.
function seconds(ms: unknown): string {
  return fixed(Math.max(num(ms), 0), 3, 3);
}

function isFailingFinding(finding: Obj): boolean {
  return finding.severity === "error" || finding.severity === "warning";
}

function caseFailure(testCase: Obj, threshold: unknown): string {
  const trials = objects(testCase.trials);
  const trialError = trials.map((t) => text(t.error)).find((e) => e);
  const failedTrials = trials.filter((t) => t.passed === false);
  let message: string;
  if (trialError) {
    message = `Trial error: ${trialError}`;
  } else if (num(testCase.averageScore) < num(threshold) || failedTrials.length === 0) {
    message = `Average score ${fixed(testCase.averageScore, 4)} is below threshold ${fixed(threshold, 4)}`;
  } else {
    // The average can clear the threshold while a single trial fails.
    const list = failedTrials
      .map((t) => `trial ${int(t.trialIndex)} score=${fixed(t.score, 4)}`)
      .join(", ");
    message = `Failed trials below threshold ${fixed(threshold, 4)}: ${list}`;
  }
  const details: string[] = [];
  for (const trial of trials) {
    const scores = objects(trial.scores)
      .map((s) => `${text(s.name)}=${fixed(s.score, 4)}`)
      .join(", ");
    details.push(
      `trial ${int(trial.trialIndex)}: score=${fixed(trial.score, 4)}${scores ? ` (${scores})` : ""}`
    );
    const error = text(trial.error);
    if (error) details.push(`  error: ${error}`);
  }
  return `      <failure type="evalvcr.case" message="${escapeAttr(message)}">${escapeXml(details.join("\n"))}</failure>\n`;
}

function findingBody(finding: Obj): string {
  const lines = [text(finding.message)];
  const labels: Array<[string, string]> = [
    ["file", "file"],
    ["suite", "suite"],
    ["caseName", "case"],
    ["evidence", "evidence"],
    ["remediation", "remediation"],
  ];
  for (const [key, label] of labels) {
    const value = text(finding[key]);
    if (value) lines.push(`${label}: ${value}`);
  }
  return lines.join("\n");
}

export function toJunit(report: ReportV1): string {
  const raw: unknown = report;
  const root: Obj = isObj(raw) ? raw : {};
  const suites = objects(root.suites);
  const findings = objects(root.findings);
  const failingFindings = findings.filter(isFailingFinding).length;
  const casesOf = (suite: Obj) => objects(suite.cases);
  const caseCount = suites.reduce((n, s) => n + casesOf(s).length, 0);
  const caseFailures = suites.reduce(
    (n, s) => n + casesOf(s).filter((c) => c.passed !== true).length,
    0
  );

  let out = '<?xml version="1.0" encoding="UTF-8"?>\n';
  out += `<testsuites name="evalvcr" tests="${caseCount + findings.length}" failures="${caseFailures + failingFindings}" errors="0" time="${seconds(root.durationMs)}">\n`;

  for (const suite of suites) {
    const cases = casesOf(suite);
    const failed = cases.filter((c) => c.passed !== true).length;
    const suiteName = escapeAttr(suite.name);
    out += `  <testsuite name="${suiteName}" tests="${cases.length}" failures="${failed}" errors="0" skipped="0" time="${seconds(suite.durationMs)}" file="${escapeAttr(suite.file)}">\n`;
    for (const testCase of cases) {
      const open = `    <testcase name="${escapeAttr(testCase.name)}" classname="${suiteName}" time="${seconds(testCase.durationMs)}"`;
      if (testCase.passed === true) {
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
      const ruleId = text(finding.ruleId);
      const caseName = text(finding.caseName);
      const name = caseName ? `${ruleId} (${caseName})` : ruleId;
      const open = `    <testcase name="${escapeAttr(name)}" classname="${FINDINGS_SUITE}" time="0.000"`;
      const body = escapeXml(findingBody(finding));
      if (isFailingFinding(finding)) {
        out += `${open}>\n      <failure type="${escapeAttr(finding.severity)}" message="${escapeAttr(finding.message)}">${body}</failure>\n    </testcase>\n`;
      } else {
        out += `${open}>\n      <system-out>${body}</system-out>\n    </testcase>\n`;
      }
    }
    out += "  </testsuite>\n";
  }

  out += "</testsuites>\n";
  return out;
}
