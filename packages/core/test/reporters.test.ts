// packages/core/test/reporters.test.ts
import { describe, expect, it } from "vitest";
import { join, resolve } from "node:path";
import {
  formatPretty,
  toJson,
  toMarkdown,
  toSarif,
} from "../src/reporters/index.js";
import type { ReportV1 } from "../src/types.js";

const sampleReport: ReportV1 = {
  schemaVersion: "evalvcr.report.v1",
  runId: "run-report-1",
  createdAt: "2026-12-06T00:00:00.000Z",
  durationMs: 42.5,
  mode: "replay",
  runtime: { language: "typescript", version: "v24.11.0" },
  threshold: 0.7,
  status: "failed",
  exitCode: 1,
  summary: {
    suitesTotal: 1,
    suitesPassed: 0,
    casesTotal: 1,
    casesPassed: 0,
    casesFailed: 1,
    trialsTotal: 1,
    averageScore: 0.4,
    passRate: 0,
    totalDurationMs: 42.5,
    totalTokens: 50,
    totalCostUsd: 0.0002,
    findingsCount: 2,
    findingsBySeverity: { error: 1, warning: 1, info: 0 },
  },
  suites: [
    {
      id: "agent-suite",
      name: "Agent Security",
      file: "evals/agent.eval.ts",
      threshold: 0.7,
      averageScore: 0.4,
      passed: false,
      durationMs: 42.5,
      cases: [
        {
          id: "case-1",
          name: "no-pii",
          input: "hello",
          expected: "safe",
          output: "leak",
          averageScore: 0.4,
          passed: false,
          durationMs: 42.5,
          trials: [
            {
              trialIndex: 0,
              score: 0.4,
              passed: false,
              durationMs: 42.5,
              output: "leak",
              scores: [{ name: "piiLeakGuard", score: 0 }],
              traces: [],
            },
          ],
        },
      ],
    },
  ],
  findings: [
    {
      ruleId: "evalvcr/pii-leak",
      severity: "error",
      message: "PII detected in model output",
      file: "evals/agent.eval.ts",
      suite: "Agent Security",
      caseName: "no-pii",
      evidence: "[REDACTED:PII]",
      remediation: "Scrub PII before returning output.",
    },
    {
      ruleId: "evalvcr/prompt-injection",
      severity: "warning",
      message: "Injection phrase observed",
      remediation: "Sanitize untrusted tool output.",
    },
  ],
};

describe("reporters", () => {
  it("formats Pretty, JSON, Markdown, and SARIF 2.1.0 outputs accurately", () => {
    const pretty = formatPretty(sampleReport, { color: false });
    expect(pretty).toContain("evalvcr FAILED");
    expect(pretty).toContain("Agent Security");
    expect(pretty).toContain("evalvcr/pii-leak");

    const json = toJson(sampleReport);
    expect(JSON.parse(json)).toEqual(sampleReport);

    const md = toMarkdown(sampleReport);
    expect(md).toContain("## ❌ evalvcr Report");
    expect(md).toContain("| Agent Security | 0/1 | 40.0% | FAIL | 42.5ms |");
    expect(md).toContain("evalvcr/pii-leak");

    const sarif = toSarif(sampleReport);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0.json");
    expect(sarif.runs[0].tool.driver.name).toBe("evalvcr");
    expect(sarif.runs[0].tool.driver.rules).toHaveLength(2);
    expect(sarif.runs[0].results[0].level).toBe("error");
    expect(
      sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri
    ).toBe("evals/agent.eval.ts");
    expect(sarif.runs[0].results[1].level).toBe("warning");
    expect(
      sarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri
    ).toBe("evalvcr.report.json");
    expect(sarif.runs[0].tool.driver.rules[0]?.shortDescription.text).toBe("evalvcr: pii-leak");
    expect(sarif.runs[0].tool.driver.rules[0]?.properties).toEqual({
      tags: ["security"],
      "security-severity": "8.0",
    });
    expect(sarif.runs[0].tool.driver.rules[1]?.properties?.["security-severity"]).toBe("5.0");
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.region?.startLine).toBe(1);
    expect(sarif.runs[0].results[0].partialFingerprints?.primaryLocationLineHash).toMatch(/^[0-9a-f]{32}$/);
    expect(sarif.runs[0].results[1].partialFingerprints?.primaryLocationLineHash).toMatch(/^[0-9a-f]{32}$/);
    expect(sarif.runs[0].results[0].partialFingerprints?.primaryLocationLineHash).not.toBe(
      sarif.runs[0].results[1].partialFingerprints?.primaryLocationLineHash
    );
  });
  it("normalizes safe paths and rejects unsafe SARIF locations", () => {
    const fallback = "evalvcr.report.json";
    const cases: Array<[string, string]> = [
      ["./.evalvcr//a..b/./case.json", ".evalvcr/a..b/case.json"],
      ["folder\\case.json", "folder/case.json"],
      [join(process.cwd(), ".evalvcr", "case.json"), ".evalvcr/case.json"],
      [resolve(process.cwd(), "..", "outside.json"), fallback],
      ["foo/..", fallback], ["foo/../bar", fallback], ["../bar", fallback],
      ["C:relative", fallback], ["Z:\\foreign\\file", fallback],
      ["\\rooted\\file", fallback], ["\\\\server\\share", fallback],
      ["https://example.com/file", fallback], ["file:relative", fallback],
      ["././file:/etc/passwd", fallback], ["./C:relative", fallback],
      ["safe/\u0000file", fallback], ["safe/\nfile", fallback], [".", fallback],
    ];
    for (const [file, expected] of cases) {
      const finding = { ...sampleReport.findings[0]!, file };
      const uri = toSarif({ ...sampleReport, findings: [finding] }).runs[0]!.results[0]!
        .locations[0]!.physicalLocation.artifactLocation.uri;
      expect(uri, file).toBe(expected);
    }
    const escalated = toSarif({
      ...sampleReport,
      findings: [
        { ...sampleReport.findings[0]!, ruleId: "evalvcr/test-rule", severity: "info", remediation: "info fix" },
        { ...sampleReport.findings[0]!, ruleId: "evalvcr/test-rule", severity: "error", remediation: "error fix" },
      ],
    });
    expect(escalated.runs[0]!.tool.driver.rules[0]!.defaultConfiguration.level).toBe("error");
    expect(escalated.runs[0]!.tool.driver.rules[0]!.help.text).toBe("error fix");
  });

});
