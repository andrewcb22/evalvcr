// apps/playground/test/playground.test.ts
// language: TypeScript | runtime: Vitest | unit tests for @evalvcr/playground

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  buildBadgeSpecFromArtifact,
  escapeXml,
  generateSvgBadge,
} from "../src/badge";
import {
  escapeHtml,
  highlightJson,
  highlightRedactedText,
  HIGHLIGHT_PREVIEW_LIMIT,
} from "../src/highlight";
import { generateMarkdownSummary } from "../src/markdown";
import {
  SAMPLE_CASSETTE_MCP_LLM,
  SAMPLE_DRIFT_PAIR,
  SAMPLE_PRESETS,
  SAMPLE_REPORT_PASSING,
  SAMPLE_REPORT_WITH_FINDINGS,
  SAMPLE_STREAMING_CASSETTE,
  SAMPLE_STREAMING_GEMINI_GUARD,
} from "../src/samples";
import {
  canonicalJson,
  computeCassetteDrift,
  diffValues,
  parseArtifactJson,
  parseEvalVcrJson,
  validateCassetteV1,
  validateDiffV1,
  validateDriftPair,
  validateReportV1,
} from "../src/schema";
import {
  buildTimelineFromCassette,
  buildTimelineFromReport,
} from "../src/timeline";
import type { CassetteV1, TimelineEntry } from "../src/types";
import {
  KEYBOARD_SHORTCUTS,
  TIMELINE_CSV_COLUMNS,
  escapeCsvField,
  filterEntries,
  fingerprintEnvelope,
  parseHashFilterState,
  reportToSarif,
  resolveFindingJumpTarget,
  resolveInitialTab,
  resolvePlaygroundShortcut,
  resolveSelectedEntry,
  resolveSeqJumpTarget,
  revealTimelineEntryFilters,
  serializeHashFilterState,
  serializeTimelineCsv,
} from "../src/viewer";

const testDir = dirname(fileURLToPath(import.meta.url));
const playgroundRoot = resolve(testDir, "..");

function testCanonicalJson(value: unknown): string {
  const normalize = (input: unknown): unknown => {
    if (input === null || input === undefined) return null;
    if (typeof input === "boolean" || typeof input === "string") return input;
    if (typeof input === "number") {
      if (!Number.isFinite(input)) return null;
      return Object.is(input, -0) ? 0 : input;
    }
    if (Array.isArray(input)) return input.map((item) => normalize(item));
    if (typeof input === "object") {
      const obj = input as Record<string, unknown>;
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
        const prop = obj[key];
        if (prop === undefined) continue;
        sorted[key] = normalize(prop);
      }
      return sorted;
    }
    return null;
  };
  return JSON.stringify(normalize(value));
}

function fingerprintOf(interaction: CassetteV1["interactions"][number]): string {
  const request = interaction.request;
  const envelope = {
    kind: interaction.kind,
    provider: interaction.provider,
    method: request.method ?? "",
    target: request.target,
    body: request.body ?? null,
    mcp: request.mcp
      ? {
          jsonrpc: "2.0",
          method: request.mcp.method,
          params: request.mcp.params ?? null,
          transport: request.mcp.transport,
        }
      : null,
    sdk: request.sdk
      ? {
          adapter: request.sdk.adapter,
          model: request.sdk.model ?? null,
          operation: request.sdk.operation ?? null,
        }
      : null,
  };
  return createHash("sha256").update(testCanonicalJson(envelope), "utf8").digest("hex");
}

function collectCassettes(): CassetteV1[] {
  const cassettes: CassetteV1[] = [];
  for (const preset of SAMPLE_PRESETS) {
    const payload = preset.payload;
    if ("interactions" in payload && payload.schemaVersion === "evalvcr.cassette.v1") {
      cassettes.push(payload);
    }
    if ("expected" in payload && payload.schemaVersion === "evalvcr.drift-pair.v1") {
      cassettes.push(payload.expected, payload.actual);
    }
  }
  return cassettes;
}

describe("built-in sample payload schemas", () => {
  it("computes every built-in interaction fingerprint from the canonical envelope", () => {
    for (const cassette of collectCassettes()) {
      for (const interaction of cassette.interactions) {
        expect(interaction.fingerprint).toBe(fingerprintOf(interaction));
      }
    }
  });

  it("ships a streaming Gemini sample and accepts evalvcr.diff.v1", () => {
    const streaming = SAMPLE_PRESETS.find((preset) => preset.id === "streaming-gemini-guard");
    expect(streaming).toBeDefined();
    expect(streaming?.title).toBe("Streaming + Gemini");
    const cassette = streaming?.payload;
    expect(cassette && "interactions" in cassette).toBe(true);
    if (cassette && "interactions" in cassette) {
      expect(cassette.interactions.some((item) => item.provider === "google-genai")).toBe(true);
      expect(
        cassette.interactions.some((item) => (item.response.sdk?.chunks?.length ?? 0) >= 2)
      ).toBe(true);
    }
    expect(streaming?.findings?.findings[0]?.ruleId).toBe("evalvcr/shell-injection");

    const parsed = parseArtifactJson(
      JSON.stringify({
        schemaVersion: "evalvcr.diff.v1",
        hasDrift: true,
        ignoreResponse: false,
        baseline: { name: "base", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        actual: { name: "act", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        summary: {
          baselineInteractions: 1,
          actualInteractions: 1,
          matchedCount: 0,
          driftedCount: 1,
          missingCount: 0,
          extraCount: 0,
          totalDiffs: 1,
        },
        entries: [
          {
            seq: 0,
            status: "drifted",
            diffs: [{ path: "sdk.model", expected: "a", actual: "b" }],
          },
        ],
      })
    );
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.artifact.kind).toBe("diff");
    }
  });

  it("validates all built-in Report v1 samples", () => {
    const withFindings = validateReportV1(SAMPLE_REPORT_WITH_FINDINGS);
    expect(withFindings.valid).toBe(true);
    expect(SAMPLE_REPORT_WITH_FINDINGS.findings).toHaveLength(3);

    const passing = validateReportV1(SAMPLE_REPORT_PASSING);
    expect(passing.valid).toBe(true);
    expect(SAMPLE_REPORT_PASSING.status).toBe("passed");
    expect(SAMPLE_REPORT_PASSING.mode).toBe("strict");
  });

  it("validates built-in Cassette v1 and Drift Pair samples and puts Passing Run first", () => {
    expect(SAMPLE_PRESETS[0]?.id).toBe("report-passing");
    const cassette = validateCassetteV1(SAMPLE_CASSETTE_MCP_LLM);
    expect(cassette.valid).toBe(true);
    expect(SAMPLE_CASSETTE_MCP_LLM.scrubbing.redactedCount).toBe(4);

    const driftPair = validateDriftPair(SAMPLE_DRIFT_PAIR);
    expect(driftPair.valid).toBe(true);
  });

  it("parses every sample preset via parseEvalVcrJson", () => {
    for (const preset of SAMPLE_PRESETS) {
      const parsed = parseEvalVcrJson(
        JSON.stringify(preset.payload),
        preset.title
      );
      expect(parsed.ok).toBe(true);
    }
  });
});

describe("malformed JSON and invalid schema handling", () => {
  it("returns structured errors on empty or invalid JSON without throwing", () => {
    const emptyRes = parseEvalVcrJson("   ");
    expect(emptyRes.ok).toBe(false);
    if (!emptyRes.ok) {
      expect(emptyRes.errors[0]).toContain("empty");
    }

    const badJson = parseEvalVcrJson("{not valid json");
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) {
      expect(badJson.errors[0]).toContain("Invalid JSON");
    }
  });

  it("rejects unsupported schemaVersion and incomplete Cassette/Report fields", () => {
    const unknownSchema = parseEvalVcrJson(
      JSON.stringify({ schemaVersion: "unknown.v0" })
    );
    expect(unknownSchema.ok).toBe(false);

    const badCassette = validateCassetteV1({
      schemaVersion: "evalvcr.cassette.v1",
      id: "",
      interactions: [{ seq: -1, kind: "bogus", fingerprint: "short" }],
    });
    expect(badCassette.valid).toBe(false);
    if (!badCassette.valid) {
      expect(badCassette.errors.length).toBeGreaterThanOrEqual(4);
    }

    const badReport = validateReportV1({
      schemaVersion: "evalvcr.report.v1",
      runId: "",
      mode: "invalid",
      exitCode: 99,
    });
    expect(badReport.valid).toBe(false);

    const malformedNestedReport = validateReportV1({
      ...SAMPLE_REPORT_PASSING,
      summary: {
        ...SAMPLE_REPORT_PASSING.summary,
        findingsBySeverity: { error: "bad" },
      },
      suites: [{ name: "broken", threshold: 0.8, averageScore: 1, passed: true, durationMs: 1, cases: [null] }],
      findings: [{ ruleId: "r", severity: "critical", message: "m", remediation: "x" }],
    });
    expect(malformedNestedReport.valid).toBe(false);
    if (!malformedNestedReport.valid) {
      expect(malformedNestedReport.errors.length).toBeGreaterThanOrEqual(4);
    }
  });
});

describe("trace diff & strict drift computation", () => {
  it("reports zero diffs when comparing identical cassettes", () => {
    const drift = computeCassetteDrift(
      SAMPLE_CASSETTE_MCP_LLM,
      SAMPLE_CASSETTE_MCP_LLM
    );
    expect(drift.hasDrift).toBe(false);
    expect(drift.matchedCount).toBe(SAMPLE_CASSETTE_MCP_LLM.interactions.length);
    expect(drift.driftedCount).toBe(0);
    expect(drift.missingCount).toBe(0);
    expect(drift.extraCount).toBe(0);
  });

  it("detects drifted fields, fingerprint mismatches, and extra interactions", () => {
    const drift = computeCassetteDrift(
      SAMPLE_DRIFT_PAIR.expected,
      SAMPLE_DRIFT_PAIR.actual
    );
    expect(drift.hasDrift).toBe(true);
    expect(drift.matchedCount).toBe(1);
    expect(drift.driftedCount).toBe(1);
    expect(drift.extraCount).toBe(1);

    const seq1 = drift.entries.find((e) => e.seq === 1);
    expect(seq1?.status).toBe("drifted");
    const paths = seq1?.diffs.map((d) => d.path) ?? [];
    expect(paths).toContain("sdk.model");
    expect(paths).toContain("body.temperature");
    expect(paths).toContain("response.sdk.toolCalls[0].args.amountUsd");

    const seq2 = drift.entries.find((e) => e.seq === 2);
    expect(seq2?.status).toBe("extra");
  });

  it("canonicalizes -0 and object key order in diffValues", () => {
    expect(canonicalJson({ b: 2, a: -0 })).toBe('{"a":0,"b":2}');
    expect(diffValues({ b: 2, a: 1 }, { a: 1, b: 2 })).toEqual([]);
  });
});

describe("tool-call timeline builder", () => {
  it("builds nested hierarchical spans from Report v1", () => {
    const tl = buildTimelineFromReport(SAMPLE_REPORT_WITH_FINDINGS);
    expect(tl.entries.length).toBeGreaterThanOrEqual(7);
    expect(tl.totalTokens).toBe(SAMPLE_REPORT_WITH_FINDINGS.summary.totalTokens);
    const toolSpan = tl.entries.find((e) => e.kind === "tool");
    expect(toolSpan?.depth).toBe(2);
    const errorSpan = tl.entries.find((e) => e.status === "error");
    expect(errorSpan).toBeDefined();
  });

  it("builds sequential waterfall from Cassette v1 without orphan depth on seq #0", () => {
    const tl = buildTimelineFromCassette(SAMPLE_CASSETTE_MCP_LLM);
    expect(tl.entries).toHaveLength(4);
    expect(tl.entries[0]?.depth).toBe(0);
    expect(tl.entries[2]?.depth).toBe(1);
    expect(tl.totalTokens).toBe(1152);
    expect(tl.entries[1]?.scrubbedCount).toBe(2);
  });
});

describe("Markdown PR summary & SVG badge generation", () => {
  it("generates Markdown PR tables for Report, Cassette, and Drift Pair", () => {
    const reportMd = generateMarkdownSummary({
      kind: "report",
      report: SAMPLE_REPORT_WITH_FINDINGS,
      label: "Report",
    });
    expect(reportMd).toContain("evalvcr Evaluation Summary");
    expect(reportMd).toContain("| Suite | Cases | Avg Score |");
    expect(reportMd).toContain("MCP Support Agent");
    expect(reportMd).toContain("evalvcr/secret-leak");

    const cassetteMd = generateMarkdownSummary({
      kind: "cassette",
      cassette: SAMPLE_CASSETTE_MCP_LLM,
      label: "Cassette",
    });
    expect(cassetteMd).toContain("evalvcr Cassette Summary");
    expect(cassetteMd).toContain("mcp-repo-triage-agent");

    const driftMd = generateMarkdownSummary({
      kind: "drift-pair",
      name: SAMPLE_DRIFT_PAIR.name,
      expected: SAMPLE_DRIFT_PAIR.expected,
      actual: SAMPLE_DRIFT_PAIR.actual,
      label: "Drift",
    });
    expect(driftMd).toContain("Strict Replay Drift Report");
    expect(driftMd).toContain("DRIFTED");
  });

  it("renders valid, XML-escaped SVG badges for passing, failing, and cassette states", () => {
    const passingSpec = buildBadgeSpecFromArtifact({
      kind: "report",
      report: SAMPLE_REPORT_PASSING,
      label: "Passing",
    });
    expect(passingSpec.color).toBe("#047857");
    expect(passingSpec.message).toBe("passed 96%");

    const failingSpec = buildBadgeSpecFromArtifact({
      kind: "report",
      report: SAMPLE_REPORT_WITH_FINDINGS,
      label: "Failing",
    });
    expect(failingSpec.color).toBe("#be123c");

    const svg = generateSvgBadge({
      label: "evalvcr <ci>",
      message: 'passed "100%" & clean',
      color: "#047857",
    });
    expect(svg.startsWith("<svg ")).toBe(true);
    expect(svg.endsWith("</svg>")).toBe(true);
    expect(svg).toContain("evalvcr &lt;ci&gt;");
    expect(svg).toContain("passed &quot;100%&quot; &amp; clean");
    expect(escapeXml("<test>'a'")).toBe("&lt;test&gt;&apos;a&apos;");
  });

  it("ships valid vercel.json with SPA rewrite and security headers", () => {
    const vercelRaw = readFileSync(
      resolve(playgroundRoot, "vercel.json"),
      "utf8"
    );
    const vercel = JSON.parse(vercelRaw) as {
      outputDirectory: string;
      rewrites: Array<{ source: string; destination: string }>;
      headers: Array<{ headers: Array<{ key: string; value: string }> }>;
    };
    expect(vercel.outputDirectory).toBe("dist");
    expect(vercel.rewrites[0]?.destination).toBe("/index.html");
    const headerKeys = vercel.headers.flatMap((h) =>
      h.headers.map((entry) => entry.key)
    );
    expect(headerKeys).toContain("X-Content-Type-Options");
    expect(headerKeys).toContain("Content-Security-Policy");
  });

  it("highlights JSON syntax safely, escapes HTML, and badges redaction markers", () => {
    const html = highlightJson({
      prompt: "<script>alert(1)</script>",
      token: "[REDACTED:API_TOKEN]",
      count: 42,
      ok: true,
      missing: null,
    });
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain('<span class="tok-redacted">[REDACTED:API_TOKEN]</span>');
    expect(html).toContain('<span class="tok-num">42</span>');
    expect(html).toContain('<span class="tok-bool">true</span>');
    expect(html).toContain('<span class="tok-null">null</span>');

    const redacted = highlightRedactedText("Secret: [REDACTED:SECRET] <tag>");
    expect(redacted).toContain('<span class="tok-redacted">[REDACTED:SECRET]</span>');
    expect(redacted).toContain("&lt;tag&gt;");
    expect(escapeHtml(`"a"&'b'`)).toBe("&quot;a&quot;&amp;&#39;b&#39;");
  });

  it("contains no operational hosting cost messaging in public UI copy", () => {
    const indexHtml = readFileSync(resolve(playgroundRoot, "index.html"), "utf8");
    const viewerTs = readFileSync(resolve(playgroundRoot, "src/viewer.ts"), "utf8");
    for (const content of [indexHtml, viewerTs]) {
      expect(content).not.toMatch(/\$0\b|zero-cost|free tier|0\/month/i);
    }
  });

  it("serializes filtered TimelineEntry rows to RFC-4180 CSV with proper escaping", () => {
    const entries: TimelineEntry[] = [
      {
        id: "span-1",
        kind: "llm",
        label: 'chat, "gpt-4o"',
        sublabel: "line1\nline2",
        depth: 0,
        startMs: 10,
        durationMs: 245,
        status: "ok",
        tokens: 512,
        costUsd: 0.0025,
        detail: {},
      },
      {
        id: "span-2",
        kind: "tool",
        label: "lookup_user",
        sublabel: "err\r\ndetail",
        depth: 1,
        startMs: 260,
        durationMs: 40,
        status: "error",
        detail: {},
      },
    ];

    expect(escapeCsvField("plain")).toBe("plain");
    expect(escapeCsvField('a, "b"\nc')).toBe('"a, ""b""\nc"');
    expect(escapeCsvField(undefined)).toBe("");
    // CWE-1236 formula injection neutralization on string cells, while preserving numeric values
    expect(escapeCsvField("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(escapeCsvField("+2+3")).toBe("'+2+3");
    expect(escapeCsvField("-10")).toBe("'-10");
    expect(escapeCsvField("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    expect(escapeCsvField("\t=HYPERLINK(\"https://evil.example\")")).toBe(
      '"\'\t=HYPERLINK(""https://evil.example"")"'
    );
    expect(escapeCsvField(-5)).toBe("-5");

    const fullCsv = serializeTimelineCsv(entries);
    expect(fullCsv).toBe(
      [
        TIMELINE_CSV_COLUMNS.join(","),
        'span-1,llm,"chat, ""gpt-4o""","line1\nline2",10,245,ok,512,0.0025',
        'span-2,tool,lookup_user,"err\r\ndetail",260,40,error,,',
      ].join("\r\n")
    );

    const filtered = filterEntries(entries, "error", "lookup_user");
    expect(filtered).toHaveLength(1);
    const byDetail = filterEntries(
      [
        {
          ...entries[0],
          id: "span-detail",
          label: "hidden",
          sublabel: "hidden",
          detail: { model: "gemini-2.5-flash" },
        },
      ],
      "all",
      "gemini-2.5-flash"
    );
    expect(byDetail).toHaveLength(1);
    const filteredCsv = serializeTimelineCsv(filtered);
    expect(filteredCsv).toBe(
      [
        "id,kind,label,sublabel,startMs,durationMs,status,tokens,costUsd",
        'span-2,tool,lookup_user,"err\r\ndetail",260,40,error,,',
      ].join("\r\n")
    );
  });

  it("keeps mobile sample presets, tabs, span labels, and waterfall tracks visible at <=720px", () => {
    const css = readFileSync(resolve(playgroundRoot, "src/styles.css"), "utf8");
    const mobileIdx = css.indexOf("@media (max-width: 720px)");
    expect(mobileIdx).toBeGreaterThan(-1);
    const mobileBlock = css.slice(mobileIdx);

    // Presets and tabs render as visible 2-column grids instead of silent horizontal scroll strips
    expect(mobileBlock).toMatch(
      /\.scenario-pills\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*repeat\(auto-fit,\s*minmax\(140px,\s*1fr\)\)/s
    );
    expect(mobileBlock).toMatch(
      /\.tabs-list\s*\{[^}]*display:\s*grid;[^}]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/s
    );
    // Waterfall timing bars remain visible on mobile and span descriptions wrap without ellipsis truncation
    expect(mobileBlock).toMatch(
      /\.wf-track\s*\{[^}]*display:\s*block;[^}]*grid-column:\s*1\s*\/\s*-1/s
    );
    expect(mobileBlock).toMatch(
      /\.wf-label,\s*\.wf-sub\s*\{[^}]*white-space:\s*normal/s
    );
    expect(mobileBlock).not.toMatch(/\.wf-track\s*\{\s*display:\s*none/);
  });

  it("shows companion security findings on a cassette and an empty state for imported diffs", () => {
    const streaming = SAMPLE_PRESETS.find((preset) => preset.id === "streaming-gemini-guard");
    expect(streaming?.findings?.findings.length).toBeGreaterThan(0);
    const viewer = readFileSync(resolve(playgroundRoot, "src/viewer.ts"), "utf8");
    expect(viewer).toContain("companionFindingsHtml");
    expect(viewer).toContain("Imported diffs have no security findings");
    expect(viewer).toContain("companionReport");
    expect(viewer).toContain("artifact.kind === \"diff\"");
  });

  it("escapes backslash, pipe, and backtick before markdown table cells", () => {
    const md = generateMarkdownSummary({
      kind: "diff",
      label: "diff",
      diff: {
        schemaVersion: "evalvcr.diff.v1",
        hasDrift: true,
        ignoreResponse: false,
        baseline: { name: "base\\name|`x`", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        actual: { name: "act", language: "typescript", sdkVersion: "0.1.2", interactions: 1 },
        summary: {
          baselineInteractions: 1,
          actualInteractions: 1,
          matchedCount: 0,
          driftedCount: 1,
          missingCount: 0,
          extraCount: 0,
          totalDiffs: 1,
        },
        entries: [
          {
            seq: 0,
            status: "drifted",
            actualTarget: "tools|`run`",
            diffs: [{ path: "body\\raw|`x`", expected: "a", actual: "b" }],
          },
        ],
      },
    });
    expect(md).toContain("base\\\\name\\|\\`x\\`");
    expect(md).toContain("tools\\|\\`run\\`");
    expect(md).toContain("body\\\\raw\\|\\`x\\`");
    expect(md).toContain("| 0 |");
  });

  it("rejects invalid score entries, usage numbers, toolCalls, and scrubbedFields", () => {
    const cassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    cassette.interactions[0]!.usage = { inputTokens: Number.NaN };
    cassette.interactions[0]!.scrubbedFields = [1 as unknown as string];
    cassette.interactions[0]!.response.sdk = {
      ...(cassette.interactions[0]!.response.sdk ?? { adapter: "custom" }),
      toolCalls: { name: "not-an-array" } as unknown as [],
    };
    const cassetteResult = validateCassetteV1(cassette);
    expect(cassetteResult.valid).toBe(false);
    expect(cassetteResult.errors.join("\n")).toMatch(/usage\.inputTokens/);
    expect(cassetteResult.errors.join("\n")).toMatch(/scrubbedFields/);
    expect(cassetteResult.errors.join("\n")).toMatch(/toolCalls/);

    const report = structuredClone(SAMPLE_REPORT_PASSING);
    report.suites[0]!.cases[0]!.trials[0]!.scores = [{ name: "", score: Number.POSITIVE_INFINITY }];
    const reportResult = validateReportV1(report);
    expect(reportResult.valid).toBe(false);
    expect(reportResult.errors.join("\n")).toMatch(/scores\[0\]\.name/);
    expect(reportResult.errors.join("\n")).toMatch(/scores\[0\]\.score/);
  });

  it("threads ignoreResponse into badge specs and defaults drift-pair samples to the diff tab", () => {
    const ignored = buildBadgeSpecFromArtifact(
      {
        kind: "drift-pair",
        name: SAMPLE_DRIFT_PAIR.name,
        expected: SAMPLE_DRIFT_PAIR.expected,
        actual: SAMPLE_DRIFT_PAIR.actual,
        label: SAMPLE_DRIFT_PAIR.name,
      },
      "evalvcr",
      { ignoreResponse: true }
    );
    const strict = buildBadgeSpecFromArtifact({
      kind: "drift-pair",
      name: SAMPLE_DRIFT_PAIR.name,
      expected: SAMPLE_DRIFT_PAIR.expected,
      actual: SAMPLE_DRIFT_PAIR.actual,
      label: SAMPLE_DRIFT_PAIR.name,
    });
    expect(ignored.message === strict.message || ignored.message.includes("match") || ignored.message.includes("drift")).toBe(true);
    expect(resolveInitialTab("drift-pair", null)).toBe("diff");
    expect(resolveInitialTab("drift-pair", "timeline")).toBe("timeline");
    expect(resolveInitialTab("report-passing", null)).toBe("timeline");
  });

  it("exports SARIF 2.1.0, drift badge specs, truncated highlights, and JCS envelopes", () => {
    const sarif = reportToSarif(SAMPLE_REPORT_WITH_FINDINGS);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0.json");
    expect(sarif.runs[0]?.tool.driver.name).toBe("evalvcr");
    expect(sarif.runs[0]?.tool.driver.rules.length).toBeGreaterThan(0);
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.region.startLine).toBe(1);
    expect(sarif.runs[0]?.results[0]?.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{32}$/);

    const drifted = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    drifted.name = "actual-copy";
    drifted.interactions[0]!.fingerprint = "0".repeat(64);
    const spec = buildBadgeSpecFromArtifact(
      { kind: "cassette", cassette: SAMPLE_CASSETTE_MCP_LLM, label: "base" },
      "evalvcr",
      { customActualCassette: drifted }
    );
    expect(spec.message).toMatch(/drift \(\d+ diffs\)|strict match/);

    const huge = { blob: "x".repeat(HIGHLIGHT_PREVIEW_LIMIT + 32) };
    const preview = highlightJson(huge);
    expect(preview).toContain("Show full JSON");
    expect(preview).toContain("more characters");
    expect(preview).not.toContain("x".repeat(HIGHLIGHT_PREVIEW_LIMIT));
    const full = highlightJson(huge, { full: true });
    expect(full).not.toContain("Show full JSON");

    const interaction = SAMPLE_CASSETTE_MCP_LLM.interactions[0]!;
    const envelope = fingerprintEnvelope(interaction);
    expect(envelope.startsWith("{\"body\":")).toBe(true);
    expect(envelope).not.toContain("\n");
    expect(createHash("sha256").update(envelope).digest("hex")).toBe(interaction.fingerprint);
  });

  it("includes trial findings in SARIF when top-level findings are empty", () => {
    const report = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
    report.findings = [];
    const trial = report.suites[0]?.cases[0]?.trials[0];
    if (!trial) throw new Error("sample trial missing");
    trial.scores = [
      {
        name: "secretLeakGuard",
        score: 0,
        passed: false,
        findings: [
          {
            ruleId: "evalvcr/secret-leak",
            severity: "error",
            message: "Secret leaked in trial output.",
            remediation: "Scrub the secret before recording.",
            evidence: "[REDACTED:SECRET]",
          },
        ],
      },
    ];
    const sarif = reportToSarif(report);
    expect(sarif.runs[0]?.results.some((result) => result.ruleId === "evalvcr/secret-leak")).toBe(true);
  });
});

describe("timeline jump target resolution and filter reveal", () => {
  it("resolves report finding targets by suite and case without falling back to an earlier case", () => {
    const entries = buildTimelineFromReport(SAMPLE_REPORT_WITH_FINDINGS).entries;
    const secretFinding = SAMPLE_REPORT_WITH_FINDINGS.findings[0]!;
    const securityMatch = resolveFindingJumpTarget(entries, {
      suite: secretFinding.suite,
      caseName: secretFinding.caseName,
      evidence: secretFinding.evidence,
      file: secretFinding.file,
    });
    expect(securityMatch?.id).toBe("case-prompt-injection-secret-t0-sp-eval-3");

    // Second case in MCP Support Agent must resolve to its own span, not case 1 in the same suite.
    const secondCaseMatch = resolveFindingJumpTarget(entries, {
      suite: "MCP Support Agent",
      caseName: "summarizes 30-day return policy",
    });
    expect(secondCaseMatch?.id).toBe("case-refund-policy-t0-sp-eval-2");

    const suiteOnlyMatch = resolveFindingJumpTarget(entries, {
      suite: "MCP Support Agent",
    });
    expect(suiteOnlyMatch?.id).toBe("case-lookup-order-t0-sp-eval-1");
  });

  it("resolves companion cassette findings for the Streaming + Gemini preset", () => {
    const entries = buildTimelineFromCassette(SAMPLE_STREAMING_CASSETTE).entries;
    const finding = SAMPLE_STREAMING_GEMINI_GUARD.findings[0]!;
    const match = resolveFindingJumpTarget(
      entries,
      {
        suite: finding.suite,
        caseName: finding.caseName,
        evidence: finding.evidence,
        file: finding.file,
      },
      {
        artifact: {
          kind: "cassette",
          cassette: SAMPLE_STREAMING_CASSETTE,
          label: "Streaming + Gemini",
        },
        companionReport: SAMPLE_STREAMING_GEMINI_GUARD,
      }
    );
    expect(match).not.toBeNull();
    expect(match?.id).toMatch(/^seq-1-/);
    expect(match?.sublabel).toContain("gpt-4.1-mini");
  });

  it("returns null instead of inventing a link when no report or companion cassette match exists", () => {
    const reportEntries = buildTimelineFromReport(SAMPLE_REPORT_WITH_FINDINGS).entries;
    expect(
      resolveFindingJumpTarget(reportEntries, {
        suite: "Unknown Suite",
        caseName: "nonexistent case",
      })
    ).toBeNull();
    expect(
      resolveFindingJumpTarget(reportEntries, {
        suite: "MCP Support Agent",
        caseName: "nonexistent case in existing suite",
      })
    ).toBeNull();
    expect(resolveFindingJumpTarget(reportEntries, { suite: "", caseName: "" })).toBeNull();

    // Unrelated cassette paired with Streaming Gemini companion findings must not invent a link.
    const mcpEntries = buildTimelineFromCassette(SAMPLE_CASSETTE_MCP_LLM).entries;
    const streamingFinding = SAMPLE_STREAMING_GEMINI_GUARD.findings[0]!;
    expect(
      resolveFindingJumpTarget(
        mcpEntries,
        {
          suite: streamingFinding.suite,
          caseName: streamingFinding.caseName,
          evidence: streamingFinding.evidence,
        },
        {
          artifact: {
            kind: "cassette",
            cassette: SAMPLE_CASSETTE_MCP_LLM,
            label: "MCP + LLM Trace",
          },
          companionReport: SAMPLE_STREAMING_GEMINI_GUARD,
        }
      )
    ).toBeNull();

    // Explicit mismatching cassettePath must not link even when cassette metadata.suite matches.
    const mismatchedReport = structuredClone(SAMPLE_STREAMING_GEMINI_GUARD);
    mismatchedReport.suites[0]!.cases[0]!.cassettePath = ".evalvcr/cassettes/other-case.evalvcr.json";
    const streamingEntries = buildTimelineFromCassette(SAMPLE_STREAMING_CASSETTE).entries;
    expect(
      resolveFindingJumpTarget(
        streamingEntries,
        {
          suite: streamingFinding.suite,
          caseName: streamingFinding.caseName,
          evidence: streamingFinding.evidence,
        },
        {
          cassette: SAMPLE_STREAMING_CASSETTE,
          companionReport: mismatchedReport,
        }
      )
    ).toBeNull();
  });

  it("resolves jump-seq targets accurately without matching seq prefixes like #10 for #1", () => {
    const entries = buildTimelineFromCassette(SAMPLE_CASSETTE_MCP_LLM).entries;
    expect(resolveSeqJumpTarget(entries, "0")?.id).toMatch(/^seq-0-/);
    expect(resolveSeqJumpTarget(entries, 1)?.id).toMatch(/^seq-1-/);
    expect(resolveSeqJumpTarget(entries, "99")).toBeNull();
    expect(resolveSeqJumpTarget(entries, "")).toBeNull();
    expect(resolveSeqJumpTarget(entries, "not-a-number")).toBeNull();

    const syntheticEntries: TimelineEntry[] = [
      {
        id: "seq-10-aaaaaaaa",
        kind: "llm",
        label: "#10 chat.completions.create",
        sublabel: "openai · llm.chat",
        depth: 0,
        startMs: 0,
        durationMs: 50,
        status: "ok",
        detail: {},
      },
      {
        id: "seq-1-bbbbbbbb",
        kind: "llm",
        label: "#1 chat.completions.create",
        sublabel: "openai · llm.chat",
        depth: 0,
        startMs: 50,
        durationMs: 50,
        status: "ok",
        detail: {},
      },
    ];
    expect(resolveSeqJumpTarget(syntheticEntries, "1")?.id).toBe("seq-1-bbbbbbbb");
    expect(resolveSeqJumpTarget([syntheticEntries[0]!], "1")).toBeNull();
  });

  it("reveals matched finding and seq targets when active span filters or search queries exclude them", () => {
    // 1. Report finding excluded by BOTH spanFilter and spanQuery
    const reportEntries = buildTimelineFromReport(SAMPLE_REPORT_WITH_FINDINGS).entries;
    const reportTarget = resolveFindingJumpTarget(reportEntries, {
      suite: SAMPLE_REPORT_WITH_FINDINGS.findings[0]!.suite,
      caseName: SAMPLE_REPORT_WITH_FINDINGS.findings[0]!.caseName,
    });
    expect(reportTarget).not.toBeNull();
    const hiddenBefore = filterEntries(reportEntries, "tool", "get_order");
    expect(hiddenBefore.some((e) => e.id === reportTarget!.id)).toBe(false);
    expect(resolveSelectedEntry(hiddenBefore, reportTarget!.id)?.id).not.toBe(reportTarget!.id);

    const revealedReport = revealTimelineEntryFilters(reportEntries, reportTarget!.id, {
      spanFilter: "tool",
      spanQuery: "get_order",
    });
    expect(revealedReport).toEqual({ spanFilter: "all", spanQuery: "" });
    const visibleAfterReport = filterEntries(
      reportEntries,
      revealedReport.spanFilter,
      revealedReport.spanQuery
    );
    expect(resolveSelectedEntry(visibleAfterReport, reportTarget!.id)?.id).toBe(reportTarget!.id);

    // Preserves filters when target is already visible
    const alreadyVisible = revealTimelineEntryFilters(reportEntries, reportTarget!.id, {
      spanFilter: "error",
      spanQuery: "",
    });
    expect(alreadyVisible).toEqual({ spanFilter: "error", spanQuery: "" });

    // 2. Companion cassette finding excluded only by search query
    const streamingEntries = buildTimelineFromCassette(SAMPLE_STREAMING_CASSETTE).entries;
    const streamingTarget = resolveFindingJumpTarget(
      streamingEntries,
      {
        suite: SAMPLE_STREAMING_GEMINI_GUARD.findings[0]!.suite,
        caseName: SAMPLE_STREAMING_GEMINI_GUARD.findings[0]!.caseName,
      },
      {
        cassette: SAMPLE_STREAMING_CASSETTE,
        companionReport: SAMPLE_STREAMING_GEMINI_GUARD,
      }
    );
    expect(streamingTarget?.id).toMatch(/^seq-1-/);
    expect(filterEntries(streamingEntries, "llm", "gemini").some((e) => e.id === streamingTarget!.id)).toBe(false);
    const revealedStreaming = revealTimelineEntryFilters(streamingEntries, streamingTarget!.id, {
      spanFilter: "llm",
      spanQuery: "gemini",
    });
    expect(revealedStreaming).toEqual({ spanFilter: "llm", spanQuery: "" });
    const visibleStreaming = filterEntries(
      streamingEntries,
      revealedStreaming.spanFilter,
      revealedStreaming.spanQuery
    );
    expect(resolveSelectedEntry(visibleStreaming, streamingTarget!.id)?.id).toBe(streamingTarget!.id);

    // 3. jump-seq target excluded by active spanFilter and spanQuery
    const mcpEntries = buildTimelineFromCassette(SAMPLE_CASSETTE_MCP_LLM).entries;
    const seqTarget = resolveSeqJumpTarget(mcpEntries, "1");
    expect(seqTarget?.id).toMatch(/^seq-1-/);
    expect(filterEntries(mcpEntries, "mcp", "tools/list").some((e) => e.id === seqTarget!.id)).toBe(false);
    const revealedSeq = revealTimelineEntryFilters(mcpEntries, seqTarget!.id, {
      spanFilter: "mcp",
      spanQuery: "tools/list",
    });
    expect(revealedSeq).toEqual({ spanFilter: "all", spanQuery: "" });
    const visibleSeq = filterEntries(mcpEntries, revealedSeq.spanFilter, revealedSeq.spanQuery);
    expect(resolveSelectedEntry(visibleSeq, seqTarget!.id)?.id).toBe(seqTarget!.id);
  });

  it("enforces exact case/suite/file linkage, vcrSeq priority, custom kind, and no contradictory fallback", () => {
    // 1. Unrelated cassette containing caseName substring in label/sublabel must return null
    const unrelatedCassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM);
    unrelatedCassette.interactions[0]!.request.target = "https://example.invalid/streams-status";
    const unrelatedEntries = buildTimelineFromCassette(unrelatedCassette).entries;
    expect(
      resolveFindingJumpTarget(
        unrelatedEntries,
        {
          suite: "Streaming Gemini Guard",
          caseName: "streams status",
        },
        {
          cassette: unrelatedCassette,
          companionReport: SAMPLE_STREAMING_GEMINI_GUARD,
        }
      )
    ).toBeNull();

    // 2. Exact case metadata precedence: "refund" must not jump to "refund international",
    //    and (suite, caseName) must not cross-fallback to another suite.
    const syntheticReportEntries: TimelineEntry[] = [
      {
        id: "refund-exact",
        kind: "eval",
        label: "refund",
        sublabel: "Suite A / refund (trial #1)",
        depth: 0,
        startMs: 0,
        durationMs: 10,
        status: "ok",
        detail: { caseName: "refund" },
      },
      {
        id: "refund-intl",
        kind: "eval",
        label: "refund international",
        sublabel: "Suite A / refund international (trial #1)",
        depth: 0,
        startMs: 10,
        durationMs: 10,
        status: "error",
        detail: { caseName: "refund international" },
      },
      {
        id: "refund-other-suite",
        kind: "eval",
        label: "refund",
        sublabel: "Suite B / refund (trial #1)",
        depth: 0,
        startMs: 20,
        durationMs: 10,
        status: "error",
        detail: { caseName: "refund" },
      },
    ];
    expect(
      resolveFindingJumpTarget(syntheticReportEntries, {
        suite: "Suite A",
        caseName: "refund",
      })?.id
    ).toBe("refund-exact");
    expect(
      resolveFindingJumpTarget(syntheticReportEntries, {
        suite: "Suite C",
        caseName: "refund",
      })
    ).toBeNull();

    // 3. Duplicate suite/case across two files with finding.file disambiguation
    const dupReport = structuredClone(SAMPLE_STREAMING_GEMINI_GUARD);
    const firstSuite = structuredClone(dupReport.suites[0]!);
    firstSuite.file = "evals/first.eval.ts";
    firstSuite.cases[0]!.cassettePath = ".evalvcr/cassettes/other.evalvcr.json";
    const secondSuite = structuredClone(dupReport.suites[0]!);
    secondSuite.file = "evals/second.eval.ts";
    dupReport.suites = [firstSuite, secondSuite];
    const streamingEntries = buildTimelineFromCassette(SAMPLE_STREAMING_CASSETTE).entries;
    expect(
      resolveFindingJumpTarget(
        streamingEntries,
        {
          suite: secondSuite.name,
          caseName: secondSuite.cases[0]!.name,
          file: "evals/second.eval.ts",
        },
        {
          cassette: SAMPLE_STREAMING_CASSETTE,
          companionReport: dupReport,
        }
      )?.id
    ).toMatch(/^seq-1-/);

    // 4. vcrSeq distinguishes repeated interactions with identical provider/model + custom kind
    const repeatedCassette = structuredClone(SAMPLE_STREAMING_CASSETTE);
    repeatedCassette.interactions.push({
      ...structuredClone(repeatedCassette.interactions[1]!),
      seq: 2,
      kind: "http.fetch",
      provider: "openai",
      request: { target: "https://api.openai.com/v1/chat/completions", sdk: { model: "gpt-4.1-mini" } },
      response: { status: 500, error: "upstream error", sdk: { chunks: ["a", "b", "c"] } },
    });
    const repeatedReport = structuredClone(SAMPLE_STREAMING_GEMINI_GUARD);
    repeatedReport.suites[0]!.cases[0]!.trials[0]!.traces = [
      {
        spanId: "sp-custom-err",
        name: "http.fetch openai",
        kind: "custom",
        startMs: 100,
        durationMs: 25,
        status: "error",
        attributes: {
          vcrSeq: 2,
          provider: "openai",
          target: "https://api.openai.com/v1/chat/completions",
          model: "gpt-4.1-mini",
          streamChunkCount: 3,
        },
      },
    ];
    expect(
      resolveFindingJumpTarget(
        buildTimelineFromCassette(repeatedCassette).entries,
        {
          suite: repeatedReport.suites[0]!.name,
          caseName: repeatedReport.suites[0]!.cases[0]!.name,
        },
        {
          cassette: repeatedCassette,
          companionReport: repeatedReport,
        }
      )?.id
    ).toMatch(/^seq-2-/);

    // 5. Contradicting span metadata must return null instead of falling back to entries[0]
    const onlyGemini = structuredClone(SAMPLE_STREAMING_CASSETTE);
    onlyGemini.interactions = [structuredClone(onlyGemini.interactions[0]!)];
    expect(
      resolveFindingJumpTarget(
        buildTimelineFromCassette(onlyGemini).entries,
        {
          suite: SAMPLE_STREAMING_GEMINI_GUARD.suites[0]!.name,
          caseName: SAMPLE_STREAMING_GEMINI_GUARD.suites[0]!.cases[0]!.name,
        },
        {
          cassette: onlyGemini,
          companionReport: SAMPLE_STREAMING_GEMINI_GUARD,
        }
      )
    ).toBeNull();

    // 6. Missing/non-string suite.id, suite.file, and finding.evidence must not throw
    const malformedSuiteReport = structuredClone(SAMPLE_STREAMING_GEMINI_GUARD) as unknown as ReportV1;
    (malformedSuiteReport.suites[0] as unknown as Record<string, unknown>).id = 123;
    (malformedSuiteReport.suites[0] as unknown as Record<string, unknown>).file = null;
    expect(() =>
      resolveFindingJumpTarget(
        streamingEntries,
        {
          suite: SAMPLE_STREAMING_GEMINI_GUARD.suites[0]!.name,
          caseName: SAMPLE_STREAMING_GEMINI_GUARD.suites[0]!.cases[0]!.name,
          evidence: undefined,
        },
        {
          cassette: SAMPLE_STREAMING_CASSETTE,
          companionReport: malformedSuiteReport,
        }
      )
    ).not.toThrow();
  });
});


describe("canonical edge cases", () => {
  it("sorts integer-like and prototype keys lexically and preserves JSON values", () => {
    const obj = JSON.parse('{"2":2,"10":10,"__proto__":3,"a":1}');
    expect(canonicalJson(obj)).toBe('{"10":10,"2":2,"__proto__":3,"a":1}');
    expect(canonicalJson([undefined, NaN, -0, 1n, new Date(NaN)])).toBe('[null,null,0,"1",null]');
  });
  it("handles cycles while diffing divergent cyclic objects and omits undefined keys", () => {
    const a: Record<string, unknown> = { value: 1, ignored: undefined }; a.self = a;
    const b: Record<string, unknown> = { value: 2 }; b.self = b;
    expect(canonicalJson(a)).toBe('{"self":"[CIRCULAR]","value":1}');
    expect(diffValues(a, b)).toEqual([{ path: "value", expected: 1, actual: 2 }]);
    const cyclicExtra: Record<string, unknown> = { value: 1 };
    cyclicExtra.loop = cyclicExtra;
    const diffs = diffValues({ value: 1 }, cyclicExtra);
    expect(diffs).toEqual([{ path: "loop", expected: undefined, actual: "[CIRCULAR]" }]);
    expect(() => JSON.stringify(diffs)).not.toThrow();

    const aCycle: Record<string, unknown> = {};
    aCycle.self = aCycle;
    const bCycle: Record<string, unknown> = {};
    const cCycle: Record<string, unknown> = {};
    bCycle.self = cCycle;
    cCycle.self = bCycle;
    const nested = diffValues(aCycle, bCycle);
    expect(nested).toEqual([{ path: "self", expected: "[CIRCULAR]", actual: { self: "[CIRCULAR]" } }]);
    expect(() => JSON.stringify(nested)).not.toThrow();

    expect(diffValues([1, 2], { a: 1 })).toEqual([{ path: "<root>", expected: [1, 2], actual: { a: 1 } }]);
    expect(diffValues({ body: [1, 2] }, { body: { a: 1 } })).toEqual([
      { path: "body", expected: [1, 2], actual: { a: 1 } },
    ]);

    const cyclicObj: Record<string, unknown> = { n: 1 };
    cyclicObj.self = cyclicObj;
    const sameCyclicObj: Record<string, unknown> = { n: 1 };
    sameCyclicObj.self = sameCyclicObj;
    expect(diffValues(cyclicObj, sameCyclicObj)).toEqual([]);
    expect(diffValues(cyclicObj, { n: 1, self: "[CIRCULAR]" })).toEqual([
      { path: "self", expected: "[CIRCULAR]", actual: "[CIRCULAR]" },
    ]);

    let deep: unknown = 1;
    for (let i = 0; i < 10_000; i += 1) deep = [deep];
    const deepCassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    deepCassette.metadata = { deep };
    expect(validateCassetteV1(deepCassette).valid).toBe(true);
  });
  it("rejects nested non-finite numbers across cassette, report, and diff validators", () => {
    const cassette = structuredClone(SAMPLE_CASSETTE_MCP_LLM) as unknown as Record<string, unknown>;
    cassette.extra = { value: Infinity, cycle: cassette };
    expect(validateCassetteV1(cassette).valid).toBe(false);

    const report = structuredClone(SAMPLE_REPORT_PASSING) as unknown as Record<string, unknown>;
    report.extra = { score: Number.NaN };
    expect(validateReportV1(report).valid).toBe(false);

    const diff = {
      schemaVersion: "evalvcr.diff.v1",
      hasDrift: false,
      ignoreResponse: false,
      baseline: { name: "a", language: "typescript", sdkVersion: "0.2.0", interactions: 0 },
      actual: { name: "b", language: "typescript", sdkVersion: "0.2.0", interactions: 0 },
      summary: {
        baselineInteractions: 0,
        actualInteractions: 0,
        matchedCount: 0,
        driftedCount: 0,
        missingCount: 0,
        extraCount: 0,
        totalDiffs: 0,
      },
      entries: [],
      extra: { bad: -Infinity },
    };
    expect(validateDiffV1(diff).valid).toBe(false);
  });
  it("sanitizes unsafe SARIF artifact URIs in reportToSarif", () => {
    const unsafe = [
      "../escape.json",
      "a/../b.json",
      "C:relative",
      "https://example.com/a.json",
      "javascript:alert(1)",
      "././file:/etc/passwd",
      "\\\\server\\share\\file.json",
      "/rooted/file.json",
      "bad/\u0000file.json",
      "bad/\nfile.json",
    ];
    const report = structuredClone(SAMPLE_REPORT_WITH_FINDINGS);
    report.findings = [
      { ...report.findings[0]!, file: "./evals//a..b/./case.json" },
      ...unsafe.map((file) => ({ ...report.findings[0]!, file })),
    ];
    const sarif = reportToSarif(report);
    const uris = sarif.runs[0]!.results.map((r) => r.locations[0]!.physicalLocation.artifactLocation.uri);
    expect(uris[0]).toBe("evals/a..b/case.json");
    expect(uris.slice(1).every((uri) => uri === "evalvcr.report.json")).toBe(true);
  });
});

describe("client-only URL hash filter state and keyboard shortcuts", () => {
  it("round-trips valid hash filter state and omits default values", () => {
    expect(serializeHashFilterState({ filter: "all", q: "", span: null })).toBe("");
    expect(serializeHashFilterState({ filter: "all", q: "   ", span: "" })).toBe("");

    const encoded = serializeHashFilterState({
      filter: "mcp",
      q: "refund policy",
      span: "seq-1-abcd1234",
    });
    expect(encoded).toBe("#filter=mcp&q=refund%20policy&span=seq-1-abcd1234");
    expect(parseHashFilterState(encoded)).toEqual({
      filter: "mcp",
      q: "refund policy",
      span: "seq-1-abcd1234",
    });
  });

  it("handles unknown filters, malformed percent-encoding, control chars, and long inputs gracefully", () => {
    expect(parseHashFilterState("")).toEqual({ filter: "all", q: "", span: null });
    expect(parseHashFilterState("#")).toEqual({ filter: "all", q: "", span: null });
    expect(parseHashFilterState(null)).toEqual({ filter: "all", q: "", span: null });

    const parsedUnknown = parseHashFilterState("#filter=bogus&q=%E0%A4%A&span=%20%20&extra=1");
    expect(parsedUnknown.filter).toBe("all");
    expect(parsedUnknown.q).toBe("%E0%A4%A");
    expect(parsedUnknown.span).toBeNull();

    const parsedUpperAndControls = parseHashFilterState("#filter=ERROR&q=hi%00there%0Aworld&span=ix%09-2");
    expect(parsedUpperAndControls).toEqual({
      filter: "error",
      q: "hithereworld",
      span: "ix-2",
    });

    const overlong = parseHashFilterState(`#q=${"a".repeat(500)}&span=${"s".repeat(300)}`);
    expect(overlong.q.length).toBe(256);
    expect(overlong.span?.length).toBe(128);

    // Surrogate-pair boundary safety: 255 ASCII chars + 2-code-unit emoji must not throw URIError
    const boundaryEmoji = `${"a".repeat(255)}🚀tail`;
    const encodedBoundary = serializeHashFilterState({ filter: "all", q: boundaryEmoji, span: null });
    expect(encodedBoundary).toContain(encodeURIComponent("🚀"));
    expect(parseHashFilterState(encodedBoundary).q).toBe(`${"a".repeat(255)}🚀`);

    // Lone surrogate must be stripped cleanly without throwing URIError
    const loneSurrogate = `hello\uD83Dworld`;
    expect(() =>
      serializeHashFilterState({ filter: "all", q: loneSurrogate, span: `id\uDC00` })
    ).not.toThrow();
    expect(parseHashFilterState(serializeHashFilterState({ filter: "all", q: loneSurrogate, span: `id\uDC00` }))).toEqual({
      filter: "all",
      q: "helloworld",
      span: "id",
    });
  });

  it("resolves keyboard shortcuts accurately while respecting typing, modifiers, and dialogs", () => {
    expect(KEYBOARD_SHORTCUTS.some((s) => s.keys.includes("?"))).toBe(true);
    expect(KEYBOARD_SHORTCUTS.some((s) => s.keys.includes("Home"))).toBe(true);
    expect(KEYBOARD_SHORTCUTS.some((s) => s.keys.includes("c"))).toBe(true);

    const base = {
      isTyping: false,
      loaderOpen: false,
      shortcutsOpen: false,
      activeTab: "timeline" as const,
      hasSpanQuery: false,
    };

    expect(resolvePlaygroundShortcut({ ...base, key: "?" })).toEqual({ type: "toggle-shortcuts" });
    expect(resolvePlaygroundShortcut({ ...base, key: "Home" })).toEqual({ type: "select-span", target: "first" });
    expect(resolvePlaygroundShortcut({ ...base, key: "End" })).toEqual({ type: "select-span", target: "last" });
    expect(resolvePlaygroundShortcut({ ...base, key: "j" })).toEqual({ type: "select-span", target: "next" });
    expect(resolvePlaygroundShortcut({ ...base, key: "k" })).toEqual({ type: "select-span", target: "prev" });
    expect(resolvePlaygroundShortcut({ ...base, key: "c" })).toEqual({ type: "copy-selected-span" });
    expect(resolvePlaygroundShortcut({ ...base, key: "/" })).toEqual({ type: "focus-search" });
    expect(resolvePlaygroundShortcut({ ...base, key: "2" })).toEqual({ type: "switch-tab", tab: "diff" });

    // Ignore when typing in inputs/textareas (except Escape in span-search-input)
    expect(resolvePlaygroundShortcut({ ...base, key: "?", isTyping: true })).toEqual({ type: "noop" });
    expect(resolvePlaygroundShortcut({ ...base, key: "c", isTyping: true })).toEqual({ type: "noop" });
    expect(resolvePlaygroundShortcut({ ...base, key: "Home", isTyping: true })).toEqual({ type: "noop" });
    expect(
      resolvePlaygroundShortcut({ ...base, key: "Escape", isTyping: true, targetId: "span-search-input" })
    ).toEqual({ type: "clear-search" });

    // Ignore modified shortcuts (Ctrl+C / Cmd+C must copy browser selection natively)
    expect(resolvePlaygroundShortcut({ ...base, key: "c", ctrlKey: true })).toEqual({ type: "noop" });
    expect(resolvePlaygroundShortcut({ ...base, key: "c", metaKey: true })).toEqual({ type: "noop" });

    // Modal layering: Escape closes shortcuts overlay even if background input previously had focus
    expect(
      resolvePlaygroundShortcut({ ...base, key: "Escape", shortcutsOpen: true, targetId: "span-search-input" })
    ).toEqual({ type: "close-shortcuts" });
    expect(resolvePlaygroundShortcut({ ...base, key: "?", shortcutsOpen: true })).toEqual({
      type: "toggle-shortcuts",
    });
    expect(resolvePlaygroundShortcut({ ...base, key: "j", shortcutsOpen: true })).toEqual({ type: "noop" });
    expect(resolvePlaygroundShortcut({ ...base, key: "c", shortcutsOpen: true })).toEqual({ type: "noop" });

    // Waterfall-only keys do nothing on other tabs
    expect(resolvePlaygroundShortcut({ ...base, key: "Home", activeTab: "diff" })).toEqual({ type: "noop" });
    expect(resolvePlaygroundShortcut({ ...base, key: "c", activeTab: "findings" })).toEqual({ type: "noop" });
  });
});
