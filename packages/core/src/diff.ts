// packages/core/src/diff.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic Cassette v1 diff & formatters

import { diffValues } from "./cassette.js";
import { buildFingerprintEnvelope } from "./schemas.js";
import { scrubText, scrubValue } from "./scrub.js";
import type {
  CassetteInteractionResponseV1,
  CassetteInteractionV1,
  CassetteV1,
  DriftDiffItem,
} from "./types.js";

export type CassetteDiffStatus = "match" | "drifted" | "missing" | "extra";
export type CassetteDiffFormat = "pretty" | "json" | "markdown";

export interface CassetteDiffField {
  path: string;
  expected: unknown;
  actual: unknown;
}

export interface CassetteDiffEntry {
  seq: number;
  status: CassetteDiffStatus;
  expectedFingerprint?: string;
  actualFingerprint?: string;
  expectedKind?: string;
  actualKind?: string;
  expectedTarget?: string;
  actualTarget?: string;
  diffs: CassetteDiffField[];
}

export interface CassetteDiffSummary {
  baselineInteractions: number;
  actualInteractions: number;
  matchedCount: number;
  driftedCount: number;
  missingCount: number;
  extraCount: number;
  totalDiffs: number;
}

export interface CassetteDiffMetadata {
  name: string;
  language: string;
  sdkVersion: string;
  interactions: number;
}

export interface CassetteDiffReport {
  schemaVersion: "evalvcr.diff.v1";
  hasDrift: boolean;
  ignoreResponse: boolean;
  baseline: CassetteDiffMetadata;
  actual: CassetteDiffMetadata;
  summary: CassetteDiffSummary;
  entries: CassetteDiffEntry[];
}

export interface DiffCassettesOptions {
  ignoreResponse?: boolean;
}

function buildComparableResponse(
  response: CassetteInteractionResponseV1
): Record<string, unknown> {
  const scrubbed = scrubValue(response);
  if (!scrubbed.mcp) {
    return scrubbed as unknown as Record<string, unknown>;
  }
  const { id: _ignoredId, ...mcpRest } = scrubbed.mcp;
  return {
    ...scrubbed,
    mcp: mcpRest,
  };
}

function normalizeDiffItems(items: DriftDiffItem[]): CassetteDiffField[] {
  return items.map((item) => ({
    path: item.path,
    expected: item.expected === undefined ? null : item.expected,
    actual: item.actual === undefined ? null : item.actual,
  }));
}

function comparePair(
  seq: number,
  expected: CassetteInteractionV1,
  actual: CassetteInteractionV1,
  ignoreResponse: boolean
): CassetteDiffEntry {
  const expectedEnv = buildFingerprintEnvelope(
    expected.kind,
    expected.provider,
    expected.request
  );
  const actualEnv = buildFingerprintEnvelope(
    actual.kind,
    actual.provider,
    actual.request
  );
  const envDiffs = normalizeDiffItems(diffValues(expectedEnv, actualEnv));
  const responseDiffs = ignoreResponse
    ? []
    : normalizeDiffItems(
        diffValues(
          buildComparableResponse(expected.response),
          buildComparableResponse(actual.response),
          "response"
        )
      );

  const fingerprintMismatch = expected.fingerprint !== actual.fingerprint;
  const combinedDiffs: CassetteDiffField[] = [...envDiffs, ...responseDiffs];

  if (fingerprintMismatch && envDiffs.length === 0) {
    combinedDiffs.unshift({
      path: "fingerprint",
      expected: expected.fingerprint,
      actual: actual.fingerprint,
    });
  }

  const status: CassetteDiffStatus =
    fingerprintMismatch || combinedDiffs.length > 0 ? "drifted" : "match";

  return {
    seq,
    status,
    expectedFingerprint: expected.fingerprint,
    actualFingerprint: actual.fingerprint,
    expectedKind: expected.kind,
    actualKind: actual.kind,
    expectedTarget: expectedEnv.target as string,
    actualTarget: actualEnv.target as string,
    diffs: combinedDiffs,
  };
}

export function diffCassettes(
  baseline: CassetteV1,
  actual: CassetteV1,
  options: DiffCassettesOptions = {}
): CassetteDiffReport {
  const ignoreResponse = options.ignoreResponse === true;
  const maxLen = Math.max(
    baseline.interactions.length,
    actual.interactions.length
  );

  const entries: CassetteDiffEntry[] = [];
  let matchedCount = 0;
  let driftedCount = 0;
  let missingCount = 0;
  let extraCount = 0;
  let totalDiffs = 0;

  for (let i = 0; i < maxLen; i += 1) {
    const exp = baseline.interactions[i];
    const act = actual.interactions[i];

    if (exp && !act) {
      missingCount += 1;
      const expectedEnv = buildFingerprintEnvelope(exp.kind, exp.provider, exp.request);
      const entry: CassetteDiffEntry = {
        seq: i,
        status: "missing",
        expectedFingerprint: exp.fingerprint,
        expectedKind: exp.kind,
        expectedTarget: expectedEnv.target as string,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: expectedEnv,
            actual: null,
          },
        ],
      };
      totalDiffs += entry.diffs.length;
      entries.push(entry);
      continue;
    }

    if (!exp && act) {
      extraCount += 1;
      const actualEnv = buildFingerprintEnvelope(act.kind, act.provider, act.request);
      const entry: CassetteDiffEntry = {
        seq: i,
        status: "extra",
        actualFingerprint: act.fingerprint,
        actualKind: act.kind,
        actualTarget: actualEnv.target as string,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: null,
            actual: actualEnv,
          },
        ],
      };
      totalDiffs += entry.diffs.length;
      entries.push(entry);
      continue;
    }

    if (exp && act) {
      const entry = comparePair(i, exp, act, ignoreResponse);
      if (entry.status === "match") {
        matchedCount += 1;
      } else {
        driftedCount += 1;
      }
      totalDiffs += entry.diffs.length;
      entries.push(entry);
    }
  }

  return {
    schemaVersion: "evalvcr.diff.v1",
    hasDrift: driftedCount > 0 || missingCount > 0 || extraCount > 0,
    ignoreResponse,
    baseline: {
      name: scrubText(baseline.name),
      language: baseline.runtime.language,
      sdkVersion: baseline.runtime.sdkVersion,
      interactions: baseline.interactions.length,
    },
    actual: {
      name: scrubText(actual.name),
      language: actual.runtime.language,
      sdkVersion: actual.runtime.sdkVersion,
      interactions: actual.interactions.length,
    },
    summary: {
      baselineInteractions: baseline.interactions.length,
      actualInteractions: actual.interactions.length,
      matchedCount,
      driftedCount,
      missingCount,
      extraCount,
      totalDiffs,
    },
    entries,
  };
}

function summarizeValue(value: unknown, maxLen = 140): string {
  const raw = JSON.stringify(value) ?? "null";
  if (raw.length <= maxLen) {
    return raw;
  }
  return `${raw.slice(0, maxLen - 3)}...`;
}

function escapeMarkdownCell(text: string): string {
  const escaped = text
    .replace(/\r?\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'");
  return `\`${escaped}\``;
}

function formatEntryHeader(entry: CassetteDiffEntry): string {
  const kind = entry.actualKind ?? entry.expectedKind ?? "unknown";
  const target = entry.actualTarget ?? entry.expectedTarget ?? "";
  return `#${entry.seq} [${entry.status.toUpperCase()}] ${kind} -> ${target}`;
}

export function formatCassetteDiffPretty(report: CassetteDiffReport): string {
  const verdict = report.hasDrift ? "DRIFT DETECTED" : "CLEAN";
  const { summary } = report;
  const lines: string[] = [
    `evalvcr diff: ${verdict}`,
    `Baseline: ${report.baseline.name} (${report.baseline.language} ${report.baseline.sdkVersion}, ${report.baseline.interactions} interactions)`,
    `Actual:   ${report.actual.name} (${report.actual.language} ${report.actual.sdkVersion}, ${report.actual.interactions} interactions)`,
    `Summary:  matched=${summary.matchedCount} | drifted=${summary.driftedCount} | missing=${summary.missingCount} | extra=${summary.extraCount} | diffs=${summary.totalDiffs}`,
  ];

  if (report.ignoreResponse) {
    lines.push("Scope:    request envelopes & fingerprints only (--ignore-response)");
  }

  for (const entry of report.entries) {
    if (entry.status === "match") {
      lines.push(`  [MATCH]   #${entry.seq} [${entry.expectedKind}] ${entry.expectedTarget}`);
      continue;
    }
    lines.push(`  ${formatEntryHeader(entry)}`);
    if (
      entry.expectedFingerprint &&
      entry.actualFingerprint &&
      entry.expectedFingerprint !== entry.actualFingerprint
    ) {
      lines.push(
        `    fp: ${entry.expectedFingerprint.slice(0, 12)} -> ${entry.actualFingerprint.slice(0, 12)}`
      );
    }
    for (const diff of entry.diffs) {
      lines.push(`    path: ${diff.path}`);
      lines.push(`      - expected: ${summarizeValue(diff.expected)}`);
      lines.push(`      + actual:   ${summarizeValue(diff.actual)}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatCassetteDiffMarkdown(report: CassetteDiffReport): string {
  const badge = report.hasDrift ? "DRIFT DETECTED" : "CLEAN";
  const { summary } = report;
  const lines: string[] = [
    `## evalvcr Cassette Diff: ${badge}`,
    "",
    `- **Baseline:** \`${report.baseline.name}\` (${report.baseline.language} ${report.baseline.sdkVersion}, ${report.baseline.interactions} interactions)`,
    `- **Actual:** \`${report.actual.name}\` (${report.actual.language} ${report.actual.sdkVersion}, ${report.actual.interactions} interactions)`,
    `- **Summary:** ${summary.matchedCount} matched · ${summary.driftedCount} drifted · ${summary.missingCount} missing · ${summary.extraCount} extra (${summary.totalDiffs} field diff(s))`,
  ];

  if (report.ignoreResponse) {
    lines.push("- **Mode:** Request envelopes & fingerprints only (`--ignore-response`)");
  }

  const changedEntries = report.entries.filter((e) => e.status !== "match");
  if (changedEntries.length === 0) {
    lines.push("", "All recorded interactions match with zero drift.");
    return `${lines.join("\n")}\n`;
  }

  lines.push(
    "",
    "| Seq | Status | Kind | Target | Field | Expected | Actual |",
    "| ---: | :--- | :--- | :--- | :--- | :--- | :--- |"
  );

  for (const entry of changedEntries) {
    const kind = entry.actualKind ?? entry.expectedKind ?? "unknown";
    const target = entry.actualTarget ?? entry.expectedTarget ?? "";
    for (const diff of entry.diffs) {
      lines.push(
        `| ${entry.seq} | ${entry.status.toUpperCase()} | ${escapeMarkdownCell(kind)} | ${escapeMarkdownCell(target)} | ${escapeMarkdownCell(diff.path)} | ${escapeMarkdownCell(summarizeValue(diff.expected, 96))} | ${escapeMarkdownCell(summarizeValue(diff.actual, 96))} |`
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatCassetteDiff(
  report: CassetteDiffReport,
  format: CassetteDiffFormat
): string {
  if (format === "json") {
    return `${JSON.stringify(report, null, 2)}\n`;
  }
  if (format === "markdown") {
    return formatCassetteDiffMarkdown(report);
  }
  return formatCassetteDiffPretty(report);
}
