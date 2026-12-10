// apps/playground/src/schema.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | zero-dependency validation & strict drift diffing

import type {
  CassetteDriftReport,
  CassetteInteractionV1,
  CassetteV1,
  DriftDiffItem,
  DriftPairPayload,
  EvalVcrDiffV1,
  InteractionDriftEntry,
  LoadedArtifact,
  ReportV1,
} from "./types";

const VALID_INTERACTION_KINDS: ReadonlySet<string> = new Set([
  "llm.chat",
  "llm.responses",
  "mcp.stdio",
  "mcp.http",
  "http.fetch",
  "agent.turn",
]);

const VALID_MODES: ReadonlySet<string> = new Set([
  "record",
  "replay",
  "auto",
  "strict",
]);

const VALID_REPORT_STATUSES: ReadonlySet<string> = new Set([
  "passed",
  "failed",
  "error",
]);

const VALID_SPAN_KINDS: ReadonlySet<string> = new Set([
  "eval",
  "llm",
  "mcp",
  "http",
  "tool",
  "custom",
]);

const VALID_SPAN_STATUSES: ReadonlySet<string> = new Set(["ok", "error"]);

const VALID_SEVERITIES: ReadonlySet<string> = new Set([
  "info",
  "warning",
  "error",
]);

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export type ValidationResult<T> =
  | { valid: true; data: T; errors: [] }
  | { valid: false; errors: string[] };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function serializeCanonical(value: unknown, ancestors: WeakSet<object>): string {
  if (value === null || value === undefined || typeof value === "function" || typeof value === "symbol") return "null";
  if (typeof value === "bigint") return JSON.stringify(value.toString());
  if (typeof value === "number") return Number.isFinite(value) ? JSON.stringify(value) : "null";
  if (typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? JSON.stringify(value.toISOString()) : "null";
  if (typeof value !== "object") return "null";
  if (ancestors.has(value)) return JSON.stringify("[CIRCULAR]");
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${Array.from({ length: value.length }, (_, i) => serializeCanonical(value[i], ancestors)).join(",")}]`;
    }
    const obj = value as Record<string, unknown>;
    const fields: string[] = [];
    for (const key of Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
      const prop = obj[key];
      if (prop === undefined || typeof prop === "function" || typeof prop === "symbol") continue;
      fields.push(`${JSON.stringify(key)}:${serializeCanonical(prop, ancestors)}`);
    }
    return `{${fields.join(",")}}`;
  } finally {
    ancestors.delete(value);
  }
}

export function canonicalJson(value: unknown): string {
  return serializeCanonical(value, new WeakSet<object>());
}

function collectNonFinite(root: unknown, errors: string[]): void {
  const seen = new WeakSet<object>();
  const stack: Array<[unknown, string]> = [[root, "$"]];
  while (stack.length > 0) {
    const [value, path] = stack.pop()!;
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        errors.push(`${path} must be a finite number`);
      }
      continue;
    }
    if (value === null || typeof value !== "object" || seen.has(value)) {
      continue;
    }
    seen.add(value);
    if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i -= 1) {
        stack.push([value[i], `${path}[${i}]`]);
      }
    } else {
      const keys = Object.keys(value);
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const key = keys[i]!;
        stack.push([(value as Record<string, unknown>)[key], `${path}.${key}`]);
      }
    }
  }
}

export function validateCassetteV1(input: unknown): ValidationResult<CassetteV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Cassette must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.cassette.v1") {
    errors.push('schemaVersion must equal "evalvcr.cassette.v1"');
  }
  if (typeof input.id !== "string" || input.id.length === 0) {
    errors.push("id must be a non-empty string");
  }
  if (typeof input.name !== "string" || input.name.length === 0) {
    errors.push("name must be a non-empty string");
  }
  if (typeof input.createdAt !== "string") {
    errors.push("createdAt must be an ISO-8601 string");
  }
  if (typeof input.updatedAt !== "string") {
    errors.push("updatedAt must be an ISO-8601 string");
  }
  if (!isRecord(input.runtime)) {
    errors.push("runtime must be an object");
  } else {
    if (
      input.runtime.language !== "typescript" &&
      input.runtime.language !== "python"
    ) {
      errors.push('runtime.language must be "typescript" or "python"');
    }
    if (typeof input.runtime.sdkVersion !== "string") {
      errors.push("runtime.sdkVersion must be a string");
    }
  }
  if (!isRecord(input.scrubbing)) {
    errors.push("scrubbing must be an object");
  } else {
    if (typeof input.scrubbing.enabled !== "boolean") {
      errors.push("scrubbing.enabled must be a boolean");
    }
    if ((typeof input.scrubbing.redactedCount !== "number" || !Number.isFinite(input.scrubbing.redactedCount))) {
      errors.push("scrubbing.redactedCount must be a number");
    }
    if (!Array.isArray(input.scrubbing.rulesApplied)) {
      errors.push("scrubbing.rulesApplied must be an array");
    }
  }
  if (!Array.isArray(input.interactions)) {
    errors.push("interactions must be an array");
  } else {
    input.interactions.forEach((item, idx) => {
      const prefix = `interactions[${idx}]`;
      if (!isRecord(item)) {
        errors.push(`${prefix} must be an object`);
        return;
      }
      if (typeof item.seq !== "number" || !Number.isInteger(item.seq) || item.seq < 0) {
        errors.push(`${prefix}.seq must be a non-negative integer`);
      }
      if (typeof item.kind !== "string" || !VALID_INTERACTION_KINDS.has(item.kind)) {
        errors.push(`${prefix}.kind is invalid`);
      }
      if (typeof item.provider !== "string" || item.provider.length === 0) {
        errors.push(`${prefix}.provider must be a non-empty string`);
      }
      if (
        typeof item.fingerprint !== "string" ||
        !/^[0-9a-f]{64}$/.test(item.fingerprint)
      ) {
        errors.push(`${prefix}.fingerprint must be a 64-char lowercase hex SHA-256`);
      }
      if (typeof item.timestamp !== "string") {
        errors.push(`${prefix}.timestamp must be a string`);
      }
      if (typeof item.durationMs !== "number" || !Number.isFinite(item.durationMs) || item.durationMs < 0) {
        errors.push(`${prefix}.durationMs must be a non-negative number`);
      }
      if (!isRecord(item.request) || typeof item.request.target !== "string") {
        errors.push(`${prefix}.request.target must be a string`);
      }
      if (Array.isArray(item.scrubbedFields) && item.scrubbedFields.some((field) => typeof field !== "string")) {
        errors.push(`${prefix}.scrubbedFields must be an array of strings`);
      }
      if (item.usage !== undefined) {
        if (!isRecord(item.usage)) {
          errors.push(`${prefix}.usage must be an object`);
        } else {
          for (const key of ["inputTokens", "outputTokens", "totalTokens", "costUsd"] as const) {
            if (item.usage[key] !== undefined && !isFiniteNumber(item.usage[key])) {
              errors.push(`${prefix}.usage.${key} must be a finite number`);
            }
          }
        }
      }
      if (isRecord(item.response) && isRecord(item.response.sdk) && item.response.sdk.toolCalls !== undefined) {
        if (!Array.isArray(item.response.sdk.toolCalls)) {
          errors.push(`${prefix}.response.sdk.toolCalls must be an array`);
        }
      }
    });
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }
  collectNonFinite(input, errors);
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return { valid: true, data: input as unknown as CassetteV1, errors: [] };
}

export function validateReportV1(input: unknown): ValidationResult<ReportV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Report must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.report.v1") {
    errors.push('schemaVersion must equal "evalvcr.report.v1"');
  }
  if (typeof input.runId !== "string" || input.runId.length === 0) {
    errors.push("runId must be a non-empty string");
  }
  if (typeof input.createdAt !== "string") {
    errors.push("createdAt must be an ISO-8601 string");
  }
  if (typeof input.durationMs !== "number" || !Number.isFinite(input.durationMs) || input.durationMs < 0) {
    errors.push("durationMs must be a non-negative number");
  }
  if (typeof input.mode !== "string" || !VALID_MODES.has(input.mode)) {
    errors.push("mode must be one of record|replay|auto|strict");
  }
  if (!isRecord(input.runtime)) {
    errors.push("runtime must be an object");
  } else {
    if (
      input.runtime.language !== "typescript" &&
      input.runtime.language !== "python"
    ) {
      errors.push('runtime.language must be "typescript" or "python"');
    }
    if (typeof input.runtime.version !== "string") {
      errors.push("runtime.version must be a string");
    }
  }
  if (typeof input.threshold !== "number" || !Number.isFinite(input.threshold)) {
    errors.push("threshold must be a number");
  }
  if (
    typeof input.status !== "string" ||
    !VALID_REPORT_STATUSES.has(input.status)
  ) {
    errors.push('status must be "passed", "failed", or "error"');
  }
  if (input.exitCode !== 0 && input.exitCode !== 1 && input.exitCode !== 2) {
    errors.push("exitCode must be 0, 1, or 2");
  }
  if (!isRecord(input.summary)) {
    errors.push("summary must be an object");
  } else {
    const requiredNums = [
      "suitesTotal",
      "suitesPassed",
      "casesTotal",
      "casesPassed",
      "casesFailed",
      "trialsTotal",
      "averageScore",
      "passRate",
      "totalDurationMs",
      "totalTokens",
      "totalCostUsd",
      "findingsCount",
    ];
    for (const key of requiredNums) {
      if (!isFiniteNumber(input.summary[key])) {
        errors.push(`summary.${key} must be a finite number`);
      }
    }
    if (!isRecord(input.summary.findingsBySeverity)) {
      errors.push("summary.findingsBySeverity must be an object");
    } else {
      for (const sev of ["error", "warning", "info"]) {
        if (!isFiniteNumber(input.summary.findingsBySeverity[sev])) {
          errors.push(`summary.findingsBySeverity.${sev} must be a finite number`);
        }
      }
    }
  }
  if (!Array.isArray(input.suites)) {
    errors.push("suites must be an array");
  } else {
    input.suites.forEach((suite, sIdx) => {
      const sp = `suites[${sIdx}]`;
      if (!isRecord(suite)) {
        errors.push(`${sp} must be an object`);
        return;
      }
      if (typeof suite.name !== "string" || suite.name.length === 0) {
        errors.push(`${sp}.name must be a non-empty string`);
      }
      if (!isFiniteNumber(suite.threshold) || !isFiniteNumber(suite.averageScore) || !isFiniteNumber(suite.durationMs)) {
        errors.push(`${sp} numeric metrics must be finite numbers`);
      }
      if (typeof suite.passed !== "boolean") {
        errors.push(`${sp}.passed must be a boolean`);
      }
      if (!Array.isArray(suite.cases)) {
        errors.push(`${sp}.cases must be an array`);
        return;
      }
      suite.cases.forEach((c, cIdx) => {
        const cp = `${sp}.cases[${cIdx}]`;
        if (!isRecord(c)) {
          errors.push(`${cp} must be an object`);
          return;
        }
        if (typeof c.id !== "string" || typeof c.name !== "string") {
          errors.push(`${cp}.id and ${cp}.name must be strings`);
        }
        if (typeof c.passed !== "boolean" || !isFiniteNumber(c.averageScore) || !isFiniteNumber(c.durationMs)) {
          errors.push(`${cp} passed/averageScore/durationMs are invalid`);
        }
        if (!Array.isArray(c.trials)) {
          errors.push(`${cp}.trials must be an array`);
          return;
        }
        c.trials.forEach((t, tIdx) => {
          const tp = `${cp}.trials[${tIdx}]`;
          if (!isRecord(t)) {
            errors.push(`${tp} must be an object`);
            return;
          }
          if (!isFiniteNumber(t.trialIndex) || !isFiniteNumber(t.score) || !isFiniteNumber(t.durationMs) || typeof t.passed !== "boolean") {
            errors.push(`${tp} trial metrics are invalid`);
          }
          if (!Array.isArray(t.scores)) {
            errors.push(`${tp}.scores must be an array`);
          } else {
            t.scores.forEach((score, scoreIdx) => {
              const spath = `${tp}.scores[${scoreIdx}]`;
              if (!isRecord(score)) {
                errors.push(`${spath} must be an object`);
                return;
              }
              if (typeof score.name !== "string" || score.name.length === 0) {
                errors.push(`${spath}.name must be a non-empty string`);
              }
              if (!isFiniteNumber(score.score)) {
                errors.push(`${spath}.score must be a finite number`);
              }
            });
          }
          if (!Array.isArray(t.traces)) {
            errors.push(`${tp}.traces must be an array`);
          } else {
            t.traces.forEach((tr, trIdx) => {
              const trp = `${tp}.traces[${trIdx}]`;
              if (!isRecord(tr)) {
                errors.push(`${trp} must be an object`);
                return;
              }
              if (typeof tr.spanId !== "string" || typeof tr.name !== "string") {
                errors.push(`${trp}.spanId and ${trp}.name must be strings`);
              }
              if (typeof tr.kind !== "string" || !VALID_SPAN_KINDS.has(tr.kind)) {
                errors.push(`${trp}.kind is invalid`);
              }
              if (typeof tr.status !== "string" || !VALID_SPAN_STATUSES.has(tr.status)) {
                errors.push(`${trp}.status must be "ok" or "error"`);
              }
              if (!isFiniteNumber(tr.startMs) || !isFiniteNumber(tr.durationMs)) {
                errors.push(`${trp}.startMs and ${trp}.durationMs must be finite numbers`);
              }
            });
          }
        });
      });
    });
  }
  if (!Array.isArray(input.findings)) {
    errors.push("findings must be an array");
  } else {
    input.findings.forEach((f, fIdx) => {
      const fp = `findings[${fIdx}]`;
      if (!isRecord(f)) {
        errors.push(`${fp} must be an object`);
        return;
      }
      if (typeof f.ruleId !== "string" || typeof f.message !== "string" || typeof f.remediation !== "string") {
        errors.push(`${fp} ruleId/message/remediation must be strings`);
      }
      if (typeof f.severity !== "string" || !VALID_SEVERITIES.has(f.severity)) {
        errors.push(`${fp}.severity must be info|warning|error`);
      }
    });
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }
  collectNonFinite(input, errors);
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return { valid: true, data: input as unknown as ReportV1, errors: [] };
}

export function validateDriftPair(
  input: unknown
): ValidationResult<DriftPairPayload> {
  if (!isRecord(input)) {
    return { valid: false, errors: ["Drift pair payload must be a JSON object"] };
  }
  const errors: string[] = [];
  if (input.schemaVersion !== "evalvcr.drift-pair.v1") {
    errors.push('schemaVersion must equal "evalvcr.drift-pair.v1"');
  }
  if (typeof input.name !== "string" || input.name.length === 0) {
    errors.push("name must be a non-empty string");
  }
  const expectedResult = validateCassetteV1(input.expected);
  if (!expectedResult.valid) {
    errors.push(...expectedResult.errors.map((err) => `expected.${err}`));
  }
  const actualResult = validateCassetteV1(input.actual);
  if (!actualResult.valid) {
    errors.push(...actualResult.errors.map((err) => `actual.${err}`));
  }
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return {
    valid: true,
    data: input as unknown as DriftPairPayload,
    errors: [],
  };
}

const VALID_DIFF_STATUSES: ReadonlySet<string> = new Set([
  "match",
  "drifted",
  "missing",
  "extra",
]);

export function validateDiffV1(input: unknown): ValidationResult<EvalVcrDiffV1> {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { valid: false, errors: ["Diff report must be a JSON object"] };
  }
  if (input.schemaVersion !== "evalvcr.diff.v1") {
    errors.push('schemaVersion must equal "evalvcr.diff.v1"');
  }
  if (typeof input.hasDrift !== "boolean") {
    errors.push("hasDrift must be a boolean");
  }
  if (typeof input.ignoreResponse !== "boolean") {
    errors.push("ignoreResponse must be a boolean");
  }
  for (const side of ["baseline", "actual"] as const) {
    const meta = input[side];
    if (!isRecord(meta)) {
      errors.push(`${side} must be an object`);
      continue;
    }
    if (typeof meta.name !== "string" || meta.name.length === 0) {
      errors.push(`${side}.name must be a non-empty string`);
    }
    if (typeof meta.language !== "string") {
      errors.push(`${side}.language must be a string`);
    }
    if (typeof meta.sdkVersion !== "string") {
      errors.push(`${side}.sdkVersion must be a string`);
    }
    if (!isFiniteNumber(meta.interactions)) {
      errors.push(`${side}.interactions must be a finite number`);
    }
  }
  if (!isRecord(input.summary)) {
    errors.push("summary must be an object");
  } else {
    for (const key of [
      "baselineInteractions",
      "actualInteractions",
      "matchedCount",
      "driftedCount",
      "missingCount",
      "extraCount",
      "totalDiffs",
    ]) {
      if (!isFiniteNumber(input.summary[key])) {
        errors.push(`summary.${key} must be a finite number`);
      }
    }
  }
  if (!Array.isArray(input.entries)) {
    errors.push("entries must be an array");
  } else {
    input.entries.forEach((entry, idx) => {
      const prefix = `entries[${idx}]`;
      if (!isRecord(entry)) {
        errors.push(`${prefix} must be an object`);
        return;
      }
      if (!isFiniteNumber(entry.seq)) {
        errors.push(`${prefix}.seq must be a finite number`);
      }
      if (typeof entry.status !== "string" || !VALID_DIFF_STATUSES.has(entry.status)) {
        errors.push(`${prefix}.status is invalid`);
      }
      if (!Array.isArray(entry.diffs)) {
        errors.push(`${prefix}.diffs must be an array`);
      } else {
        entry.diffs.forEach((diff, dIdx) => {
          if (!isRecord(diff) || typeof diff.path !== "string") {
            errors.push(`${prefix}.diffs[${dIdx}].path must be a string`);
          }
        });
      }
    });
  }
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  collectNonFinite(input, errors);
  if (errors.length > 0) {
    return { valid: false, errors };
  }
  return { valid: true, data: input as unknown as EvalVcrDiffV1, errors: [] };
}

export type ParseArtifactResult =
  | { ok: true; artifact: LoadedArtifact }
  | { ok: false; errors: string[] };

export function parseEvalVcrJson(
  rawText: string,
  label = "Pasted JSON"
): ParseArtifactResult {
  return parseArtifactJson(rawText, label);
}

export function parseArtifactJson(
  rawText: string,
  label = "Pasted JSON"
): ParseArtifactResult {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return {
      ok: false,
      errors: ["Input is empty. Paste or drop an evalvcr Report v1 or Cassette v1 JSON file."],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Syntax error";
    return {
      ok: false,
      errors: [`Invalid JSON: ${message}`],
    };
  }

  if (!isRecord(parsed)) {
    return {
      ok: false,
      errors: ["Top-level JSON value must be an object with schemaVersion."],
    };
  }

  if (parsed.schemaVersion === "evalvcr.report.v1") {
    const res = validateReportV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return { ok: true, artifact: { kind: "report", report: res.data, label } };
  }

  if (parsed.schemaVersion === "evalvcr.cassette.v1") {
    const res = validateCassetteV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: { kind: "cassette", cassette: res.data, label },
    };
  }

  if (parsed.schemaVersion === "evalvcr.drift-pair.v1") {
    const res = validateDriftPair(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: {
        kind: "drift-pair",
        name: res.data.name,
        expected: res.data.expected,
        actual: res.data.actual,
        label,
      },
    };
  }

  if (parsed.schemaVersion === "evalvcr.diff.v1") {
    const res = validateDiffV1(parsed);
    if (!res.valid) {
      return { ok: false, errors: res.errors };
    }
    return {
      ok: true,
      artifact: { kind: "diff", diff: res.data, label },
    };
  }

  return {
    ok: false,
    errors: [
      `Unsupported or missing schemaVersion (${JSON.stringify(parsed.schemaVersion)}). Expected "evalvcr.report.v1", "evalvcr.cassette.v1", "evalvcr.drift-pair.v1", or "evalvcr.diff.v1".`,
    ],
  };
}

function sanitizeDiffValue(value: unknown, ancestors: Map<object, number>): unknown {
  if (typeof value !== "object" || value === null) return value;
  if (ancestors.has(value)) return "[CIRCULAR]";
  if (value instanceof Date) return value;
  ancestors.set(value, ancestors.size);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => sanitizeDiffValue(item, ancestors));
    }
    if (isPlainObject(value)) {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(value)) {
        Object.defineProperty(out, key, {
          value: sanitizeDiffValue(value[key], ancestors),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    }
    return value;
  } finally {
    ancestors.delete(value);
  }
}

export function diffValues(
  expected: unknown,
  actual: unknown,
  path = ""
): DriftDiffItem[] {
  return compareDiffValues(expected, actual, path, new Map(), new Map(), 0);
}

function compareDiffValues(
  expected: unknown,
  actual: unknown,
  path: string,
  expectedAncestors: Map<object, number>,
  actualAncestors: Map<object, number>,
  depth: number
): DriftDiffItem[] {
  const expDepth = typeof expected === "object" && expected !== null ? expectedAncestors.get(expected) : undefined;
  const actDepth = typeof actual === "object" && actual !== null ? actualAncestors.get(actual) : undefined;
  if (expDepth !== undefined || actDepth !== undefined) {
    if (expDepth !== undefined && actDepth !== undefined && expDepth === actDepth) {
      return [];
    }
    const safeExp = expDepth !== undefined ? "[CIRCULAR]" : sanitizeDiffValue(expected, expectedAncestors);
    const safeAct = actDepth !== undefined ? "[CIRCULAR]" : sanitizeDiffValue(actual, actualAncestors);
    return [{ path: path || "<root>", expected: safeExp, actual: safeAct }];
  }

  if (Array.isArray(expected) && Array.isArray(actual)) {
    expectedAncestors.set(expected, depth);
    actualAncestors.set(actual, depth);
    try {
      const diffs: DriftDiffItem[] = [];
      const maxLen = Math.max(expected.length, actual.length);
      if (expected.length !== actual.length) {
        diffs.push({
          path: `${path}.length`,
          expected: expected.length,
          actual: actual.length,
        });
      }
      for (let i = 0; i < maxLen; i += 1) {
        if (i >= expected.length) {
          diffs.push({
            path: `${path}[${i}]`,
            expected: undefined,
            actual: sanitizeDiffValue(actual[i], actualAncestors),
          });
        } else if (i >= actual.length) {
          diffs.push({
            path: `${path}[${i}]`,
            expected: sanitizeDiffValue(expected[i], expectedAncestors),
            actual: undefined,
          });
        } else {
          diffs.push(
            ...compareDiffValues(expected[i], actual[i], `${path}[${i}]`, expectedAncestors, actualAncestors, depth + 1)
          );
        }
      }
      return diffs;
    } finally {
      expectedAncestors.delete(expected);
      actualAncestors.delete(actual);
    }
  }

  if (isPlainObject(expected) && isPlainObject(actual)) {
    expectedAncestors.set(expected, depth);
    actualAncestors.set(actual, depth);
    try {
      const diffs: DriftDiffItem[] = [];
      const keys = Array.from(
        new Set([...Object.keys(expected), ...Object.keys(actual)])
      ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const key of keys) {
        const nextPath = path ? `${path}.${key}` : key;
        const expHas =
          Object.prototype.hasOwnProperty.call(expected, key) &&
          expected[key] !== undefined &&
          typeof expected[key] !== "function" &&
          typeof expected[key] !== "symbol";
        const actHas =
          Object.prototype.hasOwnProperty.call(actual, key) &&
          actual[key] !== undefined &&
          typeof actual[key] !== "function" &&
          typeof actual[key] !== "symbol";
        if (!expHas && !actHas) continue;
        if (!expHas) {
          diffs.push({ path: nextPath, expected: undefined, actual: sanitizeDiffValue(actual[key], actualAncestors) });
        } else if (!actHas) {
          diffs.push({ path: nextPath, expected: sanitizeDiffValue(expected[key], expectedAncestors), actual: undefined });
        } else {
          diffs.push(
            ...compareDiffValues(expected[key], actual[key], nextPath, expectedAncestors, actualAncestors, depth + 1)
          );
        }
      }
      return diffs;
    } finally {
      expectedAncestors.delete(expected);
      actualAncestors.delete(actual);
    }
  }

  if (canonicalJson(expected) === canonicalJson(actual)) {
    return [];
  }

  return [{
    path: path || "<root>",
    expected: sanitizeDiffValue(expected, expectedAncestors),
    actual: sanitizeDiffValue(actual, actualAncestors),
  }];
}

function buildComparableEnvelope(interaction: CassetteInteractionV1): Record<string, unknown> {
  return {
    kind: interaction.kind,
    provider: interaction.provider,
    method: interaction.request.method ?? "",
    target: interaction.request.target,
    body: interaction.request.body ?? null,
    mcp: interaction.request.mcp
      ? {
          jsonrpc: "2.0",
          method: interaction.request.mcp.method,
          params: interaction.request.mcp.params ?? null,
          transport: interaction.request.mcp.transport,
        }
      : null,
    sdk: interaction.request.sdk
      ? {
          adapter: interaction.request.sdk.adapter,
          model: interaction.request.sdk.model ?? null,
          operation: interaction.request.sdk.operation ?? null,
        }
      : null,
  };
}

function buildComparableResponse(
  response: CassetteInteractionV1["response"]
): Record<string, unknown> {
  if (!response.mcp) {
    return response as unknown as Record<string, unknown>;
  }
  const { id: _ignoredId, ...mcpRest } = response.mcp;
  return {
    ...response,
    mcp: mcpRest,
  };
}

export function computeCassetteDrift(
  expected: CassetteV1,
  actual: CassetteV1,
  options: { ignoreResponse?: boolean } = {}
): CassetteDriftReport {
  const ignoreResponse = options.ignoreResponse === true;
  const maxLen = Math.max(expected.interactions.length, actual.interactions.length);
  const entries: InteractionDriftEntry[] = [];
  let matchedCount = 0;
  let driftedCount = 0;
  let missingCount = 0;
  let extraCount = 0;

  for (let i = 0; i < maxLen; i += 1) {
    const exp = expected.interactions[i];
    const act = actual.interactions[i];

    if (exp && !act) {
      missingCount += 1;
      entries.push({
        seq: i,
        status: "missing",
        expectedFingerprint: exp.fingerprint,
        expectedKind: exp.kind,
        expectedTarget: exp.request.target,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: buildComparableEnvelope(exp),
            actual: undefined,
          },
        ],
      });
      continue;
    }

    if (!exp && act) {
      extraCount += 1;
      entries.push({
        seq: i,
        status: "extra",
        actualFingerprint: act.fingerprint,
        actualKind: act.kind,
        actualTarget: act.request.target,
        diffs: [
          {
            path: `interactions[${i}]`,
            expected: undefined,
            actual: buildComparableEnvelope(act),
          },
        ],
      });
      continue;
    }

    if (exp && act) {
      const envDiffs = diffValues(
        buildComparableEnvelope(exp),
        buildComparableEnvelope(act)
      );
      const responseDiffs = ignoreResponse
        ? []
        : diffValues(
            buildComparableResponse(exp.response),
            buildComparableResponse(act.response),
            "response"
          );
      const fingerprintMismatch = exp.fingerprint !== act.fingerprint;
      const combinedDiffs: DriftDiffItem[] = [...envDiffs, ...responseDiffs];

      if (fingerprintMismatch && envDiffs.length === 0) {
        combinedDiffs.unshift({
          path: "fingerprint",
          expected: exp.fingerprint,
          actual: act.fingerprint,
        });
      }

      if (fingerprintMismatch || combinedDiffs.length > 0) {
        driftedCount += 1;
        entries.push({
          seq: i,
          status: "drifted",
          expectedFingerprint: exp.fingerprint,
          actualFingerprint: act.fingerprint,
          expectedKind: exp.kind,
          actualKind: act.kind,
          expectedTarget: exp.request.target,
          actualTarget: act.request.target,
          diffs: combinedDiffs,
        });
      } else {
        matchedCount += 1;
        entries.push({
          seq: i,
          status: "match",
          expectedFingerprint: exp.fingerprint,
          actualFingerprint: act.fingerprint,
          expectedKind: exp.kind,
          actualKind: act.kind,
          expectedTarget: exp.request.target,
          actualTarget: act.request.target,
          diffs: [],
        });
      }
    }
  }

  return {
    hasDrift: driftedCount > 0 || missingCount > 0 || extraCount > 0,
    matchedCount,
    driftedCount,
    missingCount,
    extraCount,
    entries,
  };
}
