// packages/core/src/schemas.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | JCS canonical JSON, SHA-256 fingerprint, schema validators

import { createHash } from "node:crypto";
import { scrubValue } from "./scrub.js";
import type {
  CassetteInteractionRequestV1,
  CassetteV1,
  InteractionKind,
  ReportV1,
} from "./types.js";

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

export function buildFingerprintEnvelopeFromScrubbed(
  kind: InteractionKind,
  provider: string,
  scrubbedReq: CassetteInteractionRequestV1
): Record<string, unknown> {
  return {
    kind,
    provider,
    method: scrubbedReq.method ?? "",
    target: scrubbedReq.target,
    body: scrubbedReq.body ?? null,
    mcp: scrubbedReq.mcp
      ? {
          jsonrpc: "2.0",
          method: scrubbedReq.mcp.method,
          params: scrubbedReq.mcp.params ?? null,
          transport: scrubbedReq.mcp.transport,
        }
      : null,
    sdk: scrubbedReq.sdk
      ? {
          adapter: scrubbedReq.sdk.adapter,
          model: scrubbedReq.sdk.model ?? null,
          operation: scrubbedReq.sdk.operation ?? null,
        }
      : null,
  };
}

export function buildFingerprintEnvelope(
  kind: InteractionKind,
  provider: string,
  request: CassetteInteractionRequestV1
): Record<string, unknown> {
  return buildFingerprintEnvelopeFromScrubbed(kind, provider, scrubValue(request));
}

export function computeFingerprintFromScrubbed(
  kind: InteractionKind,
  provider: string,
  scrubbedReq: CassetteInteractionRequestV1
): string {
  const envelope = buildFingerprintEnvelopeFromScrubbed(kind, provider, scrubbedReq);
  return createHash("sha256").update(canonicalJson(envelope), "utf8").digest("hex");
}

export function computeFingerprint(
  kind: InteractionKind,
  provider: string,
  request: CassetteInteractionRequestV1
): string {
  const envelope = buildFingerprintEnvelope(kind, provider, request);
  const serialized = canonicalJson(envelope);
  return createHash("sha256").update(serialized, "utf8").digest("hex");
}

export type ValidationResult<T> =
  | { valid: true; data: T; errors: [] }
  | { valid: false; errors: string[] };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
      if (!isRecord(item.response)) {
        errors.push(`${prefix}.response must be an object`);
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
      if (typeof input.summary[key] !== "number" || !Number.isFinite(input.summary[key])) {
        errors.push(`summary.${key} must be a number`);
      }
    }
    if (!isRecord(input.summary.findingsBySeverity)) {
      errors.push("summary.findingsBySeverity must be an object");
    }
  }
  if (!Array.isArray(input.suites)) {
    errors.push("suites must be an array");
  }
  if (!Array.isArray(input.findings)) {
    errors.push("findings must be an array");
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
