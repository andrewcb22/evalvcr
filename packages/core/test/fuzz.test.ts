import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { canonicalJson, computeFingerprint, validateCassetteV1, validateReportV1 } from "../src/schemas.js";
import { diffValues, sanitizeCassetteName } from "../src/cassette.js";
import { REDACTED_SECRET, passesLuhn, scrubCassette, scrubText, scrubValue } from "../src/scrub.js";
import { diffCassettes } from "../src/diff.js";
import { toSarif } from "../src/reporters/sarif.js";
import type { CassetteV1, ReportV1 } from "../src/types.js";
import { resolve } from "../src/resolve-hook.js";

// Fixed seed makes failures reproducible; fast-check reports the shrink path.
const parsedSeed = Number(process.env.FUZZ_SEED);
const options = {
  seed: process.env.FUZZ_SEED && Number.isFinite(parsedSeed) ? parsedSeed : 20261209,
  numRuns: 300,
};
const json = fc.jsonValue({ maxDepth: 4 });
const alnum = fc.array(fc.constantFrom(..."abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), { minLength: 24, maxLength: 48 }).map((xs) => xs.join(""));

describe("deterministic property checks", () => {
  it("canonicalizes JSON independently of object insertion order", () => {
    fc.assert(fc.property(fc.dictionary(fc.string({ maxLength: 20 }), json, { maxKeys: 12 }), (obj) => {
      const reversed = Object.fromEntries(Object.entries(obj).reverse());
      expect(canonicalJson(obj)).toBe(canonicalJson(reversed));
      expect(JSON.parse(canonicalJson(obj))).toEqual(obj);
    }), options);
  });

  it("fingerprints preserve request semantics and ignore MCP request IDs", () => {
    fc.assert(fc.property(fc.integer(), fc.integer(), fc.integer(), (id1, id2, count) => {
      const request = (id: number) => ({ target: "mcp://tools", mcp: { jsonrpc: "2.0", id, method: "tools/call", params: { count }, transport: "stdio" } });
      const fp = computeFingerprint("mcp.stdio", "mcp", request(id1));
      expect(fp).toMatch(/^[a-f0-9]{64}$/);
      expect(fp).toBe(computeFingerprint("mcp.stdio", "mcp", request(id2)));
      expect(fp).not.toBe(computeFingerprint("mcp.stdio", "other", request(id1)));
    }), options);
  });

  it("redacts safely delimited synthetic provider keys", () => {
    fc.assert(fc.property(alnum, fc.constantFrom("sk-ant-", "sk-proj-", "ghp_", "github_pat_"), (suffix, prefix) => {
      const token = `${prefix}${suffix}`;
      const result = scrubText(`before ${token} after`);
      expect(result).not.toContain(token);
      expect(result).toContain(REDACTED_SECRET);
      expect(result).toContain("before ");
      expect(result).toContain(" after");
    }), options);
  });

  it("rejects malformed schema versions without throwing", () => {
    fc.assert(fc.property(json, (value) => {
      const cassette = validateCassetteV1({ schemaVersion: value });
      const report = validateReportV1({ schemaVersion: value });
      expect(cassette.valid).toBe(false);
      expect(report.valid).toBe(false);
    }), options);
  });

  it("sanitizes arbitrary names to slug characters without path separators", () => {
    fc.assert(fc.property(fc.string(), (input) => {
      const result = sanitizeCassetteName(input);
      expect(result).toMatch(/^[a-z0-9._-]+$/);
      expect(result).not.toMatch(/^[-]|[-]$/);
      expect(result).not.toContain("/");
      expect(result).not.toContain("\\");
    }), options);
  });

  it("finds no drift for equivalent JSON and reports changed scalars", () => {
    fc.assert(fc.property(json, fc.integer(), (value, n) => {
      expect(diffValues(value, JSON.parse(JSON.stringify(value)))).toEqual([]);
      expect(diffValues({ value: n }, { value: n + 1 })).toEqual([{ path: "value", expected: n, actual: n + 1 }]);
    }), options);
  });

  it("checks Luhn digits against an independent implementation", () => {
    fc.assert(fc.property(fc.array(fc.integer({ min: 0, max: 9 }), { minLength: 12, maxLength: 20 }), (digits) => {
      const sum = digits.reduce((total, digit, index) => {
        const doubled = (digits.length - index) % 2 === 0 ? digit * 2 : digit;
        return total + (doubled > 9 ? doubled - 9 : doubled);
      }, 0);
      expect(passesLuhn(digits.join(""))).toBe(digits.length >= 13 && digits.length <= 19 && sum % 10 === 0);
    }), options);
  });

  it("scrubs nested data without mutating input or polluting prototypes", () => {
    fc.assert(fc.property(alnum, (secret) => {
      const input = JSON.parse(`{"__proto__":{"polluted":"${secret}"},"nested":{"apiKey":"${secret}"}}`);
      const original = JSON.stringify(input);
      const output = scrubValue(input);
      expect(JSON.stringify(input)).toBe(original);
      expect(output.nested.apiKey).toBe(REDACTED_SECRET);
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      expect(Object.getPrototypeOf(output)).toBe(Object.prototype);
    }), options);
  });

  it("scrubs cassette metadata without mutating the original", () => {
    fc.assert(fc.property(alnum, (secret) => {
      const cassette: CassetteV1 = {
        schemaVersion: "evalvcr.cassette.v1", id: "id", name: "test",
        createdAt: "2026-01-01T00:00:00Z", updatedAt: "2026-01-01T00:00:00Z",
        runtime: { language: "typescript", sdkVersion: "1" },
        scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
        metadata: { apiKey: secret }, interactions: [],
      };
      expect(validateCassetteV1(cassette).valid).toBe(true);
      const result = scrubCassette(cassette);
      expect(result.metadata?.apiKey).toBe(REDACTED_SECRET);
      expect(cassette.metadata?.apiKey).toBe(secret);
      expect(result.scrubbing.redactedCount).toBeGreaterThan(0);
      expect(validateCassetteV1(JSON.parse(JSON.stringify(result))).valid).toBe(true);
    }), options);
  });

  it("accounts for every added and removed cassette interaction", () => {
    fc.assert(fc.property(fc.integer({ min: 0, max: 12 }), fc.integer({ min: 0, max: 12 }), (a, b) => {
      const make = (count: number): CassetteV1 => ({
        schemaVersion: "evalvcr.cassette.v1", id: "id", name: "test", createdAt: "2026-01-01", updatedAt: "2026-01-01",
        runtime: { language: "typescript", sdkVersion: "1" }, scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
        interactions: Array.from({ length: count }, (_, seq) => ({ seq, kind: "http.fetch", provider: "test", fingerprint: "same", timestamp: "2026-01-01", durationMs: 0, request: { target: "/test" }, response: { status: 200 } })),
      });
      const diff = diffCassettes(make(a), make(b));
      expect(diff.summary.matchedCount).toBe(Math.min(a, b));
      expect(diff.summary.missingCount).toBe(Math.max(a - b, 0));
      expect(diff.summary.extraCount).toBe(Math.max(b - a, 0));
      expect(diff.entries).toHaveLength(Math.max(a, b));
      expect(diff.hasDrift).toBe(a !== b);
    }), options);
  });

  it("preserves finding counts and unique rule identities in SARIF", () => {
    fc.assert(fc.property(fc.array(fc.constantFrom("one", "two", "three"), { maxLength: 20 }), (rules) => {
      const findings = rules.map((ruleId) => ({ ruleId, severity: "warning" as const, message: "test", remediation: "fix" }));
      const report: ReportV1 = {
        schemaVersion: "evalvcr.report.v1", runId: "run", createdAt: "2026-01-01", durationMs: 0, mode: "replay",
        runtime: { language: "typescript", version: "1" }, threshold: 0, status: "passed", exitCode: 0,
        summary: { suitesTotal: 0, suitesPassed: 0, casesTotal: 0, casesPassed: 0, casesFailed: 0, trialsTotal: 0, averageScore: 0, passRate: 0, totalDurationMs: 0, totalTokens: 0, totalCostUsd: 0, findingsCount: findings.length, findingsBySeverity: { error: 0, warning: findings.length, info: 0 } }, suites: [], findings,
      };
      expect(validateReportV1(JSON.parse(JSON.stringify(report))).valid).toBe(true);
      const sarif = toSarif(report);
      expect(sarif.runs[0].results).toHaveLength(findings.length);
      expect(sarif.runs[0].tool.driver.rules).toHaveLength(new Set(rules).size);
      expect(JSON.parse(JSON.stringify(sarif))).toEqual(sarif);
    }), options);
  });

  it("does not resolve traversal specifiers after a module-not-found error", async () => {
    await fc.assert(fc.asyncProperty(alnum, async (part) => {
      const error = Object.assign(new Error("not found"), { code: "ERR_MODULE_NOT_FOUND" });
      const next = async () => { throw error; };
      for (const specifier of [`evalvcr/../${part}`, `evalvcr/${part}/../index`, `@evalvcr/scorers/../${part}`]) {
        await expect(resolve(specifier, {}, next)).rejects.toBe(error);
      }
    }), options);
  });
});
