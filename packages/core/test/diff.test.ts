// packages/core/test/diff.test.ts
// language: TypeScript | runtime: Vitest | unit, CLI E2E & cross-language parity tests for `evalvcr diff`

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  diffCassettes,
  formatCassetteDiff,
  type CassetteDiffReport,
} from "../src/diff.js";
import { computeFingerprint } from "../src/schemas.js";
import type { CassetteInteractionV1, CassetteV1 } from "../src/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const cliPath = resolve(here, "../dist/cli.js");
const pySrcPath = resolve(here, "../../../python/evalvcr/src");

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-diff-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeInteraction(
  seq: number,
  overrides: Partial<CassetteInteractionV1> = {}
): CassetteInteractionV1 {
  const kind = overrides.kind ?? "llm.chat";
  const provider = overrides.provider ?? "openai";
  const request = overrides.request ?? {
    method: "POST",
    target: "/v1/chat/completions",
    body: {
      model: "gpt-4o-mini",
      temperature: 0,
      messages: [{ role: "user", content: "Check refund policy" }],
    },
    sdk: {
      adapter: "openai",
      model: "gpt-4o-mini",
      operation: "chat.completions.create",
    },
  };
  const response = overrides.response ?? {
    status: 200,
    sdk: {
      text: "Refunds are eligible within 30 days.",
      toolCalls: [{ name: "get_invoice", args: { invoiceId: "inv_901", amountUsd: 49 } }],
    },
  };
  return {
    seq,
    kind,
    provider,
    fingerprint: overrides.fingerprint ?? computeFingerprint(kind, provider, request),
    timestamp: overrides.timestamp ?? "2026-12-06T00:00:00.000Z",
    durationMs: overrides.durationMs ?? 12,
    request,
    response,
  };
}

function makeCassette(
  name: string,
  interactions: CassetteInteractionV1[],
  language: "typescript" | "python" = "typescript"
): CassetteV1 {
  return {
    schemaVersion: "evalvcr.cassette.v1",
    id: `cass-${name}`,
    name,
    createdAt: "2026-12-06T00:00:00.000Z",
    updatedAt: "2026-12-06T00:00:00.000Z",
    runtime: {
      language,
      sdkVersion: "0.1.2",
    },
    scrubbing: {
      enabled: true,
      redactedCount: 0,
      rulesApplied: [],
    },
    interactions,
  };
}

function findPython(): string | null {
  for (const bin of [process.env.PYTHON, "python3", "python"]) {
    if (!bin) continue;
    const probe = spawnSync(bin, ["--version"], { encoding: "utf8" });
    if (probe.status === 0) {
      return bin;
    }
  }
  return null;
}

describe("evalvcr diff engine", () => {
  it("reports clean match for semantically equivalent cassettes ignoring key order, -0, and MCP JSON-RPC id", () => {
    const baseIx = makeInteraction(0, {
      kind: "mcp.stdio",
      provider: "mcp-billing",
      request: {
        target: "tools/call:get_invoice",
        mcp: {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { arguments: { a: 1, b: 0 }, name: "get_invoice" },
          transport: "stdio",
        },
      },
      response: {
        mcp: {
          jsonrpc: "2.0",
          id: 1,
          result: { amountUsd: 49, refundable: true },
        },
      },
    });
    const actualIx = makeInteraction(0, {
      kind: "mcp.stdio",
      provider: "mcp-billing",
      request: {
        target: "tools/call:get_invoice",
        mcp: {
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "get_invoice", arguments: { b: -0, a: 1 } },
          transport: "stdio",
        },
      },
      response: {
        mcp: {
          jsonrpc: "2.0",
          id: 99,
          result: { refundable: true, amountUsd: 49 },
        },
      },
    });

    const report = diffCassettes(
      makeCassette("base", [baseIx], "typescript"),
      makeCassette("actual", [actualIx], "python")
    );
    expect(report.schemaVersion).toBe("evalvcr.diff.v1");
    expect(report.hasDrift).toBe(false);
    expect(report.summary).toEqual({
      baselineInteractions: 1,
      actualInteractions: 1,
      matchedCount: 1,
      driftedCount: 0,
      missingCount: 0,
      extraCount: 0,
      totalDiffs: 0,
    });
    expect(formatCassetteDiff(report, "pretty")).toContain("evalvcr diff: CLEAN");
    expect(formatCassetteDiff(report, "markdown")).toContain("zero drift");
  });

  it("detects drifted request/response fields, missing/extra interactions, supports --ignore-response, and scrubs raw secrets", () => {
    const base0 = makeInteraction(0);
    const act0 = makeInteraction(0, {
      request: {
        ...base0.request,
        body: {
          model: "gpt-4o",
          temperature: 0.7,
          messages: [{ role: "user", content: "Check refund policy" }],
        },
        sdk: {
          adapter: "openai",
          model: "gpt-4o",
          operation: "chat.completions.create",
        },
      },
      response: {
        status: 200,
        sdk: {
          text: "Contact alice@example.com with sk-1234567890abcdefghijklmnop",
          toolCalls: [{ name: "get_invoice", args: { invoiceId: "inv_901", amountUsd: 490 } }],
        },
      },
    });
    const extra1 = makeInteraction(1, {
      kind: "http.fetch",
      provider: "fetch",
      request: { method: "POST", target: "https://api.example.com/audit", body: { ok: true } },
      response: { status: 201 },
    });

    const fullReport = diffCassettes(
      makeCassette("baseline", [base0]),
      makeCassette("actual", [act0, extra1])
    );
    expect(fullReport.hasDrift).toBe(true);
    expect(fullReport.summary.driftedCount).toBe(1);
    expect(fullReport.summary.extraCount).toBe(1);
    expect(fullReport.summary.missingCount).toBe(0);

    const driftPaths = fullReport.entries[0]?.diffs.map((d) => d.path) ?? [];
    expect(driftPaths).toContain("body.temperature");
    expect(driftPaths).toContain("sdk.model");
    expect(driftPaths).toContain("response.sdk.toolCalls[0].args.amountUsd");

    // Secrets & emails must be scrubbed in emitted diff values
    const serialized = formatCassetteDiff(fullReport, "json");
    expect(serialized).not.toContain("alice@example.com");
    expect(serialized).not.toContain("sk-1234567890abcdefghijklmnop");
    expect(serialized).toContain("[REDACTED:PII]");
    expect(serialized).toContain("[REDACTED:SECRET]");

    // --ignore-response skips response diffs when request envelope matches
    const sameReqDiffResp = makeInteraction(0, {
      request: base0.request,
      response: { status: 200, sdk: { text: "Different phrasing" } },
    });
    const reqOnly = diffCassettes(
      makeCassette("baseline", [base0]),
      makeCassette("actual", [sameReqDiffResp]),
      { ignoreResponse: true }
    );
    expect(reqOnly.hasDrift).toBe(false);
    expect(reqOnly.ignoreResponse).toBe(true);
    expect(formatCassetteDiff(reqOnly, "pretty")).toContain("--ignore-response");

    // Missing interaction when actual is shorter than baseline
    const missingReport = diffCassettes(
      makeCassette("baseline", [base0, extra1]),
      makeCassette("actual", [base0])
    );
    expect(missingReport.hasDrift).toBe(true);
    expect(missingReport.summary.matchedCount).toBe(1);
    expect(missingReport.summary.missingCount).toBe(1);
    expect(missingReport.entries[1]?.status).toBe("missing");
  });

  it("escapes backslashes, Markdown table delimiters, and newlines cleanly", () => {
    const base0 = makeInteraction(0, {
      response: { status: 200, sdk: { text: "a\\|b\n`code`" } },
    });
    const act0 = makeInteraction(0, {
      response: { status: 200, sdk: { text: "x|y\n`next`" } },
    });
    const md = formatCassetteDiff(
      diffCassettes(makeCassette("b", [base0]), makeCassette("a", [act0])),
      "markdown"
    );
    expect(md).toContain("## evalvcr Cassette Diff: DRIFT DETECTED");
    expect(md).toContain("\\\\");
    expect(md).toContain("\\|");
    const tableRows = md
      .split("\n")
      .filter((line) => line.startsWith("| 0 |"));
    expect(tableRows).toHaveLength(1);
  });

  it("handles repeated PEM markers in linear time without backtracking", () => {
    const marker = ["-----BEGIN ", "PRIVATE KEY-----"].join("");
    const hostile = `${marker.repeat(2000)}PRIVATE KEY-----`;
    const base0 = makeInteraction(0, {
      response: { status: 200, sdk: { text: hostile } },
    });
    const start = Date.now();
    const report = diffCassettes(makeCassette("b", [base0]), makeCassette("a", [base0]));
    expect(report.hasDrift).toBe(false);
    expect(Date.now() - start).toBeLessThan(1000);
  });
});

describe("evalvcr diff CLI & TS/Python parity", () => {
  it("exits 0 on clean match, 1 on drift, writes --output markdown, and exits 2 without stack traces on invalid inputs", () => {
    const dir = makeTempDir();
    const basePath = join(dir, "baseline.evalvcr.json");
    const samePath = join(dir, "same.evalvcr.json");
    const driftPath = join(dir, "drifted.evalvcr.json");
    const outMdPath = join(dir, "diff.md");
    const badJsonPath = join(dir, "bad.json");
    const wrongSchemaPath = join(dir, "wrong.json");

    const baseIx = makeInteraction(0);
    const driftedIx = makeInteraction(0, {
      request: {
        ...baseIx.request,
        body: {
          model: "gpt-4o",
          temperature: 0.5,
          messages: [{ role: "user", content: "Check refund policy" }],
        },
        sdk: { adapter: "openai", model: "gpt-4o", operation: "chat.completions.create" },
      },
    });

    writeFileSync(basePath, JSON.stringify(makeCassette("base", [baseIx]), null, 2));
    writeFileSync(samePath, JSON.stringify(makeCassette("same", [baseIx], "python"), null, 2));
    writeFileSync(driftPath, JSON.stringify(makeCassette("drift", [driftedIx], "python"), null, 2));
    writeFileSync(badJsonPath, "{not valid json");
    writeFileSync(wrongSchemaPath, JSON.stringify({ schemaVersion: "wrong" }));

    // Exit 0 on clean match
    const cleanProc = spawnSync(
      process.execPath,
      [cliPath, "diff", basePath, samePath, "--json"],
      { encoding: "utf8" }
    );
    expect(cleanProc.status, cleanProc.stderr).toBe(0);
    const cleanJson = JSON.parse(cleanProc.stdout) as CassetteDiffReport;
    expect(cleanJson.hasDrift).toBe(false);
    expect(cleanJson.summary.matchedCount).toBe(1);

    // Exit 1 on drift + --format markdown --output
    const driftProc = spawnSync(
      process.execPath,
      [cliPath, "diff", basePath, driftPath, "--format", "markdown", "--output", outMdPath],
      { encoding: "utf8" }
    );
    expect(driftProc.status, driftProc.stderr).toBe(1);
    const mdText = readFileSync(outMdPath, "utf8");
    expect(mdText).toContain("DRIFT DETECTED");
    expect(mdText).toContain("body.temperature");

    // Cross-language JSON parity with Python CLI when python is available
    const py = findPython();
    if (py) {
      const tsJsonProc = spawnSync(
        process.execPath,
        [cliPath, "diff", basePath, driftPath, "--json"],
        { encoding: "utf8" }
      );
      const pyEnv = {
        ...process.env,
        PYTHONPATH: process.env.PYTHONPATH
          ? `${pySrcPath}${process.platform === "win32" ? ";" : ":"}${process.env.PYTHONPATH}`
          : pySrcPath,
        PYTHONIOENCODING: "utf-8",
      };
      const pyJsonProc = spawnSync(
        py,
        ["-m", "evalvcr", "diff", basePath, driftPath, "--json"],
        { encoding: "utf8", env: pyEnv }
      );
      expect(tsJsonProc.status).toBe(1);
      expect(pyJsonProc.status, pyJsonProc.stderr).toBe(1);
      expect(JSON.parse(pyJsonProc.stdout)).toEqual(JSON.parse(tsJsonProc.stdout));
    }

    // Exit 2 on missing file, malformed JSON, invalid schema, missing args, directory path
    for (const badArgs of [
      ["diff", basePath],
      ["diff", join(dir, "nope.json"), basePath],
      ["diff", badJsonPath, basePath],
      ["diff", basePath, wrongSchemaPath],
      ["diff", dir, basePath],
    ]) {
      const errProc = spawnSync(process.execPath, [cliPath, ...badArgs], {
        encoding: "utf8",
      });
      expect(errProc.status).toBe(2);
      expect(errProc.stderr).toContain("evalvcr:");
      expect(errProc.stderr).not.toMatch(/^\s+at\s+/m);
    }
  }, 15_000);
});


it("scrubs metadata and targets for every diff status and format", () => {
  const secret = "sk-" + "a".repeat(48);
  const one = makeInteraction(0, {request: {target: `https://example.test/${secret}`}});
  const two = makeInteraction(1, {request: {target: `https://example.test/${secret}?x=1`}});
  const baseline = makeCassette(secret, [one, one, one]);
  const actual = makeCassette(secret, [one, two, one, one]);
  for (const pair of [[baseline, actual], [actual, baseline]] as const) {
    const report = diffCassettes(...pair);
    for (const format of ["json", "pretty", "markdown"] as const) {
      expect(formatCassetteDiff(report, format)).not.toContain(secret);
    }
  }
});
