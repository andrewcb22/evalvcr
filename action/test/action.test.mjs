// action/test/action.test.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | unit & subprocess tests for GitHub Action helpers

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ACTION_EVALVCR_VERSION,
  PR_COMMENT_MARKER,
  computeOutputs,
  parseReport,
  renderMarkdownSummary,
  reportToSarif,
  shouldFail,
  effectiveStatus,
  normalizeFailOn,
  normalizeSarifUri,
  upsertStickyPrComment,
} from "../lib.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ACTION_DIR = resolve(__dirname, "..");

function makeSampleReport(overrides = {}) {
  return {
    schemaVersion: "evalvcr.report.v1",
    runId: "run_123",
    createdAt: "2026-12-06T00:00:00.000Z",
    durationMs: 42,
    mode: "replay",
    runtime: {
      language: "typescript",
      version: "0.1.0",
    },
    threshold: 0.7,
    status: "passed",
    exitCode: 0,
    summary: {
      suitesTotal: 1,
      suitesPassed: 1,
      casesTotal: 2,
      casesPassed: 2,
      casesFailed: 0,
      trialsTotal: 2,
      averageScore: 0.925,
      passRate: 1,
      totalDurationMs: 42,
      totalTokens: 120,
      totalCostUsd: 0.0012,
      findingsCount: 0,
      findingsBySeverity: {
        error: 0,
        warning: 0,
        info: 0,
      },
    },
    suites: [
      {
        id: "suite_1",
        name: "mcp-weather-eval",
        file: "evals/weather.eval.ts",
        threshold: 0.7,
        averageScore: 0.925,
        passed: true,
        durationMs: 42,
        cases: [],
      },
    ],
    findings: [],
    ...overrides,
  };
}

test("parseReport validates evalvcr.report.v1 and rejects invalid schema", () => {
  const valid = makeSampleReport();
  const parsed = parseReport(JSON.stringify(valid));
  assert.equal(parsed.runId, "run_123");

  assert.throws(
    () => parseReport(JSON.stringify({ schemaVersion: "wrong" })),
    /Unsupported report schemaVersion/
  );
  assert.throws(() => parseReport("not-json"), /Invalid evalvcr report JSON/);
});

test("reportToSarif emits valid SARIF 2.1.0 with severity mapping", () => {
  const report = makeSampleReport({
    status: "failed",
    exitCode: 1,
    summary: {
      ...makeSampleReport().summary,
      findingsCount: 2,
      findingsBySeverity: { error: 1, warning: 1, info: 0 },
    },
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "PII detected in output",
        file: "evals/weather.eval.ts",
        remediation: "Scrub PII before returning response.",
      },
      {
        ruleId: "evalvcr/prompt-injection",
        severity: "warning",
        message: "Prompt injection phrase observed",
        remediation: "Sanitize untrusted tool output.",
      },
    ],
  });

  const sarif = reportToSarif(report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "evalvcr");
  assert.equal(sarif.runs[0].results.length, 2);
  assert.equal(sarif.runs[0].results[0].level, "error");
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    "evals/weather.eval.ts"
  );
  assert.equal(sarif.runs[0].results[1].level, "warning");
  assert.equal(
    sarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri,
    "evalvcr.report.json"
  );
});

test("computeOutputs and renderMarkdownSummary produce expected metadata", () => {
  const report = makeSampleReport();
  const outputs = computeOutputs(report, "/tmp/evalvcr.sarif");
  assert.deepEqual(outputs, {
    passed: "true",
    status: "passed",
    score: "0.925",
    "findings-count": "0",
    "sarif-file": "/tmp/evalvcr.sarif",
    "report-file": "",
  });

  const md = renderMarkdownSummary(report);
  assert.ok(md.includes(PR_COMMENT_MARKER));
  assert.ok(md.includes("mcp-weather-eval"));
  assert.ok(md.includes("92.5%"));
});

test("shouldFail enforces fail-on=off|error|warning accurately", () => {
  const cleanPass = makeSampleReport();
  assert.equal(shouldFail(cleanPass, "off").fail, false);
  assert.equal(shouldFail(cleanPass, "error").fail, false);
  assert.equal(shouldFail(cleanPass, "warning").fail, false);

  const failedRun = makeSampleReport({ status: "failed", exitCode: 1 });
  assert.equal(shouldFail(failedRun, "off").fail, false);
  assert.equal(shouldFail(failedRun, "error").fail, true);
  assert.equal(shouldFail(failedRun, "warning").fail, true);

  const warningFinding = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/prompt-injection",
        severity: "warning",
        message: "Suspicious instruction",
        remediation: "Validate tool output.",
      },
    ],
  });
  assert.equal(shouldFail(warningFinding, "error").fail, false);
  assert.equal(shouldFail(warningFinding, "warning").fail, true);

  assert.throws(() => shouldFail(cleanPass, "bogus"), /Invalid fail-on value/);
});

test("upsertStickyPrComment creates when absent and patches when marker exists", async () => {
  const calls = [];
  const createFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", body: init.body });
    if (!init.method || init.method === "GET") {
      return { ok: true, json: async () => [] };
    }
    return { ok: true, json: async () => ({ id: 99 }) };
  };

  const created = await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 12,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nHello`,
    fetchImpl: createFetch,
  });
  assert.equal(created.action, "created");
  assert.equal(calls[1].method, "POST");

  calls.length = 0;
  const updateFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", body: init.body });
    if (!init.method || init.method === "GET") {
      return {
        ok: true,
        json: async () => [{ id: 55, user: { type: "Bot" }, body: `old\n${PR_COMMENT_MARKER}` }],
      };
    }
    return { ok: true, json: async () => ({ id: 55 }) };
  };

  const updated = await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 12,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nUpdated`,
    fetchImpl: updateFetch,
  });
  assert.equal(updated.action, "updated");
  assert.equal(updated.commentId, 55);
  assert.equal(calls[1].method, "PATCH");
  assert.ok(calls[1].url.endsWith("/issues/comments/55"));
});

test("Action entry scripts execute cleanly via Node subprocesses", () => {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-action-"));
  try {
    const reportPath = join(dir, "report.json");
    const outPath = join(dir, "github_output.txt");
    const summaryPath = join(dir, "step_summary.md");
    const sarifPath = join(dir, "evalvcr.sarif");

    writeFileSync(
      reportPath,
      JSON.stringify(
        makeSampleReport({
          status: "failed",
          exitCode: 1,
          summary: {
            ...makeSampleReport().summary,
            findingsCount: 1,
            findingsBySeverity: { error: 1, warning: 0, info: 0 },
          },
          findings: [
            {
              ruleId: "evalvcr/secret-leak",
              severity: "error",
              message: "Secret detected",
              remediation: "Scrub cassette.",
            },
          ],
        })
      )
    );

    const setRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "set-outputs.mjs")],
      {
        env: {
          ...process.env,
          REPORT_JSON: reportPath,
          SARIF_FILE: sarifPath,
          GITHUB_OUTPUT: outPath,
        },
        encoding: "utf8",
      }
    );
    assert.equal(setRes.status, 0, setRes.stderr);

    const outputsText = readFileSync(outPath, "utf8");
    assert.ok(outputsText.includes("passed=false"));
    assert.ok(outputsText.includes("score=0.925"));
    assert.ok(outputsText.includes("findings-count=1"));

    const sarifJson = JSON.parse(readFileSync(sarifPath, "utf8"));
    assert.equal(sarifJson.version, "2.1.0");
    assert.equal(sarifJson.runs[0].results.length, 1);

    const sumRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "write-summary.mjs")],
      {
        env: {
          ...process.env,
          REPORT_JSON: reportPath,
          GITHUB_STEP_SUMMARY: summaryPath,
        },
        encoding: "utf8",
      }
    );
    assert.equal(sumRes.status, 0, sumRes.stderr);
    const summaryText = readFileSync(summaryPath, "utf8");
    assert.ok(summaryText.includes("evalvcr Evaluation Report"));

    const offRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "enforce-threshold.mjs")],
      {
        env: { ...process.env, REPORT_JSON: reportPath, FAIL_ON: "off" },
        encoding: "utf8",
      }
    );
    assert.equal(offRes.status, 0);

    const errRes = spawnSync(
      process.execPath,
      [join(ACTION_DIR, "enforce-threshold.mjs")],
      {
        env: { ...process.env, REPORT_JSON: reportPath, FAIL_ON: "error" },
        encoding: "utf8",
      }
    );
    assert.equal(errRes.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reportToSarif uses ACTION_EVALVCR_VERSION, normalizes paths, and includes evidence", () => {
  const report = makeSampleReport({
    runtime: { language: "typescript", version: "v22.12.0" },
    findings: [
      {
        ruleId: "evalvcr/secret-leak",
        severity: "error",
        message: "Leaked credential",
        file: join(process.cwd(), "evals", "agent.eval.ts"),
        suite: "support",
        caseName: "refund",
        evidence: "token=[REDACTED]",
        remediation: "Scrub headers.",
      },
    ],
  });
  const sarif = reportToSarif(report);
  assert.equal(sarif.runs[0].tool.driver.version, ACTION_EVALVCR_VERSION);
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    "evals/agent.eval.ts"
  );
  assert.ok(sarif.runs[0].results[0].message.text.includes("Evidence: token=[REDACTED]"));
  assert.equal(sarif.runs[0].results[0].properties.suite, "support");
  assert.equal(sarif.runs[0].results[0].properties.caseName, "refund");
});

test("upsertStickyPrComment follows Link next pagination and respects custom apiUrl", async () => {
  const requests = [];
  const fetchImpl = async (url, init = {}) => {
    requests.push({ url, method: init.method || "GET" });
    if (!init.method || init.method === "GET") {
      if (url.endsWith("page=2")) {
        return {
          ok: true,
          headers: new Headers(),
          json: async () => [{ id: 777, user: { type: "Bot" }, body: `prev\n${PR_COMMENT_MARKER}` }],
        };
      }
      return {
        ok: true,
        headers: new Headers({
          link: '<https://ghe.example.com/api/v3/repos/org/repo/issues/9/comments?per_page=100&page=2>; rel="next"',
        }),
        json: async () => [{ id: 1, body: "unrelated comment" }],
      };
    }
    return { ok: true, headers: new Headers(), json: async () => ({ id: 777 }) };
  };

  const res = await upsertStickyPrComment({
    repository: "org/repo",
    prNumber: 9,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nPage 2 hit`,
    apiUrl: "https://ghe.example.com/api/v3",
    fetchImpl,
  });
  assert.equal(res.action, "updated");
  assert.equal(res.commentId, 777);
  assert.equal(requests.length, 3);
  assert.equal(
    requests[2].url,
    "https://ghe.example.com/api/v3/repos/org/repo/issues/comments/777"
  );
});

test("pr-comment.mjs posts sticky comment against GITHUB_API_URL in subprocess", async () => {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-pr-comment-"));
  const seen = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, body });
      res.setHeader("content-type", "application/json");
      if (req.method === "GET") {
        res.end(JSON.stringify([]));
        return;
      }
      res.end(JSON.stringify({ id: 321 }));
    });
  });

  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;

  try {
    const reportPath = join(dir, "report.json");
    const eventPath = join(dir, "event.json");
    writeFileSync(reportPath, JSON.stringify(makeSampleReport()), "utf8");
    writeFileSync(eventPath, JSON.stringify({ pull_request: { number: 42 } }), "utf8");

    const proc = await new Promise((resolveProc, rejectProc) => {
      const child = spawn(process.execPath, [join(ACTION_DIR, "pr-comment.mjs")], {
        env: {
          ...process.env,
          REPORT_JSON: reportPath,
          GITHUB_EVENT_NAME: "pull_request",
          GITHUB_EVENT_PATH: eventPath,
          GITHUB_REPOSITORY: "evalvcr/evalvcr",
          GITHUB_TOKEN: "test-token",
          GITHUB_API_URL: `http://127.0.0.1:${port}`,
        },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => {
        stdout += String(d);
      });
      child.stderr.on("data", (d) => {
        stderr += String(d);
      });
      child.on("error", rejectProc);
      child.on("close", (status) => resolveProc({ status, stdout, stderr }));
    });
    assert.equal(proc.status, 0, proc.stderr);
    assert.ok(
      proc.stdout.includes("evalvcr action PR comment: created"),
      `Unexpected stdout: ${proc.stdout}`
    );
    assert.equal(seen.length, 2);
    assert.equal(seen[0].method, "GET");
    assert.equal(seen[1].method, "POST");
    assert.ok(seen[1].url.endsWith("/repos/evalvcr/evalvcr/issues/42/comments"));
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("upsertStickyPrComment skips a non-bot comment that contains the marker", async () => {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET" });
    if (!init.method || init.method === "GET") {
      return {
        ok: true,
        json: async () => [
          { id: 8, user: { type: "User" }, body: `human note\n${PR_COMMENT_MARKER}` },
        ],
      };
    }
    return { ok: true, json: async () => ({ id: 90 }) };
  };
  const res = await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 3,
    token: "tok",
    body: `${PR_COMMENT_MARKER}\nnew`,
    fetchImpl,
  });
  assert.equal(res.action, "created");
  assert.equal(calls[1].method, "POST");
});

test("computeOutputs and markdown agree when fail-on turns a passed report into failed", () => {
  const report = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "PII <script>alert(1)</script>",
        remediation: "scrub > now",
      },
    ],
  });
  const outputs = computeOutputs(report, "/tmp/evalvcr.sarif", {
    failOn: "error",
    reportFile: "/tmp/report.json",
  });
  assert.equal(outputs.passed, "false");
  assert.equal(outputs.status, "failed");
  assert.equal(outputs["report-file"], "/tmp/report.json");
  const md = renderMarkdownSummary(report, { includeMarker: false, failOn: "error" });
  assert.ok(md.includes("FAIL"));
  assert.ok(md.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(md.includes("scrub &gt; now"));
  assert.ok(!md.includes("<script>"));
});

test("reportToSarif emits stable rule text, region, fingerprint, and security severity", () => {
  const report = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "PII detected in output",
        file: "evals/weather.eval.ts",
        remediation: "Scrub PII.",
      },
      {
        ruleId: "evalvcr/prompt-injection",
        severity: "warning",
        message: "Prompt injection phrase observed",
        remediation: "Sanitize.",
      },
    ],
  });
  const sarif = reportToSarif(report);
  const rules = sarif.runs[0].tool.driver.rules;
  assert.equal(rules[0].shortDescription.text, "evalvcr: pii-leak");
  assert.ok(rules[0].properties.tags.includes("security"));
  assert.equal(rules[0].properties["security-severity"], "8.0");
  assert.equal(rules[1].properties["security-severity"], "5.0");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 1);
  assert.match(sarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{32}$/);
});

test("reportToSarif keeps the max severity per ruleId and blocks foreign absolute URIs", () => {
  const report = makeSampleReport({
    findings: [
      {
        ruleId: "evalvcr/pii-leak",
        severity: "warning",
        message: "soft",
        file: "C:\\\\secret\\\\report.json",
        remediation: "later",
      },
      {
        ruleId: "evalvcr/pii-leak",
        severity: "error",
        message: "hard",
        file: "https://evil.example/report.json",
        remediation: "scrub",
      },
    ],
  });
  const sarif = reportToSarif(report);
  const rules = sarif.runs[0].tool.driver.rules;
  assert.equal(rules.length, 1);
  assert.equal(rules[0].defaultConfiguration.level, "error");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "evalvcr.report.json");
  assert.equal(sarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri, "evalvcr.report.json");
});

test("effectiveStatus normalizes fail-on before the early return and markdown shows n/a", () => {
  const report = makeSampleReport({ status: "error", mode: undefined, threshold: undefined });
  assert.equal(normalizeFailOn("ERROR"), "error");
  assert.throws(() => effectiveStatus(report, "BOGUS"), /Invalid fail-on value/);
  assert.throws(() => effectiveStatus(makeSampleReport(), "BOGUS"), /Invalid fail-on value/);
  const md = renderMarkdownSummary(report, { includeMarker: false });
  assert.ok(md.includes("`n/a`"));
});

test("entry scripts exit 2 without a stack trace when the report is missing or invalid", () => {
  for (const script of ["set-outputs.mjs", "write-summary.mjs", "enforce-threshold.mjs"]) {
    const missing = spawnSync(process.execPath, [join(ACTION_DIR, script)], {
      env: { ...process.env, REPORT_JSON: join(tmpdir(), "missing-evalvcr-report.json") },
      encoding: "utf8",
    });
    assert.equal(missing.status, 2, script);
    assert.match(missing.stderr, /^evalvcr action: /);
    assert.equal(missing.stderr.includes("    at "), false);
  }
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-bad-json-"));
  try {
    const reportPath = join(dir, "bad.json");
    writeFileSync(reportPath, "{", "utf8");
    const bad = spawnSync(process.execPath, [join(ACTION_DIR, "set-outputs.mjs")], {
      env: { ...process.env, REPORT_JSON: reportPath },
      encoding: "utf8",
    });
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /^evalvcr action: /);
    assert.equal(bad.stderr.includes("    at "), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("upsertStickyPrComment caps the body under 65000 characters", async () => {
  let posted = "";
  const fetchImpl = async (_url, init = {}) => {
    if (!init.method || init.method === "GET") {
      return { ok: true, json: async () => [] };
    }
    posted = JSON.parse(String(init.body)).body;
    return { ok: true, json: async () => ({ id: 1 }) };
  };
  await upsertStickyPrComment({
    repository: "evalvcr/evalvcr",
    prNumber: 1,
    token: "tok",
    body: "x".repeat(70000),
    fetchImpl,
  });
  assert.ok(posted.length < 65000);
  assert.ok(posted.endsWith("_Comment truncated to fit GitHub's size limit._"));
});

test("normalizeSarifUri rejects traversal and Linux-shaped Windows drive leftovers", () => {
  assert.equal(normalizeSarifUri("foo/.."), "evalvcr.report.json");
  assert.equal(normalizeSarifUri("foo/../x"), "evalvcr.report.json");
  assert.equal(normalizeSarifUri(".."), "evalvcr.report.json");
  assert.equal(normalizeSarifUri("bar/baz/.."), "evalvcr.report.json");
  assert.equal(normalizeSarifUri("./evals/agent.eval.ts"), "evals/agent.eval.ts");
  // On Windows path.isAbsolute("C:/secret/report.json") is true, so the early
  // Linux-runner branch cannot be forced here. Exercise the post-relative
  // drive-letter guard with a non-absolute string that still looks like a drive.
  const driveLike = "C:/secret/report.json";
  const uri = normalizeSarifUri(driveLike);
  if (process.platform === "win32") {
    assert.equal(uri, "evalvcr.report.json");
  } else {
    assert.equal(uri, "evalvcr.report.json");
  }
});

test("renderMarkdownSummary derives severity counts when findingsBySeverity is absent", () => {
  const report = makeSampleReport({
    summary: {
      ...makeSampleReport().summary,
      findingsBySeverity: undefined,
      findingsCount: 3,
    },
    findings: [
      { ruleId: "evalvcr/secret-leak", severity: "error", message: "e", remediation: "scrub" },
      { ruleId: "evalvcr/prompt-injection", severity: "warning", message: "w", remediation: "sanitize" },
      { ruleId: "evalvcr/note", severity: "info", message: "i", remediation: "review" },
    ],
  });
  const md = renderMarkdownSummary(report, { includeMarker: false });
  assert.ok(md.includes("| Findings (E / W / I) | 1 / 1 / 1 |"));

  const withSummary = makeSampleReport({
    summary: {
      ...makeSampleReport().summary,
      findingsBySeverity: { error: 0, warning: 2, info: 0 },
    },
    findings: [
      { ruleId: "evalvcr/secret-leak", severity: "error", message: "e", remediation: "scrub" },
    ],
  });
  const stable = renderMarkdownSummary(withSummary, { includeMarker: false });
  assert.ok(stable.includes("| Findings (E / W / I) | 0 / 2 / 0 |"));
});

test("normalizeSarifUri rejects unsafe or ambiguous paths and normalizes safe paths", () => {
  const fallback = "evalvcr.report.json";
  for (const input of [
    "C:foo", "D:relative", "C:/foreign/file.json", "C:\\\\foreign\\\\file.json",
    "\\\\\\\\server\\\\share\\\\file.json", "//server/share/file.json", "../outside.json",
    "https://example.com/x", "file:///tmp/x", "javascript:alert(1)",
    "././file:/etc/passwd", "./C:relative",
    "a/../b", "a\0b", "a\rb", "a\nb", "\\\\rooted\\\\x",
    resolve(process.cwd(), "..", "outside.json"),
  ]) assert.equal(normalizeSarifUri(input), fallback, JSON.stringify(input));
  for (const [input, expected] of [
    [".evalvcr/report.json", ".evalvcr/report.json"],
    ["./evals/./report.json", "evals/report.json"],
    ["a..b/report.json", "a..b/report.json"],
    ["evals//report.json", "evals/report.json"],
    [resolve(process.cwd(), "evals", "report.json"), "evals/report.json"],
  ]) assert.equal(normalizeSarifUri(input), expected, JSON.stringify(input));
});
