// action/lib.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | shared GitHub Action helpers for evalvcr

import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, isAbsolute, relative } from "node:path";

export const ACTION_EVALVCR_VERSION = "0.2.0";

const SARIF_URI_DEFAULT = "evalvcr.report.json";

export function normalizeSarifUri(rawFile) {
  if (typeof rawFile !== "string" || /[\x00-\x1f\x7f-\x9f]/.test(rawFile)) {
    return SARIF_URI_DEFAULT;
  }
  const trimmed = rawFile.trim();
  if (!trimmed || /^(?:\\\\|\/\/)/.test(trimmed)) return SARIF_URI_DEFAULT;
  if (process.platform === "win32" && /^[\\/]/.test(trimmed)) return SARIF_URI_DEFAULT;

  // Drive-relative paths are ambiguous even on Windows. A foreign drive or a
  // Windows-rooted path is not a native absolute path on POSIX runners.
  const drive = /^[a-zA-Z]:/.test(trimmed);
  if (drive && !/^[a-zA-Z]:[\\/]/.test(trimmed)) return SARIF_URI_DEFAULT;
  if (process.platform !== "win32" && (drive || trimmed.startsWith("\\"))) {
    return SARIF_URI_DEFAULT;
  }
  if (!drive && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return SARIF_URI_DEFAULT;
  }
  if (trimmed.split(/[\\/]/).includes("..")) return SARIF_URI_DEFAULT;

  let target = trimmed;
  if (isAbsolute(trimmed)) {
    target = relative(process.cwd(), trimmed);
    if (!target || isAbsolute(target)) return SARIF_URI_DEFAULT;
  }
  target = target.replace(/\\/g, "/");
  if (/^[a-zA-Z]:/.test(target) || target.startsWith("/") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target)) {
    return SARIF_URI_DEFAULT;
  }
  const segments = target.split("/");
  if (segments.includes("..")) return SARIF_URI_DEFAULT;
  const result = segments.filter((part) => part !== "" && part !== ".").join("/");
  if (!result || /^[a-zA-Z]:/.test(result) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(result)) {
    return SARIF_URI_DEFAULT;
  }
  return result;
}

function severityRank(level) {
  if (level === "error") return 3;
  if (level === "warning") return 2;
  return 1;
}

function parseNextLinkHeader(linkHeader) {
  if (typeof linkHeader !== "string" || !linkHeader) {
    return null;
  }
  for (const part of linkHeader.split(",")) {
    if (!/;\s{0,16}rel="next"(?:\s{0,16};|\s{0,16}$)/i.test(part)) {
      continue;
    }
    const start = part.indexOf("<");
    const end = start === -1 ? -1 : part.indexOf(">", start + 1);
    if (start !== -1 && end > start + 1) {
      return part.slice(start + 1, end);
    }
  }
  return null;
}

export const PR_COMMENT_MARKER = "<!-- evalvcr-pr-comment -->";
export const SARIF_SCHEMA_URL =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

const VALID_MODES = new Set(["record", "replay", "auto", "strict"]);
const VALID_STATUSES = new Set(["passed", "failed", "error"]);
const VALID_FAIL_ON = new Set(["error", "warning", "off"]);

export function parseReport(jsonText) {
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    throw new Error(`Invalid evalvcr report JSON: ${err.message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("evalvcr report must be a JSON object");
  }
  if (parsed.schemaVersion !== "evalvcr.report.v1") {
    throw new Error(
      `Unsupported report schemaVersion: ${String(parsed.schemaVersion)} (expected "evalvcr.report.v1")`
    );
  }
  if (!VALID_STATUSES.has(parsed.status)) {
    throw new Error(`Invalid report status: ${String(parsed.status)}`);
  }
  if (parsed.mode !== undefined && !VALID_MODES.has(parsed.mode)) {
    throw new Error(`Invalid report mode: ${String(parsed.mode)}`);
  }
  if (!parsed.summary || typeof parsed.summary !== "object") {
    throw new Error("evalvcr report missing summary object");
  }
  if (!Array.isArray(parsed.suites)) {
    throw new Error("evalvcr report missing suites array");
  }
  if (!Array.isArray(parsed.findings)) {
    throw new Error("evalvcr report missing findings array");
  }
  return parsed;
}

export function readReportFile(filePath) {
  const raw = readFileSync(filePath, "utf8");
  return parseReport(raw);
}

export function mapSeverityToSarifLevel(severity) {
  if (severity === "error") return "error";
  if (severity === "warning") return "warning";
  return "note";
}

function sarifSecuritySeverity(severity) {
  if (severity === "error") return "8.0";
  if (severity === "warning") return "5.0";
  return "2.0";
}

function stableRuleText(ruleId) {
  return `evalvcr: ${String(ruleId).replace(/^evalvcr\//, "")}`;
}

function primaryLocationLineHash(ruleId, uri, suite, caseName, message) {
  return createHash("sha256")
    .update(`${ruleId}\0${uri}\0${suite}\0${caseName}\0${message}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

export function reportToSarif(report, toolVersion = ACTION_EVALVCR_VERSION) {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const rulesMap = new Map();

  for (const finding of findings) {
    const ruleId = String(finding.ruleId || "evalvcr/finding");
    const level = mapSeverityToSarifLevel(finding.severity);
    const existing = rulesMap.get(ruleId);
    if (!existing || severityRank(level) > severityRank(existing.defaultConfiguration.level)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: {
          text: stableRuleText(ruleId),
        },
        help: {
          text: String(finding.remediation || "Review finding details and fix."),
        },
        defaultConfiguration: {
          level,
        },
        properties: {
          tags: ["security"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
  }

  const results = findings.map((finding) => {
    const uri = normalizeSarifUri(finding.file);
    const ruleId = String(finding.ruleId || "evalvcr/finding");
    const message = String(finding.message || "Finding detected");
    const textParts = [message];
    if (finding.evidence) {
      textParts.push(`Evidence: ${String(finding.evidence)}`);
    }
    if (finding.remediation) {
      textParts.push(`Remediation: ${String(finding.remediation)}`);
    }
    return {
      ruleId,
      level: mapSeverityToSarifLevel(finding.severity),
      message: {
        text: textParts.join(" — "),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
            },
            region: { startLine: 1 },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: primaryLocationLineHash(
          ruleId,
          uri,
          String(finding.suite || ""),
          String(finding.caseName || ""),
          message
        ),
      },
      ...(finding.suite || finding.caseName
        ? {
            properties: {
              ...(finding.suite ? { suite: String(finding.suite) } : {}),
              ...(finding.caseName ? { caseName: String(finding.caseName) } : {}),
            },
          }
        : {}),
    };
  });

  return {
    $schema: SARIF_SCHEMA_URL,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "evalvcr",
            version: String(toolVersion),
            informationUri: "https://github.com/evalvcr/evalvcr",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

export function writeSarifFile(report, sarifPath) {
  const sarif = reportToSarif(report);
  mkdirSync(dirname(sarifPath), { recursive: true });
  writeFileSync(sarifPath, `${JSON.stringify(sarif, null, 2)}\n`, "utf8");
  return sarifPath;
}

export function computeOutputs(report, sarifFile = "", options = {}) {
  const failOn = options.failOn ?? "off";
  const reportFile = options.reportFile ?? "";
  const status = effectiveStatus(report, failOn);
  const score =
    typeof report.summary?.averageScore === "number"
      ? report.summary.averageScore
      : 0;
  const findingsCount = Array.isArray(report.findings)
    ? report.findings.length
    : typeof report.summary?.findingsCount === "number"
      ? report.summary.findingsCount
      : 0;

  return {
    passed: status === "passed" ? "true" : "false",
    status,
    score: String(score),
    "findings-count": String(findingsCount),
    "sarif-file": String(sarifFile || ""),
    "report-file": String(reportFile || ""),
  };
}

export function appendGitHubOutputs(outputFile, outputs) {
  if (!outputFile) {
    return;
  }
  const lines = Object.entries(outputs).map(([key, value]) => {
    const safeVal = String(value).replace(/\r?\n/g, " ");
    return `${key}=${safeVal}`;
  });
  appendFileSync(outputFile, `${lines.join("\n")}\n`, "utf8");
}

function escapeCell(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/\r?\n/g, " ");
}

function displayScalar(value) {
  if (value === undefined || value === null || value === "") return "n/a";
  return escapeCell(value);
}

function deriveFindingsBySeverity(report) {
  const summary = report?.summary;
  if (summary && summary.findingsBySeverity && typeof summary.findingsBySeverity === "object") {
    return summary.findingsBySeverity;
  }
  const counts = { error: 0, warning: 0, info: 0 };
  if (Array.isArray(report?.findings) && report.findings.length > 0) {
    for (const finding of report.findings) {
      if (finding?.severity === "error") counts.error += 1;
      else if (finding?.severity === "warning") counts.warning += 1;
      else counts.info += 1;
    }
  }
  return counts;
}

export function renderMarkdownSummary(report, options = {}) {
  const includeMarker = options.includeMarker !== false;
  const status = effectiveStatus(report, options.failOn ?? "off");
  const s = report.summary || {};
  const bySev = deriveFindingsBySeverity(report);
  const statusIcon = status === "passed" ? "PASS" : status === "error" ? "ERROR" : "FAIL";
  const avgPct =
    typeof s.averageScore === "number"
      ? `${(s.averageScore * 100).toFixed(1)}%`
      : "0.0%";
  const passRatePct =
    typeof s.passRate === "number"
      ? `${(s.passRate * 100).toFixed(1)}%`
      : "0.0%";

  const lines = [];
  if (includeMarker) {
    lines.push(PR_COMMENT_MARKER);
  }
  lines.push(`## evalvcr Evaluation Report — ${statusIcon}`);
  lines.push("");
  lines.push(
    `**Mode:** \`${displayScalar(report.mode)}\` | **Threshold:** \`${displayScalar(report.threshold)}\` | **Average Score:** \`${avgPct}\` | **Pass Rate:** \`${passRatePct}\``
  );
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("| :--- | :--- |");
  lines.push(`| Suites Passed | ${Number(s.suitesPassed ?? 0)} / ${Number(s.suitesTotal ?? 0)} |`);
  lines.push(`| Cases Passed | ${Number(s.casesPassed ?? 0)} / ${Number(s.casesTotal ?? 0)} |`);
  lines.push(`| Trials | ${Number(s.trialsTotal ?? 0)} |`);
  lines.push(`| Duration | ${Number(s.totalDurationMs ?? report.durationMs ?? 0)} ms |`);
  lines.push(`| Tokens / Cost | ${Number(s.totalTokens ?? 0)} / $${Number(s.totalCostUsd ?? 0).toFixed(4)} |`);
  lines.push(
    `| Findings (E / W / I) | ${Number(bySev.error ?? 0)} / ${Number(bySev.warning ?? 0)} / ${Number(bySev.info ?? 0)} |`
  );

  if (Array.isArray(report.suites) && report.suites.length > 0) {
    lines.push("");
    lines.push("### Suites");
    lines.push("");
    lines.push("| Suite | Score | Status | Cases |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const suite of report.suites) {
      const suitePct = `${(Number(suite.averageScore ?? 0) * 100).toFixed(1)}%`;
      const suiteStatus = suite.passed ? "passed" : "failed";
      const caseCount = Array.isArray(suite.cases) ? suite.cases.length : 0;
      lines.push(
        `| ${escapeCell(suite.name)} | ${suitePct} | ${suiteStatus} | ${caseCount} |`
      );
    }
  }

  const findings = Array.isArray(report.findings) ? report.findings : [];
  if (findings.length > 0) {
    lines.push("");
    lines.push("### Security & Integrity Findings");
    lines.push("");
    lines.push("| Severity | Rule | Message | Remediation |");
    lines.push("| :--- | :--- | :--- | :--- |");
    for (const finding of findings.slice(0, 20)) {
      lines.push(
        `| \`${escapeCell(finding.severity)}\` | \`${escapeCell(finding.ruleId)}\` | ${escapeCell(finding.message)} | ${escapeCell(finding.remediation)} |`
      );
    }
    if (findings.length > 20) {
      lines.push("");
      lines.push(`_Showing first 20 of ${findings.length} findings._`);
    }
  }

  lines.push("");
  return lines.join("\n");
}

export function normalizeFailOn(failOnInput = "off") {
  const failOn = String(failOnInput || "off").toLowerCase();
  if (!VALID_FAIL_ON.has(failOn)) {
    throw new Error(
      `Invalid fail-on value "${failOnInput}". Expected one of: error, warning, off`
    );
  }
  return failOn;
}

export function shouldFail(report, failOnInput = "off") {
  const failOn = normalizeFailOn(failOnInput);
  if (failOn === "off") {
    return {
      fail: false,
      reason: "fail-on=off (report-only mode)",
    };
  }

  const findings = Array.isArray(report.findings) ? report.findings : [];
  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warningCount = findings.filter((f) => f.severity === "warning").length;

  if (report.status === "error") {
    return {
      fail: true,
      reason: "evalvcr run encountered unhandled trial error(s)",
    };
  }
  if (report.status === "failed") {
    return {
      fail: true,
      reason: `evalvcr run failed threshold or cassette verification (averageScore=${report.summary?.averageScore}, threshold=${report.threshold})`,
    };
  }
  if (failOn === "error" && errorCount > 0) {
    return {
      fail: true,
      reason: `${errorCount} error-level finding(s) reported (fail-on=error)`,
    };
  }
  if (failOn === "warning" && (errorCount > 0 || warningCount > 0)) {
    return {
      fail: true,
      reason: `${errorCount} error and ${warningCount} warning finding(s) reported (fail-on=warning)`,
    };
  }

  return {
    fail: false,
    reason: `All suites passed within fail-on=${failOn}`,
  };
}

export function effectiveStatus(report, failOnInput = "off") {
  const failOn = normalizeFailOn(failOnInput);
  if (report.status === "error") return "error";
  if (report.status === "failed" || shouldFail(report, failOn).fail) return "failed";
  return "passed";
}

export async function upsertStickyPrComment({
  repository,
  prNumber,
  token,
  body,
  fetchImpl = globalThis.fetch,
  apiUrl = "https://api.github.com",
}) {
  if (!repository || !prNumber || !token) {
    return { action: "skipped", reason: "Missing repository, PR number, or token" };
  }

  const base = `${apiUrl.replace(/\/$/, "")}/repos/${repository}/issues/${prNumber}/comments`;
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "User-Agent": "evalvcr-action",
    "X-GitHub-Api-Version": "2022-11-28",
    "Content-Type": "application/json",
  };

  let existing;
  let nextUrl = `${base}?per_page=100`;
  let pages = 0;
  while (nextUrl && pages < 20) {
    pages += 1;
    const listRes = await fetchImpl(nextUrl, { headers });
    if (!listRes.ok) {
      throw new Error(`Failed to list PR comments: HTTP ${listRes.status}`);
    }
    const comments = await listRes.json();
    if (Array.isArray(comments)) {
      existing = comments.find(
        (c) =>
          c?.user?.type === "Bot" &&
          typeof c?.body === "string" &&
          c.body.includes(PR_COMMENT_MARKER)
      );
      if (existing) {
        break;
      }
    }
    const linkHeader =
      typeof listRes.headers?.get === "function"
        ? listRes.headers.get("link")
        : undefined;
    nextUrl = parseNextLinkHeader(linkHeader);
  }

  const PR_COMMENT_MAX = 65000;
  let commentBody = typeof body === "string" ? body : String(body ?? "");
  if (commentBody.length >= PR_COMMENT_MAX) {
    const notice = "\n\n_Comment truncated to fit GitHub's size limit._";
    commentBody = `${commentBody.slice(0, PR_COMMENT_MAX - notice.length - 1)}${notice}`;
  }

  if (existing && existing.id) {
    const patchUrl = `${apiUrl.replace(/\/$/, "")}/repos/${repository}/issues/comments/${existing.id}`;
    const patchRes = await fetchImpl(patchUrl, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body: commentBody }),
    });
    if (!patchRes.ok) {
      throw new Error(`Failed to update PR comment: HTTP ${patchRes.status}`);
    }
    return { action: "updated", commentId: existing.id };
  }

  const postRes = await fetchImpl(base, {
    method: "POST",
    headers,
    body: JSON.stringify({ body: commentBody }),
  });
  if (!postRes.ok) {
    throw new Error(`Failed to create PR comment: HTTP ${postRes.status}`);
  }
  const created = await postRes.json();
  return { action: "created", commentId: created?.id };
}
