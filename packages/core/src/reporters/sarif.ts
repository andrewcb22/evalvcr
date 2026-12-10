// packages/core/src/reporters/sarif.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | SARIF 2.1.0 report formatter

import { createHash } from "node:crypto";
import { isAbsolute, relative } from "node:path";
import type { FindingSeverity, ReportV1 } from "../types.js";
import { EVALVCR_VERSION } from "../version.js";

function severityRank(level: "error" | "warning" | "note"): number {
  if (level === "error") return 3;
  if (level === "warning") return 2;
  return 1;
}

export function normalizeSarifUri(rawFile?: unknown): string {
  const fallback = "evalvcr.report.json";
  if (typeof rawFile !== "string" || /[\x00-\x1f\x7f-\x9f]/.test(rawFile)) return fallback;
  const trimmed = rawFile.trim();
  if (!trimmed || /^(?:\\\\|\/\/)/.test(trimmed)) return fallback;
  if (process.platform === "win32" && /^[\\/]/.test(trimmed)) return fallback;
  // Drive-relative paths are ambiguous even on Windows; foreign drives and
  // Windows-rooted paths are not valid native absolute paths on POSIX runners.
  const drive = /^[a-zA-Z]:/.test(trimmed);
  if (drive && !/^[a-zA-Z]:[\\/]/.test(trimmed)) return fallback;
  if (process.platform !== "win32" && (drive || trimmed.startsWith("\\"))) return fallback;
  if (!drive && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return fallback;
  if (trimmed.split(/[\\/]/).includes("..")) return fallback;
  let target = trimmed;
  if (isAbsolute(target)) {
    target = relative(process.cwd(), target);
    if (!target || isAbsolute(target) || target.split(/[\\/]/).includes("..")) return fallback;
  }
  target = target.replace(/\\/g, "/");
  if (/^[a-zA-Z]:/.test(target) || target.startsWith("/") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target)) return fallback;
  const normalized = target.split("/").filter((part) => part && part !== ".").join("/");
  if (!normalized || /^[a-zA-Z]:/.test(normalized) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(normalized)) return fallback;
  return normalized;
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name?: string;
          shortDescription: { text: string };
          help: { text: string };
          defaultConfiguration: { level: "error" | "warning" | "note" };
          properties?: { tags: string[]; "security-severity": string };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: {
            uri: string;
          };
          region?: { startLine: number };
        };
      }>;
      partialFingerprints?: { primaryLocationLineHash: string };
      properties?: Record<string, unknown>;
    }>;
  }>;
}

function mapSeverityToSarifLevel(
  severity: FindingSeverity
): "error" | "warning" | "note" {
  if (severity === "error") {
    return "error";
  }
  if (severity === "warning") {
    return "warning";
  }
  return "note";
}

function sarifSecuritySeverity(severity: FindingSeverity): string {
  if (severity === "error") return "8.0";
  if (severity === "warning") return "5.0";
  return "2.0";
}

function stableRuleText(ruleId: string): string {
  return `evalvcr: ${ruleId.replace(/^evalvcr\//, "")}`;
}

function primaryLocationLineHash(
  ruleId: string,
  uri: string,
  suite: string,
  caseName: string,
  message: string
): string {
  return createHash("sha256")
    .update(`${ruleId}\0${uri}\0${suite}\0${caseName}\0${message}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

export function toSarif(report: ReportV1, version = EVALVCR_VERSION): SarifLog {
  const rulesMap = new Map<
    string,
    {
      id: string;
      name?: string;
      shortDescription: { text: string };
      help: { text: string };
      defaultConfiguration: { level: "error" | "warning" | "note" };
      properties?: { tags: string[]; "security-severity": string };
    }
  >();

  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    const existing = rulesMap.get(finding.ruleId);
    if (!existing || severityRank(level) > severityRank(existing.defaultConfiguration.level)) {
      rulesMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.ruleId,
        shortDescription: { text: stableRuleText(finding.ruleId) },
        help: { text: finding.remediation },
        defaultConfiguration: { level },
        properties: {
          tags: ["security"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
  }

  const results = report.findings.map((finding) => {
    const level = mapSeverityToSarifLevel(finding.severity);
    const uri = normalizeSarifUri(finding.file);
    const textParts = [finding.message];
    if (finding.evidence) {
      textParts.push(`Evidence: ${finding.evidence}`);
    }
    textParts.push(`Remediation: ${finding.remediation}`);

    return {
      ruleId: finding.ruleId,
      level,
      message: { text: textParts.join(" | ") },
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
          finding.ruleId,
          uri,
          finding.suite ?? "",
          finding.caseName ?? "",
          finding.message
        ),
      },
      ...(finding.suite || finding.caseName
        ? {
            properties: {
              ...(finding.suite ? { suite: finding.suite } : {}),
              ...(finding.caseName ? { caseName: finding.caseName } : {}),
            },
          }
        : {}),
    };
  });

  return {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "evalvcr",
            version,
            informationUri: "https://github.com/evalvcr/evalvcr",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
