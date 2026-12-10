// apps/playground/src/viewer.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | Geist/Linear split-pane evalvcr Playground

import { buildBadgeSpecFromArtifact, generateSvgBadge } from "./badge";
import { escapeHtml, highlightJson, highlightRedactedText } from "./highlight";
import { collectReportFindings, generateMarkdownSummary } from "./markdown";
import { SAMPLE_PRESETS, type SampleId, type SamplePreset } from "./samples";
import {
  canonicalJson,
  computeCassetteDrift,
  diffValues,
  parseEvalVcrJson,
  validateCassetteV1,
} from "./schema";
import { buildTimelineFromCassette, buildTimelineFromReport } from "./timeline";
import {
  KEYBOARD_SHORTCUTS,
  normalizeHashQuery,
  parseHashFilterState,
  resolvePlaygroundShortcut,
  serializeHashFilterState,
} from "./url-state";
import type {
  CassetteInteractionV1,
  CassetteV1,
  FindingSeverity,
  LoadedArtifact,
  ReportCaseV1,
  ReportSuiteV1,
  ReportV1,
  TimelineEntry,
  TraceSpanV1,
} from "./types";

export { escapeHtml };
export {
  KEYBOARD_SHORTCUTS,
  normalizeHashQuery,
  parseHashFilterState,
  resolvePlaygroundShortcut,
  serializeHashFilterState,
} from "./url-state";

const SARIF_SCHEMA_URL =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

function mapSeverityToSarifLevel(severity: FindingSeverity): "error" | "warning" | "note" {
  if (severity === "error") return "error";
  if (severity === "warning") return "warning";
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

function fnv1a32Hex(text: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0").repeat(4).slice(0, 32);
}

export function reportToSarif(report: ReportV1, toolVersion = "0.2.1") {
  const findings = collectReportFindings(report);
  const rulesMap = new Map<string, {
    id: string;
    name: string;
    shortDescription: { text: string };
    help: { text: string };
    defaultConfiguration: { level: "error" | "warning" | "note" };
    properties: { tags: string[]; "security-severity": string };
  }>();
  for (const finding of findings) {
    const ruleId = String(finding.ruleId || "evalvcr/finding");
    const level = mapSeverityToSarifLevel(finding.severity);
    const rank = level === "error" ? 3 : level === "warning" ? 2 : 1;
    const existing = rulesMap.get(ruleId);
    const existingRank = existing
      ? existing.defaultConfiguration.level === "error"
        ? 3
        : existing.defaultConfiguration.level === "warning"
          ? 2
          : 1
      : 0;
    if (!existing || rank > existingRank) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: stableRuleText(ruleId) },
        help: { text: String(finding.remediation || "Review finding details and fix.") },
        defaultConfiguration: { level },
        properties: {
          tags: ["security"],
          "security-severity": sarifSecuritySeverity(finding.severity),
        },
      });
    }
  }
  return {
    $schema: SARIF_SCHEMA_URL,
    version: "2.1.0" as const,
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
        results: findings.map((finding) => {
          const rawFile = typeof finding.file === "string" ? finding.file : "";
          const trimmed = rawFile.trim();
          const parts = trimmed.split(/[\\/]/);
          const normalized = parts.filter((part) => part && part !== ".").join("/");
          const uri = !rawFile || /[\x00-\x1f\x7f-\x9f]/.test(rawFile) ||
            /^[\\/]/.test(trimmed) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ||
            parts.includes("..") || !normalized || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(normalized)
            ? "evalvcr.report.json"
            : normalized;
          const ruleId = String(finding.ruleId || "evalvcr/finding");
          const message = String(finding.message || "Finding detected");
          const textParts = [message];
          if (finding.evidence) textParts.push(`Evidence: ${String(finding.evidence)}`);
          if (finding.remediation) textParts.push(`Remediation: ${String(finding.remediation)}`);
          return {
            ruleId,
            level: mapSeverityToSarifLevel(finding.severity),
            message: { text: textParts.join(" — ") },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri },
                  region: { startLine: 1 },
                },
              },
            ],
            partialFingerprints: {
              primaryLocationLineHash: fnv1a32Hex(
                `${ruleId}\0${uri}\0${finding.suite || ""}\0${finding.caseName || ""}\0${message}`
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
        }),
      },
    ],
  };
}

export async function sha256Hex(text: string): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof TextEncoder === "undefined") return null;
  const digest = await subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

export function fingerprintEnvelope(interaction: CassetteInteractionV1): string {
  const req = interaction.request;
  return canonicalJson({
    kind: interaction.kind,
    provider: interaction.provider,
    method: req.method ?? "",
    target: req.target,
    body: req.body ?? null,
    mcp: req.mcp
      ? {
          jsonrpc: "2.0",
          method: req.mcp.method,
          params: req.mcp.params ?? null,
          transport: req.mcp.transport,
        }
      : null,
    sdk: req.sdk
      ? {
          adapter: req.sdk.adapter,
          model: req.sdk.model ?? null,
          operation: req.sdk.operation ?? null,
        }
      : null,
  });
}

type ActiveTab = "timeline" | "diff" | "findings" | "export";
export type SpanFilter = "all" | "llm" | "mcp" | "tool" | "eval" | "http" | "custom" | "error";

export interface FindingJumpQuery {
  suite?: string;
  caseName?: string;
  evidence?: string;
  file?: string;
}

export interface FindingJumpContext {
  artifact?: LoadedArtifact;
  cassette?: CassetteV1 | null;
  companionReport?: ReportV1 | null;
}

export interface TimelineFilterState {
  spanFilter: SpanFilter;
  spanQuery: string;
}

function normalizeTab(raw: string | null): ActiveTab {
  if (raw === "diff") return "diff";
  if (raw === "findings") return "findings";
  if (raw === "export") return "export";
  return "timeline";
}

export function resolveInitialTab(
  sampleId: string | null,
  tabParam: string | null
): ActiveTab {
  if (
    tabParam === "timeline" ||
    tabParam === "diff" ||
    tabParam === "findings" ||
    tabParam === "export"
  ) {
    return normalizeTab(tabParam);
  }
  if (sampleId === "drift-pair") return "diff";
  return "timeline";
}

interface PlaygroundState {
  theme: "dark" | "light";
  activeSampleId: SampleId | "custom";
  activeTab: ActiveTab;
  loaderOpen: boolean;
  shortcutsOpen: boolean;
  artifact: LoadedArtifact;
  rawInput: string;
  actualCassetteInput: string;
  customActualCassette: CassetteV1 | null;
  validationErrors: string[];
  findingFilter: "all" | FindingSeverity;
  spanFilter: SpanFilter;
  spanQuery: string;
  jsonExpanded: boolean;
  selectedEntryId: string | null;
  badgeLabel: string;
  copyStatus: string;
  ignoreResponseDiffs: boolean;
  companionFindings: LoadedArtifact | null;
}

const ICONS = {
  logo: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="3"/><circle cx="8.5" cy="12" r="2.2"/><circle cx="15.5" cy="12" r="2.2"/><line x1="10.7" y1="12" x2="13.3" y2="12"/></svg>`,
  lock: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  upload: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>`,
  book: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>`,
  github: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.58 2 12.26c0 4.53 2.87 8.37 6.84 9.73.5.09.68-.22.68-.49 0-.24-.01-.88-.01-1.72-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.63.07-.63 1 .07 1.53 1.06 1.53 1.06.89 1.56 2.34 1.11 2.91.85.09-.66.35-1.11.63-1.37-2.22-.26-4.56-1.14-4.56-5.08 0-1.12.39-2.04 1.03-2.76-.1-.26-.45-1.31.1-2.73 0 0 .84-.28 2.75 1.05a9.35 9.35 0 0 1 5 0c1.91-1.33 2.75-1.05 2.75-1.05.55 1.42.2 2.47.1 2.73.64.72 1.03 1.64 1.03 2.76 0 3.95-2.34 4.82-4.57 5.07.36.32.68.94.68 1.9 0 1.37-.01 2.47-.01 2.81 0 .27.18.59.69.49A10.27 10.27 0 0 0 22 12.26C22 6.58 17.52 2 12 2z"/></svg>`,
  sun: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`,
  moon: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
  search: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  copy: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
  download: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  layers: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>`,
  diff: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="18" r="3"/><circle cx="6" cy="6" r="3"/><path d="M13 6h3a2 2 0 0 1 2 2v7"/><line x1="6" y1="9" x2="6" y2="21"/></svg>`,
  shield: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  share: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8"/><polyline points="16 6 12 2 8 6"/><line x1="12" y1="2" x2="12" y2="15"/></svg>`,
  close: `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  check: `<svg class="icon icon-sm" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
};

function formatJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? "undefined";
  } catch {
    return String(value);
  }
}

function artifactFromPreset(presetId: SampleId): {
  artifact: LoadedArtifact;
  rawInput: string;
  companionFindings: LoadedArtifact | null;
} {
  const preset =
    SAMPLE_PRESETS.find((item) => item.id === presetId) ?? SAMPLE_PRESETS[0];
  if (!preset) {
    throw new Error(`Built-in sample "${presetId}" is missing`);
  }
  const rawInput = JSON.stringify(preset.payload, null, 2);
  const parsed = parseEvalVcrJson(rawInput, preset.title);
  if (!parsed.ok) {
    throw new Error(`Built-in sample "${presetId}" failed validation`);
  }
  let companionFindings: LoadedArtifact | null = null;
  if (preset.findings) {
    const findings = parseEvalVcrJson(
      JSON.stringify(preset.findings, null, 2),
      `${preset.title} findings`
    );
    if (findings.ok && findings.artifact.kind === "report") {
      companionFindings = findings.artifact;
    }
  }
  return { artifact: parsed.artifact, rawInput, companionFindings };
}

function getTimelineSummary(artifact: LoadedArtifact) {
  if (artifact.kind === "report") {
    return buildTimelineFromReport(artifact.report);
  }
  if (artifact.kind === "cassette") {
    return buildTimelineFromCassette(artifact.cassette);
  }
  if (artifact.kind === "diff") {
    return { entries: [], totalDurationMs: 1, totalTokens: 0, totalCostUsd: 0 };
  }
  return buildTimelineFromCassette(artifact.actual);
}

export function resolveSelectedEntry(
  visible: readonly TimelineEntry[],
  selectedEntryId: string | null
): TimelineEntry | null {
  if (visible.length === 0) {
    return null;
  }
  return (
    visible.find((e) => e.id === selectedEntryId) ??
    visible.find((e) => e.status === "error") ??
    visible[0]
  );
}

export const TIMELINE_CSV_COLUMNS = [
  "id",
  "kind",
  "label",
  "sublabel",
  "startMs",
  "durationMs",
  "status",
  "tokens",
  "costUsd",
] as const;

export function escapeCsvField(
  value: string | number | undefined | null
): string {
  if (value === undefined || value === null) {
    return "";
  }
  let str = String(value);
  // Mitigate CSV/spreadsheet formula injection (CWE-1236) on string fields.
  if (typeof value === "string" && /^[\t\r]*[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

export function serializeTimelineCsv(entries: readonly TimelineEntry[]): string {
  const header = TIMELINE_CSV_COLUMNS.join(",");
  const rows = entries.map((entry) =>
    [
      entry.id,
      entry.kind,
      entry.label,
      entry.sublabel,
      entry.startMs,
      entry.durationMs,
      entry.status,
      entry.tokens,
      entry.costUsd,
    ]
      .map(escapeCsvField)
      .join(",")
  );
  return [header, ...rows].join("\r\n");
}

function trimDashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === "-") start += 1;
  while (end > start && value[end - 1] === "-") end -= 1;
  return value.slice(start, end);
}

function slugifyFilename(value: string): string {
  const slug = trimDashes(value.toLowerCase().replace(/[^a-z0-9]+/g, "-")).slice(
    0,
    48
  );
  return slug || "artifact";
}

export function filterEntries(
  entries: readonly TimelineEntry[],
  filter: SpanFilter,
  query: string
): TimelineEntry[] {
  const q = query.trim().toLowerCase();
  return entries.filter((entry) => {
    if (filter === "error" && entry.status !== "error") {
      return false;
    }
    if (
      filter !== "all" &&
      filter !== "error" &&
      entry.kind !== filter
    ) {
      return false;
    }
    if (!q) {
      return true;
    }
    const detailText = cachedDetailSearchText(entry);
    return (
      entry.label.toLowerCase().includes(q) ||
      entry.sublabel.toLowerCase().includes(q) ||
      entry.kind.toLowerCase().includes(q) ||
      entry.id.toLowerCase().includes(q) ||
      detailText.includes(q)
    );
  });
}

const detailSearchCache = new WeakMap<object, string>();

function cachedDetailSearchText(entry: TimelineEntry): string {
  const detail = entry.detail;
  if (typeof detail !== "object" || detail === null) {
    return String(detail ?? "").toLowerCase();
  }
  const cached = detailSearchCache.get(detail);
  if (cached !== undefined) return cached;
  let hay = "";
  try {
    hay = (JSON.stringify(detail) ?? "").toLowerCase();
  } catch {
    hay = "";
  }
  detailSearchCache.set(detail, hay);
  return hay;
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function asTrimmedLower(value: unknown): string {
  return asString(value).trim().toLowerCase();
}

function normalizeSlug(raw: unknown): string {
  return trimDashes(asTrimmedLower(raw).replace(/[^a-z0-9]+/g, "-"));
}

function pathBasename(rawPath: string): string {
  const parts = rawPath.trim().split(/[/\\]+/);
  return parts[parts.length - 1] ?? "";
}

function cassettePathSlug(rawPath: unknown): string {
  const str = asString(rawPath);
  if (!str) return "";
  const base = pathBasename(str).replace(/(\.evalvcr)?\.json$/i, "");
  return normalizeSlug(base);
}

function suiteFileSlug(rawPath: unknown): string {
  const str = asString(rawPath);
  if (!str) return "";
  const base = pathBasename(str).replace(/(\.eval)?\.(ts|tsx|js|jsx|mjs|cjs|py)$/i, "");
  return normalizeSlug(base);
}

function isRedactionMarkerOnly(text: string): boolean {
  return /^\[redacted:[^\]]+\]$/i.test(text.trim());
}

function pickBestTimelineEntry(
  candidates: readonly TimelineEntry[],
  evidence: string
): TimelineEntry | null {
  if (candidates.length === 0) return null;
  if (evidence.length >= 3 && !isRedactionMarkerOnly(evidence)) {
    const withEvidence = candidates.filter((entry) => {
      const hay = `${entry.label} ${entry.sublabel}`.toLowerCase();
      return hay.includes(evidence) || cachedDetailSearchText(entry).includes(evidence);
    });
    if (withEvidence.length > 0) {
      return withEvidence.find((entry) => entry.status === "error") ?? withEvidence[0] ?? null;
    }
  }
  return candidates.find((entry) => entry.status === "error") ?? candidates[0] ?? null;
}

function isCassetteLinkedToCase(
  cassette: CassetteV1,
  suite: ReportSuiteV1,
  reportCase: ReportCaseV1 | null
): boolean {
  const cassetteNameSlug = normalizeSlug(cassette.name);
  const cassetteIdSlug = normalizeSlug(cassette.id);
  const cassettePath = asString(reportCase?.cassettePath);
  if (cassettePath) {
    const pathSlug = cassettePathSlug(cassettePath);
    return Boolean(pathSlug) && (pathSlug === cassetteNameSlug || pathSlug === cassetteIdSlug);
  }
  const metadataSuite = normalizeSlug(cassette.metadata?.suite);
  const suiteNameSlug = normalizeSlug(suite.name);
  const suiteIdSlug = normalizeSlug(suite.id);
  const fileSlug = suiteFileSlug(suite.file);
  return (
    (Boolean(suiteNameSlug) &&
      (metadataSuite === suiteNameSlug || cassetteNameSlug === suiteNameSlug)) ||
    (Boolean(suiteIdSlug) && metadataSuite === suiteIdSlug) ||
    (Boolean(fileSlug) && (metadataSuite === fileSlug || cassetteNameSlug === fileSlug))
  );
}

function isSpanKindCompatible(spanKind: TraceSpanV1["kind"], entryKind: TimelineEntry["kind"]): boolean {
  if (spanKind === entryKind) return true;
  return spanKind === "custom" && (entryKind === "http" || entryKind === "tool");
}

function spanHasExplicitConstraints(span: TraceSpanV1): boolean {
  const attrs = span.attributes ?? {};
  return (
    (typeof attrs.vcrSeq === "number" && Number.isInteger(attrs.vcrSeq)) ||
    asTrimmedLower(attrs.model) !== "" ||
    asTrimmedLower(attrs.provider) !== "" ||
    asTrimmedLower(attrs.target) !== "" ||
    asTrimmedLower(attrs.mcpMethod) !== "" ||
    asTrimmedLower(attrs.toolName) !== "" ||
    typeof attrs.streamChunkCount === "number" ||
    typeof attrs.chunks === "number"
  );
}

function scoreTraceSpanForInteraction(
  span: TraceSpanV1,
  entry: TimelineEntry,
  interaction: CassetteInteractionV1
): number {
  if (!isSpanKindCompatible(span.kind, entry.kind)) return 0;
  const attrs = span.attributes ?? {};
  if (typeof attrs.vcrSeq === "number" && Number.isInteger(attrs.vcrSeq)) {
    return attrs.vcrSeq === interaction.seq ? 100 : 0;
  }

  let score = 0;
  const spanName = asTrimmedLower(span.name);
  const attrModel = asTrimmedLower(attrs.model);
  const interactionModel = asTrimmedLower(interaction.request.sdk?.model);
  const attrProvider = asTrimmedLower(attrs.provider);
  const provider = asTrimmedLower(interaction.provider);
  const attrTarget = asTrimmedLower(attrs.target);
  const interactionTarget = asTrimmedLower(interaction.request.target);

  if (attrModel) {
    if (!interactionModel || attrModel !== interactionModel) return 0;
    score += 4;
  } else if (interactionModel && spanName.includes(interactionModel)) {
    score += 3;
  }

  if (attrProvider) {
    if (!provider || attrProvider !== provider) return 0;
    score += 3;
  } else if (provider && spanName.includes(provider)) {
    score += 2;
  }

  if (attrTarget) {
    if (!interactionTarget || attrTarget !== interactionTarget) return 0;
    score += 3;
  }

  const attrChunks =
    typeof attrs.streamChunkCount === "number"
      ? attrs.streamChunkCount
      : typeof attrs.chunks === "number"
        ? attrs.chunks
        : undefined;
  const interactionChunks = interaction.response.sdk?.chunks?.length;
  if (attrChunks !== undefined) {
    if (interactionChunks === undefined || attrChunks !== interactionChunks) return 0;
    score += 2;
  }

  const attrMcpMethod = asTrimmedLower(attrs.mcpMethod);
  const mcpMethod = asTrimmedLower(interaction.request.mcp?.method);
  if (attrMcpMethod) {
    if (!mcpMethod || attrMcpMethod !== mcpMethod) return 0;
    score += 3;
  } else if (mcpMethod && spanName.includes(mcpMethod)) {
    score += 3;
  }

  const mcpParams = interaction.request.mcp?.params;
  const interactionToolName =
    mcpParams && typeof mcpParams === "object" && "name" in mcpParams
      ? asTrimmedLower((mcpParams as { name?: unknown }).name)
      : "";
  const attrToolName = asTrimmedLower(attrs.toolName);
  if (attrToolName) {
    if (!interactionToolName || attrToolName !== interactionToolName) return 0;
    score += 3;
  } else if (interactionToolName && spanName.includes(interactionToolName)) {
    score += 3;
  }

  return score;
}

function matchCompanionTraceSpanToEntry(
  spans: readonly TraceSpanV1[],
  entries: readonly TimelineEntry[]
): TimelineEntry | null {
  for (const span of spans) {
    const attrs = span.attributes ?? {};
    if (typeof attrs.vcrSeq === "number" && Number.isInteger(attrs.vcrSeq)) {
      const exact = entries.find(
        (entry) =>
          isCassetteInteraction(entry.detail) &&
          entry.detail.seq === attrs.vcrSeq &&
          isSpanKindCompatible(span.kind, entry.kind)
      );
      if (exact) return exact;
    }
  }

  let bestEntry: TimelineEntry | null = null;
  let bestScore = 0;
  for (const span of spans) {
    const attrs = span.attributes ?? {};
    if (typeof attrs.vcrSeq === "number" && Number.isInteger(attrs.vcrSeq)) {
      continue;
    }
    for (const entry of entries) {
      if (!isCassetteInteraction(entry.detail)) continue;
      const score = scoreTraceSpanForInteraction(span, entry, entry.detail);
      if (score > bestScore) {
        bestScore = score;
        bestEntry = entry;
      }
    }
  }
  return bestEntry;
}

export function resolveFindingJumpTarget(
  entries: readonly TimelineEntry[],
  finding: FindingJumpQuery,
  context?: FindingJumpContext
): TimelineEntry | null {
  if (entries.length === 0) return null;
  const suite = asTrimmedLower(finding.suite);
  const caseName = asTrimmedLower(finding.caseName);
  const evidence = asTrimmedLower(finding.evidence);
  const file = asTrimmedLower(finding.file);

  if (!suite && !caseName) return null;

  // 1. Direct match against non-cassette timeline entries (report spans).
  const directEntries = entries.filter((entry) => !isCassetteInteraction(entry.detail));
  const directMatches = directEntries.map((entry) => {
    const detail =
      typeof entry.detail === "object" && entry.detail !== null
        ? (entry.detail as { suite?: unknown; caseName?: unknown })
        : null;
    const sublabelSuiteIdx = entry.sublabel.indexOf(" / ");
    const sublabelSuite =
      sublabelSuiteIdx > 0 ? entry.sublabel.slice(0, sublabelSuiteIdx).trim().toLowerCase() : "";
    const detailSuite = asTrimmedLower(detail?.suite) || sublabelSuite;
    const detailCase = asTrimmedLower(detail?.caseName);
    const hay = `${entry.label} ${entry.sublabel}`.toLowerCase();
    return {
      entry,
      hasSuite:
        Boolean(suite) && (detailSuite ? detailSuite === suite : hay.includes(suite)),
      hasCase:
        Boolean(caseName) && (detailCase ? detailCase === caseName : hay.includes(caseName)),
    };
  });

  if (suite && caseName) {
    const both = directMatches
      .filter((item) => item.hasSuite && item.hasCase)
      .map((item) => item.entry);
    if (both.length > 0) return pickBestTimelineEntry(both, evidence);
  } else if (caseName) {
    const byCase = directMatches.filter((item) => item.hasCase).map((item) => item.entry);
    if (byCase.length > 0) return pickBestTimelineEntry(byCase, evidence);
  } else if (suite) {
    const bySuite = directMatches.filter((item) => item.hasSuite).map((item) => item.entry);
    if (bySuite.length > 0) return pickBestTimelineEntry(bySuite, evidence);
  }

  // 2. Companion report finding -> cassette interaction resolution.
  const companionReport = context?.companionReport ?? null;
  if (!companionReport || !entries.some((entry) => isCassetteInteraction(entry.detail))) {
    return null;
  }

  const cassette =
    context?.cassette ??
    (context?.artifact?.kind === "cassette"
      ? context.artifact.cassette
      : context?.artifact?.kind === "drift-pair"
        ? context.artifact.actual
        : null);

  const candidateSuites = companionReport.suites.filter((s) => {
    if (suite && asTrimmedLower(s.name) !== suite) return false;
    if (file && asTrimmedLower(s.file) !== file) return false;
    return true;
  });

  const matchedPairs: Array<{ suite: ReportSuiteV1; reportCase: ReportCaseV1 }> = [];
  for (const s of candidateSuites) {
    if (caseName) {
      for (const c of s.cases) {
        if (asTrimmedLower(c.name) === caseName) {
          matchedPairs.push({ suite: s, reportCase: c });
        }
      }
    } else {
      for (const c of s.cases) {
        matchedPairs.push({ suite: s, reportCase: c });
      }
    }
  }

  if (matchedPairs.length === 0) {
    return null;
  }

  const linkedPairs = cassette
    ? matchedPairs.filter((pair) => isCassetteLinkedToCase(cassette, pair.suite, pair.reportCase))
    : matchedPairs;
  const linked = Boolean(cassette) && linkedPairs.length > 0;

  if (cassette && !linked) {
    return null;
  }

  const linkedCases = linkedPairs.map((pair) => pair.reportCase);

  if (evidence.length >= 3 && !isRedactionMarkerOnly(evidence)) {
    const evidenceMatches = entries.filter((entry) =>
      cachedDetailSearchText(entry).includes(evidence)
    );
    if (
      evidenceMatches.length > 0 &&
      (entries.length === 1 || evidenceMatches.length < entries.length)
    ) {
      return evidenceMatches.find((entry) => entry.status === "error") ?? evidenceMatches[0] ?? null;
    }
  }

  const nonEvalSpans = linkedCases.flatMap((c) =>
    c.trials.flatMap((t) => (t.traces ?? []).filter((span) => span.kind !== "eval"))
  );
  const errorSpans = nonEvalSpans.filter((span) => span.status === "error");
  if (errorSpans.length > 0) {
    const errorSpanMatch = matchCompanionTraceSpanToEntry(errorSpans, entries);
    if (errorSpanMatch) {
      return errorSpanMatch;
    }
    if (errorSpans.some(spanHasExplicitConstraints)) {
      return null;
    }
  }

  if (linked) {
    const anySpanMatch = matchCompanionTraceSpanToEntry(nonEvalSpans, entries);
    if (anySpanMatch) {
      return anySpanMatch;
    }
    if (nonEvalSpans.some(spanHasExplicitConstraints)) {
      return null;
    }
    const errorEntry = entries.find((entry) => entry.status === "error");
    if (errorEntry) {
      return errorEntry;
    }
    return entries[0] ?? null;
  }

  return null;
}

export function resolveSeqJumpTarget(
  entries: readonly TimelineEntry[],
  seq: string | number
): TimelineEntry | null {
  const seqStr = String(seq).trim();
  if (!seqStr || !/^\d+$/.test(seqStr)) {
    return null;
  }
  return (
    entries.find((entry) => {
      if (entry.id === `seq-${seqStr}` || entry.id.startsWith(`seq-${seqStr}-`)) {
        return true;
      }
      if (isCassetteInteraction(entry.detail) && String(entry.detail.seq) === seqStr) {
        return true;
      }
      return entry.label === `#${seqStr}` || entry.label.startsWith(`#${seqStr} `);
    }) ?? null
  );
}

export function revealTimelineEntryFilters(
  entries: readonly TimelineEntry[],
  targetEntryId: string,
  current: TimelineFilterState
): TimelineFilterState {
  if (!entries.some((entry) => entry.id === targetEntryId)) {
    return current;
  }
  const currentlyVisible = filterEntries(entries, current.spanFilter, current.spanQuery);
  if (currentlyVisible.some((entry) => entry.id === targetEntryId)) {
    return current;
  }
  const nextFilter: SpanFilter =
    current.spanFilter !== "all" &&
    !filterEntries(entries, current.spanFilter, "").some((entry) => entry.id === targetEntryId)
      ? "all"
      : current.spanFilter;
  const nextQuery =
    current.spanQuery.trim() !== "" &&
    !filterEntries(entries, nextFilter, current.spanQuery).some(
      (entry) => entry.id === targetEntryId
    )
      ? ""
      : current.spanQuery;
  return {
    spanFilter: nextFilter,
    spanQuery: nextQuery,
  };
}

function sampleDotClass(id: SampleId): string {
  if (id === "report-passing") return "dot-ok";
  if (id === "report-findings") return "dot-err";
  if (id === "cassette-mcp") return "dot-mcp";
  if (id === "streaming-gemini-guard") return "dot-info";
  return "dot-warn";
}

function sampleShortTag(id: SampleId): string {
  if (id === "report-findings") return "report.v1";
  if (id === "report-passing") return "report.v1";
  if (id === "cassette-mcp") return "cassette.v1";
  if (id === "streaming-gemini-guard") return "stream";
  return "drift.v1";
}

function formatCostKpi(costUsd: number, hasCost: boolean): string {
  if (!hasCost) {
    return "\u2014";
  }
  return `$${costUsd.toFixed(4)}`;
}

function cassetteHasCost(cassette: CassetteV1): boolean {
  return cassette.interactions.some(
    (item) => typeof item.usage?.costUsd === "number"
  );
}

function isCassetteInteraction(value: unknown): value is CassetteInteractionV1 {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as { request?: unknown; response?: unknown; fingerprint?: unknown };
  return (
    typeof record.fingerprint === "string" &&
    typeof record.request === "object" &&
    record.request !== null &&
    typeof record.response === "object" &&
    record.response !== null
  );
}

function renderStreamChunksPanel(interaction: CassetteInteractionV1): string {
  const chunks = interaction.response.sdk?.chunks;
  if (!chunks || chunks.length === 0) {
    return "";
  }
  const reconstructed =
    interaction.response.sdk?.text ??
    chunks
      .map((chunk) => {
        if (typeof chunk === "string") return chunk;
        if (chunk && typeof chunk === "object" && "text" in chunk) {
          const text = (chunk as { text?: unknown }).text;
          return typeof text === "string" ? text : "";
        }
        return "";
      })
      .join("");
  return `
      <div class="stream-panel">
        <div class="stream-panel-head">
          <span class="status-badge status-info">STREAM \u00b7 ${chunks.length} chunks</span>
          <span class="section-hint">Reconstructed text</span>
        </div>
        <pre class="code-block stream-preview"><code>${highlightRedactedText(reconstructed)}</code></pre>
        <details class="stream-details">
          <summary>Chunk list</summary>
          <ol class="stream-chunk-list">
            ${chunks
              .map(
                (chunk, index) =>
                  `<li class="stream-chunk-row"><span class="stream-chunk-index">#${index}</span><code>${highlightJson(chunk)}</code></li>`
              )
              .join("")}
          </ol>
        </details>
      </div>
    `;
}

function detailForInspector(detail: unknown): unknown {
  if (!isCassetteInteraction(detail) || !detail.response.sdk?.chunks?.length) {
    return detail;
  }
  return {
    ...detail,
    response: {
      ...detail.response,
      sdk: {
        ...detail.response.sdk,
        chunks: undefined,
      },
    },
  };
}

function renderTreeGuides(depth: number): string {
  if (depth <= 0) return "";
  let html = `<span class="tree-indent" aria-hidden="true">`;
  for (let i = 0; i < depth; i++) {
    const isLast = i === depth - 1;
    html += `<span class="tree-guide ${isLast ? "tree-guide-last" : ""}"></span>`;
  }
  html += `</span>`;
  return html;
}

function renderTimelineSection(state: PlaygroundState): string {
  const summary = getTimelineSummary(state.artifact);
  if (summary.entries.length === 0) {
    return `<div class="empty-state">No trace spans or interactions recorded in this artifact.</div>`;
  }

  const visible = filterEntries(
    summary.entries,
    state.spanFilter,
    state.spanQuery
  );

  const selected = resolveSelectedEntry(visible, state.selectedEntryId);

  const countBy = (fn: (e: TimelineEntry) => boolean) =>
    summary.entries.filter(fn).length;

  const filterSpecs: Array<{ id: SpanFilter; label: string; count: number }> = [
    { id: "all", label: "All", count: summary.entries.length },
    { id: "llm", label: "LLM", count: countBy((e) => e.kind === "llm") },
    { id: "mcp", label: "MCP", count: countBy((e) => e.kind === "mcp") },
    { id: "tool", label: "Tool", count: countBy((e) => e.kind === "tool") },
    { id: "eval", label: "Eval", count: countBy((e) => e.kind === "eval") },
    { id: "http", label: "HTTP", count: countBy((e) => e.kind === "http") },
    { id: "custom", label: "Custom", count: countBy((e) => e.kind === "custom") },
    {
      id: "error",
      label: "Errors",
      count: countBy((e) => e.status === "error"),
    },
  ];

  const filterButtons = filterSpecs
    .filter((spec) => spec.id === "all" || spec.count > 0)
    .map(
      (spec) => `
      <button
        type="button"
        class="filter-pill ${state.spanFilter === spec.id ? "active" : ""}"
        data-span-filter="${spec.id}"
        aria-pressed="${state.spanFilter === spec.id ? "true" : "false"}"
      >
        ${escapeHtml(spec.label)} <span class="mono">${spec.count}</span>
      </button>
    `
    )
    .join("");

  const totalMs = Math.max(1, summary.totalDurationMs);
  const ticks = [0, 0.25, 0.5, 0.75, 1].map(
    (ratio) => `${Math.round(totalMs * ratio)}ms`
  );

  const rowsHtml =
    visible.length === 0
      ? `<div class="empty-state">No spans match your current filter.</div>`
      : visible
          .map((entry) => {
            const leftPct = Math.min(
              95,
              Math.max(0, (entry.startMs / totalMs) * 100)
            );
            const widthPct = Math.min(
              100 - leftPct,
              Math.max(2.5, (entry.durationMs / totalMs) * 100)
            );
            const barColor =
              entry.status === "error"
                ? "var(--err)"
                : entry.kind === "llm"
                  ? "var(--kind-llm)"
                  : entry.kind === "mcp"
                    ? "var(--kind-mcp)"
                    : entry.kind === "tool"
                      ? "var(--kind-tool)"
                      : entry.kind === "eval"
                        ? "var(--kind-eval)"
                        : "var(--kind-http)";
            const isSelected = selected?.id === entry.id;
            const rowClasses = [
              "wf-row",
              isSelected ? "selected" : "",
              entry.status === "error" ? "is-error" : "",
            ]
              .filter(Boolean)
              .join(" ");

            return `
              <button
                type="button"
                role="option"
                aria-selected="${isSelected ? "true" : "false"}"
                class="${rowClasses}"
                data-entry-id="${escapeHtml(entry.id)}"
              >
                <span class="wf-tree-cell">
                  ${renderTreeGuides(entry.depth)}
                  <span class="kind-chip kind-${escapeHtml(entry.kind)}">${escapeHtml(entry.kind)}</span>
                  <span class="wf-titles">
                    <span class="wf-label">${escapeHtml(entry.label)}</span>
                    <span class="wf-sub">${escapeHtml(entry.sublabel)}</span>
                  </span>
                </span>
                <span class="wf-track" aria-hidden="true" title="start ${Math.round(entry.startMs)}ms · duration ${Math.round(entry.durationMs)}ms">
                  <span class="wf-bar" style="left:${leftPct.toFixed(1)}%;width:${widthPct.toFixed(1)}%;background:${barColor}"></span>
                </span>
                <span class="wf-duration ${entry.status === "error" ? "wf-duration-err" : ""}">
                  ${Math.round(entry.durationMs)} ms
                </span>
              </button>
            `;
          })
          .join("");

  const inspectorHtml = selected
    ? `
      <div class="inspector-head">
        <div class="inspector-title-row">
          <div class="inspector-title-group">
            <span class="kind-chip kind-${escapeHtml(selected.kind)}">${escapeHtml(selected.kind)}</span>
            <h3 class="inspector-title" title="${escapeHtml(selected.label)}">${escapeHtml(selected.label)}</h3>
          </div>
          <span class="status-badge ${selected.status === "ok" ? "status-ok" : "status-err"}">${escapeHtml(selected.status)}</span>
        </div>
        <div class="inspector-sub">${escapeHtml(selected.sublabel)}</div>
      </div>

      <div class="inspector-metrics">
        <div class="metric-mini">
          <div class="metric-mini-label">Offset</div>
          <div class="metric-mini-val">+${Math.round(selected.startMs)} ms</div>
        </div>
        <div class="metric-mini">
          <div class="metric-mini-label">Duration</div>
          <div class="metric-mini-val">${Math.round(selected.durationMs)} ms</div>
        </div>
        <div class="metric-mini">
          <div class="metric-mini-label">Tokens</div>
          <div class="metric-mini-val">${typeof selected.tokens === "number" ? selected.tokens.toLocaleString("en-US") : "—"}</div>
        </div>
        <div class="metric-mini">
          <div class="metric-mini-label">Scrubbed</div>
          <div class="metric-mini-val">${selected.scrubbedCount ? `${selected.scrubbedCount} field(s)` : "0"}</div>
        </div>
      </div>

      <div class="inspector-body">
        ${isCassetteInteraction(selected.detail) ? renderStreamChunksPanel(selected.detail) : ""}
        <div class="inspector-bar">
          <span class="section-hint">Span Payload &amp; Attributes</span>
          <button type="button" class="btn btn-xs" data-action="copy-span-json">
            ${ICONS.copy} Copy JSON
          </button>
        </div>
        <pre class="code-block"><code>${highlightJson(detailForInspector(selected.detail), { full: state.jsonExpanded })}</code></pre>
        ${isCassetteInteraction(selected.detail) ? renderFingerprintStrip(selected.detail) : ""}
      </div>
    `
    : `<div class="empty-state">Select a span on the left to inspect its payload and attributes.</div>`;

  return `
    <div class="waterfall-toolbar">
      <div class="search-box">
        ${ICONS.search}
        <input
          id="span-search-input"
          class="search-input"
          type="text"
          placeholder="Filter spans, tools, models..."
          aria-label="Filter spans"
          value="${escapeHtml(state.spanQuery)}"
        />
        ${state.spanQuery ? `<button type="button" class="search-clear" data-action="clear-span-query" aria-label="Clear span filter">${ICONS.close}</button>` : `<span class="kbd search-kbd" aria-hidden="true">/</span>`}
      </div>
      <div class="waterfall-toolbar-actions">
        <div class="filter-pills" role="group" aria-label="Span kind filters">${filterButtons}</div>
        <button
          type="button"
          class="btn btn-xs"
          data-action="export-csv"
          title="Export currently filtered spans as CSV"
          ${visible.length === 0 ? "disabled" : ""}
        >
          ${ICONS.download} Export CSV
        </button>
      </div>
    </div>

    <div class="split-pane">
      <div class="waterfall-pane">
        <div class="ruler-row">
          <span>Span / Operation (${visible.length}/${summary.entries.length})</span>
          <span class="ruler-axis" aria-hidden="true">
            ${ticks.map((t) => `<span>${t}</span>`).join("")}
          </span>
          <span class="ruler-right">Duration</span>
        </div>
        <div class="waterfall-rows" role="listbox" aria-label="Trace spans">
          ${rowsHtml}
        </div>
      </div>

      <aside class="inspector-pane" aria-label="Selected Span Inspector">
        ${inspectorHtml}
      </aside>
    </div>
  `;
}

function renderFingerprintStrip(interaction: CassetteInteractionV1): string {
  const fingerprint = interaction.fingerprint || "";
  return `
    <div class="fp-strip" data-fingerprint="${escapeHtml(fingerprint)}">
      <span class="fp-strip-label">SHA-256</span>
      <code class="fp-strip-value">${escapeHtml(fingerprint || "missing")}</code>
      <span class="fp-verify" data-fp-verify="pending">checking…</span>
      <button type="button" class="btn btn-xs" data-action="copy-fingerprint">Copy SHA-256</button>
      <button type="button" class="btn btn-xs" data-action="copy-jcs">Copy JCS envelope</button>
    </div>
  `;
}

function renderDriftFingerprints(
  expected: string | undefined,
  actual: string | undefined,
  drifted: boolean
): string {
  if (!expected && !actual) return "";
  if (!drifted && expected === actual) {
    return `<div class="diff-body"><button type="button" class="fp-chip" data-action="copy-fp-chip" data-fp="${escapeHtml(expected ?? "")}">SHA-256 ${escapeHtml(expected ?? "")}</button></div>`;
  }
  return `
    <div class="diff-body fp-pair">
      <button type="button" class="fp-chip" data-action="copy-fp-chip" data-fp="${escapeHtml(expected ?? "")}">expected ${escapeHtml(expected ?? "—")}</button>
      <button type="button" class="fp-chip" data-action="copy-fp-chip" data-fp="${escapeHtml(actual ?? "")}">actual ${escapeHtml(actual ?? "—")}</button>
    </div>
  `;
}

function renderDiffArtifact(diff: import("./types").EvalVcrDiffV1): string {
  const statusPill = diff.hasDrift
    ? `<span class="status-badge status-err">DRIFT DETECTED \u00b7 ${diff.summary.driftedCount} drifted \u00b7 ${diff.summary.missingCount} missing \u00b7 ${diff.summary.extraCount} extra</span>`
    : `<span class="status-badge status-ok">STRICT MATCH \u00b7 ${diff.summary.matchedCount} interactions</span>`;
  const cards = diff.entries
    .map((entry) => {
      const badgeClass =
        entry.status === "match"
          ? "status-ok"
          : entry.status === "drifted"
            ? "status-err"
            : "status-warn";
      const body =
        entry.diffs.length > 0
          ? `
            <div class="table-scroll">
              <table class="diff-table">
                <thead>
                  <tr>
                    <th style="width:24%">Field Path</th>
                    <th style="width:38%">Expected (Baseline)</th>
                    <th style="width:38%">Actual (Replay)</th>
                  </tr>
                </thead>
                <tbody>
                  ${entry.diffs
                    .map(
                      (d) => `
                    <tr>
                      <td><code>${escapeHtml(d.path)}</code></td>
                      <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">\u2212</span><code>${highlightJson(d.expected)}</code></td>
                      <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
                    </tr>
                  `
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          `
          : renderDriftFingerprints(entry.expectedFingerprint, entry.actualFingerprint, entry.status === "drifted");
      return `
        <div class="diff-card">
          <div class="diff-header">
            <div>
              <strong class="mono">seq #${entry.seq}</strong>
              <span class="section-hint"> \u00b7 ${escapeHtml(entry.actualKind ?? entry.expectedKind ?? "")} \u00b7 <code>${escapeHtml(entry.actualTarget ?? entry.expectedTarget ?? "")}</code></span>
            </div>
            <span class="status-badge ${badgeClass}">${escapeHtml(entry.status)}</span>
          </div>
          ${body}
        </div>
      `;
    })
    .join("");
  return `
    <div class="tab-content">
      <div class="section-head">
        <div>
          <h3 class="section-title">Cassette Diff: ${escapeHtml(diff.baseline.name)} vs ${escapeHtml(diff.actual.name)}</h3>
          <div class="section-hint">evalvcr.diff.v1 \u00b7 ${diff.summary.totalDiffs} field diff(s)${diff.ignoreResponse ? " \u00b7 response diffs ignored" : ""}</div>
        </div>
        ${statusPill}
      </div>
      <div class="diff-summary-grid">
        <span>matched ${diff.summary.matchedCount}</span>
        <span>drifted ${diff.summary.driftedCount}</span>
        <span>missing ${diff.summary.missingCount}</span>
        <span>extra ${diff.summary.extraCount}</span>
      </div>
      ${cards}
    </div>
  `;
}

function canSwapDrift(state: PlaygroundState): boolean {
  if (state.artifact.kind === "drift-pair") return true;
  return state.artifact.kind === "cassette" && state.customActualCassette !== null;
}

function renderDiffControls(state: PlaygroundState): string {
  const swap = canSwapDrift(state)
    ? `<button type="button" class="btn btn-xs" data-action="swap-drift" aria-label="Swap baseline and actual cassettes">Swap</button>`
    : "";
  return `
    <div class="diff-controls">
      ${swap}
      <label class="diff-ignore">
        <input type="checkbox" data-action="toggle-ignore-response" ${state.ignoreResponseDiffs ? "checked" : ""} />
        Ignore response diffs
      </label>
    </div>
  `;
}

function renderDriftRows(
  expected: CassetteV1,
  actual: CassetteV1,
  title: string,
  ignoreResponse = false
): string {
  const drift = computeCassetteDrift(expected, actual, { ignoreResponse });
  const statusPill = drift.hasDrift
    ? `<span class="status-badge status-err">DRIFT DETECTED · ${drift.driftedCount} drifted · ${drift.missingCount} missing · ${drift.extraCount} extra</span>`
    : `<span class="status-badge status-ok">STRICT MATCH · ${drift.matchedCount} interactions</span>`;

  const cards = drift.entries
    .map((entry) => {
      const badgeClass =
        entry.status === "match"
          ? "status-ok"
          : entry.status === "drifted"
            ? "status-err"
            : "status-warn";

      const body =
        entry.diffs.length > 0
          ? `
            <div class="table-scroll">
              <table class="diff-table">
                <thead>
                  <tr>
                    <th style="width:24%">Field Path</th>
                    <th style="width:38%">Expected (Baseline)</th>
                    <th style="width:38%">Actual (Replay)</th>
                  </tr>
                </thead>
                <tbody>
                  ${entry.diffs
                    .map(
                      (d) => `
                    <tr>
                      <td><code>${escapeHtml(d.path)}</code></td>
                      <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">−</span><code>${highlightJson(d.expected)}</code></td>
                      <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
                    </tr>
                  `
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          `
          : renderDriftFingerprints(entry.expectedFingerprint, entry.actualFingerprint, entry.status !== "match");

      return `
        <div class="diff-card">
          <div class="diff-header">
            <div>
              <strong class="mono">seq #${entry.seq}</strong>
              <span class="section-hint"> · ${escapeHtml(entry.actualKind ?? entry.expectedKind ?? "")} · <code>${escapeHtml(entry.actualTarget ?? entry.expectedTarget ?? "")}</code></span>
            </div>
            <span class="status-badge ${badgeClass}">${escapeHtml(entry.status)}</span>
          </div>
          ${body}
        </div>
      `;
    })
    .join("");

  return `
    <div class="section-head">
      <div>
        <h3 class="section-title">${escapeHtml(title)}</h3>
        <div class="section-hint">Canonical JCS SHA-256 comparison · expected (${escapeHtml(expected.runtime.language)}) vs actual (${escapeHtml(actual.runtime.language)})</div>
      </div>
      ${statusPill}
    </div>
    ${cards}
  `;
}

function renderDiffSection(state: PlaygroundState): string {
  const { artifact } = state;
  if (artifact.kind === "diff") {
    return renderDiffArtifact(artifact.diff);
  }
  const controls = renderDiffControls(state);
  if (artifact.kind === "drift-pair") {
    return `<div class="tab-content">${controls}${renderDriftRows(
      artifact.expected,
      artifact.actual,
      `Strict Replay Drift: ${artifact.name}`,
      state.ignoreResponseDiffs
    )}</div>`;
  }

  if (artifact.kind === "cassette") {
    const compareBlock = `
      <div class="diff-card">
        <div class="diff-header">
          <div>
            <strong>Compare Against Actual Cassette v1 JSON</strong>
            <div class="section-hint">Paste another Cassette v1 payload to compute strict sequence, SHA-256 fingerprint, and field-level drift against <code>${escapeHtml(artifact.cassette.name)}</code>.</div>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn-primary btn-xs" data-action="compare-cassette">Compute Drift</button>
            <button type="button" class="btn btn-xs" data-action="clear-compare">Reset</button>
          </div>
        </div>
        <div class="diff-body">
          <label class="dropzone compare-dropzone" id="compare-dropzone" tabindex="0">
            <p class="dropzone-title">Drop actual cassette JSON</p>
            <p class="dropzone-sub">or paste below. Drop two cassettes anywhere for a drift diff.</p>
            <input id="compare-file-picker" class="file-input-hidden" type="file" accept=".json,application/json" />
          </label>
          <label class="sr-only" for="actual-cassette-input">Actual Cassette v1 JSON payload</label>
          <textarea id="actual-cassette-input" class="mono-input" aria-label="Actual Cassette v1 JSON payload" placeholder="Paste actual evalvcr.cassette.v1 JSON here..."></textarea>
        </div>
      </div>
    `;
    const actual = state.customActualCassette ?? artifact.cassette;
    const label = state.customActualCassette
      ? `Cassette Drift (${artifact.cassette.name} vs ${actual.name})`
      : `Baseline Self-Check (${artifact.cassette.name})`;
    return `<div class="tab-content">${controls}${compareBlock}${renderDriftRows(artifact.cassette, actual, label, state.ignoreResponseDiffs)}</div>`;
  }

  const caseCards: string[] = [];
  for (const suite of artifact.report.suites) {
    for (const c of suite.cases) {
      const diffs =
        c.expected !== undefined
          ? diffValues(c.expected, c.output, "output")
          : [];
      const diffMarkup =
        c.expected === undefined
          ? `<div class="diff-body"><span class="section-hint">No <code>expected</code> baseline attached to this case.</span></div>`
          : diffs.length === 0
            ? `<div class="diff-body"><span class="status-badge status-ok">Exact structural match with expected</span></div>`
            : `
              <div class="table-scroll">
                <table class="diff-table">
                  <thead>
                    <tr><th style="width:24%">Path</th><th style="width:38%">Expected</th><th style="width:38%">Actual</th></tr>
                  </thead>
                  <tbody>
                    ${diffs
                      .map(
                        (d) => `
                      <tr>
                        <td><code>${escapeHtml(d.path)}</code></td>
                        <td class="cell-expected"><span class="diff-sign diff-sign-del" aria-hidden="true">−</span><code>${highlightJson(d.expected)}</code></td>
                        <td class="cell-actual"><span class="diff-sign diff-sign-add" aria-hidden="true">+</span><code>${highlightJson(d.actual)}</code></td>
                      </tr>
                    `
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>
            `;

      caseCards.push(`
        <div class="diff-card">
          <div class="diff-header">
            <div>
              <strong>${escapeHtml(suite.name)} / ${escapeHtml(c.name)}</strong>
              ${c.cassettePath ? `<div class="section-hint">Cassette: <code>${escapeHtml(c.cassettePath)}</code></div>` : ""}
            </div>
            <span class="status-badge ${c.passed ? "status-ok" : "status-err"}">${c.passed ? "PASS" : "FAIL"} ${(c.averageScore * 100).toFixed(1)}%</span>
          </div>
          ${diffMarkup}
        </div>
      `);
    }
  }

  return `
    <div class="tab-content">
      <div class="section-head">
        <div>
          <h3 class="section-title">Case Expected vs Actual Diffs</h3>
          <div class="section-hint">Structural diffs across ${artifact.report.summary.casesTotal} case(s). Switch to Replay Drift Demo above for wire-level cassette diffs.</div>
        </div>
      </div>
      ${caseCards.join("") || '<div class="empty-state">No cases in report.</div>'}
    </div>
  `;
}

function renderSecurityFindingsBlock(
  allFindings: ReturnType<typeof collectReportFindings>,
  findingFilter: PlaygroundState["findingFilter"],
  report: ReportV1 | null
): string {
  const filtered =
    findingFilter === "all"
      ? allFindings
      : allFindings.filter((f) => f.severity === findingFilter);

  const filterBtns = (["all", "error", "warning", "info"] as const)
    .map((sev) => {
      const count =
        sev === "all"
          ? allFindings.length
          : allFindings.filter((f) => f.severity === sev).length;
      return `<button type="button" class="filter-pill ${findingFilter === sev ? "active" : ""}" data-finding-filter="${sev}" aria-pressed="${findingFilter === sev ? "true" : "false"}">${escapeHtml(sev.toUpperCase())} <span class="mono">${count}</span></button>`;
    })
    .join("");

  const cards =
    filtered.length === 0
      ? `<div class="empty-state">No ${findingFilter === "all" ? "" : escapeHtml(findingFilter) + " "}security or integrity findings in this report.</div>`
      : filtered
          .map((f) => {
            const loc = [f.file, f.suite, f.caseName].filter(Boolean).join(" · ");
            const jump = f.caseName || f.suite
              ? `<button type="button" class="btn btn-xs" data-action="jump-finding" data-suite="${escapeHtml(asString(f.suite))}" data-case="${escapeHtml(asString(f.caseName))}" data-file="${escapeHtml(asString(f.file))}" data-evidence="${escapeHtml(asString(f.evidence).slice(0, 240))}">Jump to span</button>`
              : "";
            return `
              <div class="finding-card sev-border-${escapeHtml(f.severity)}">
                <div class="finding-top">
                  <span class="status-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
                  <span class="finding-rule">${escapeHtml(f.ruleId)}</span>
                  ${loc ? `<span class="finding-loc">${escapeHtml(loc)}</span>` : ""}
                  ${jump}
                </div>
                <p class="finding-msg">${escapeHtml(f.message)}</p>
                ${
                  f.evidence
                    ? `<pre class="code-block"><code>${highlightRedactedText(`Evidence (scrubbed): ${f.evidence}`)}</code></pre>`
                    : ""
                }
                <div class="remediation-box"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
              </div>
            `;
          })
          .join("");

  return `
    <div class="section-head">
      <div>
        <h3 class="section-title">Security &amp; Integrity Findings (SARIF 2.1.0 Compatible)</h3>
        <div class="section-hint">All evidence snippets are scrubbed before persistence and rendering.</div>
      </div>
      <div class="sarif-toolbar">
        <div class="filter-pills" role="group" aria-label="Finding severity filters">${filterBtns}</div>
        ${report ? `<div class="btn-group"><button type="button" class="btn btn-xs" data-action="copy-sarif">${ICONS.copy} Copy SARIF</button><button type="button" class="btn btn-primary btn-xs" data-action="download-sarif">${ICONS.download} Download .sarif</button></div>` : ""}
      </div>
    </div>
    ${cards}
  `;
}

function renderFindingsSection(state: PlaygroundState): string {
  const { artifact, findingFilter } = state;

  if (artifact.kind === "diff") {
    return `
      <div class="tab-content">
        <div class="empty-state">Imported diffs have no security findings. Open a report or a cassette with a companion findings file.</div>
      </div>
    `;
  }

  if (artifact.kind === "report") {
    const report =
      state.companionFindings?.kind === "report"
        ? state.companionFindings.report
        : artifact.report;
    const allFindings = collectReportFindings(report);
    return `
      <div class="tab-content">
        ${renderSecurityFindingsBlock(allFindings, findingFilter, report)}
      </div>
    `;
  }

  const cassettes: CassetteV1[] =
    artifact.kind === "cassette"
      ? [artifact.cassette]
      : artifact.kind === "drift-pair"
        ? [artifact.expected, artifact.actual]
        : [];

  const scrubbedCards = cassettes
    .map((c) => {
      const scrubbedInteractions = c.interactions.filter(
        (item) => (item.scrubbedFields?.length ?? 0) > 0
      );
      return `
        <div class="finding-card sev-border-info">
          <div class="finding-top">
            <span class="status-badge status-info">SCRUBBING ${c.scrubbing.enabled ? "ENABLED" : "DISABLED"}</span>
            <span class="finding-rule">${escapeHtml(c.name)}</span>
            <span class="finding-loc">${c.scrubbing.redactedCount} redaction(s)</span>
            <button type="button" class="btn btn-xs" data-action="jump-seq" data-seq="${c.interactions.find((item) => (item.scrubbedFields?.length ?? 0) > 0)?.seq ?? c.interactions[0]?.seq ?? 0}">Jump to seq</button>
          </div>
          <p class="finding-msg">Rules applied: <code>${escapeHtml(c.scrubbing.rulesApplied.join(", ") || "none")}</code></p>
          ${
            scrubbedInteractions.length > 0
              ? `<pre class="code-block"><code>${escapeHtml(
                  scrubbedInteractions
                    .map(
                      (item) =>
                        `seq #${item.seq} (${item.provider}): ${item.scrubbedFields?.join(", ")}`
                    )
                    .join("\n")
                )}</code></pre>`
              : `<div class="section-hint">No fields required redaction in this cassette.</div>`
          }
        </div>
      `;
    })
    .join("");

  const companionFindingsHtml =
    state.companionFindings?.kind === "report"
      ? renderSecurityFindingsBlock(
          collectReportFindings(state.companionFindings.report),
          findingFilter,
          state.companionFindings.report
        )
      : "";

  return `
    <div class="tab-content">
      ${companionFindingsHtml}
      <div class="section-head">
        <div>
          <h3 class="section-title">Pre-Disk Secret &amp; PII Scrubbing Audit</h3>
          <div class="section-hint">Switch to Security Fail Demo to inspect scorer security guards (<code>evalvcr/secret-leak</code>, <code>evalvcr/prompt-injection</code>, etc.).</div>
        </div>
      </div>
      ${scrubbedCards || '<div class="empty-state">No cassette scrubbing audit is available for this artifact.</div>'}
    </div>
  `;
}

function renderExportSection(state: PlaygroundState): string {
  const badgeOptions = {
    ignoreResponse: state.ignoreResponseDiffs,
    customActualCassette: state.customActualCassette,
  };
  const badgeSpec = buildBadgeSpecFromArtifact(
    state.artifact,
    state.badgeLabel,
    badgeOptions
  );
  const svg = generateSvgBadge(badgeSpec);
  const svgDataUri = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;

  return `
    <div class="tab-content">
      <div class="export-grid">
        <div class="studio-card">
          <div class="section-head">
            <div>
              <h3 class="section-title">Markdown PR Summary</h3>
              <div class="section-hint">Ready for GitHub Pull Request comments or Job Summaries</div>
            </div>
            <button type="button" class="btn btn-primary btn-xs" data-action="copy-markdown">
              ${ICONS.copy} Copy Markdown
            </button>
          </div>
          <label class="sr-only" for="pr-markdown-output">Markdown PR Summary</label>
          <textarea id="pr-markdown-output" class="mono-input" aria-label="Markdown PR Summary" readonly rows="15"></textarea>
        </div>

        <div class="studio-card">
          <div class="section-head">
            <div>
              <h3 class="section-title">SVG Status Badge</h3>
              <div class="section-hint">Self-contained vector badge generated locally</div>
            </div>
            <div class="btn-group">
              <button type="button" class="btn btn-xs" data-action="copy-svg">${ICONS.copy} Copy SVG</button>
              <button type="button" class="btn btn-primary btn-xs" data-action="download-svg">${ICONS.download} Download .svg</button>
            </div>
          </div>
          <label class="section-hint" for="badge-label-input">Badge Label</label>
          <input id="badge-label-input" class="label-input" type="text" value="${escapeHtml(state.badgeLabel)}" maxlength="36" />
          <div class="badge-canvas">
            <img src="${svgDataUri}" alt="${escapeHtml(badgeSpec.label)}: ${escapeHtml(badgeSpec.message)}" />
          </div>
          <pre class="code-block"><code id="svg-raw-output">${escapeHtml(svg)}</code></pre>
        </div>
      </div>
    </div>
  `;
}

function renderKpis(artifact: LoadedArtifact, state: PlaygroundState): string {
  if (artifact.kind === "report") {
    const r = artifact.report;
    const ok = r.status === "passed";
    const { error: errCnt, warning: warnCnt, info: infoCnt } =
      r.summary.findingsBySeverity;
    const findingsSub =
      r.summary.findingsCount === 0
        ? "Clean · 0 issues"
        : `${errCnt} err · ${warnCnt} warn · ${infoCnt} info`;
    return `
      <section class="kpi-strip" aria-label="Run Telemetry">
        <div class="kpi-cell">
          <div class="kpi-label">Status <span class="dot ${ok ? "dot-ok" : "dot-err"}" aria-hidden="true"></span></div>
          <div class="kpi-value"><span class="status-badge ${ok ? "status-ok" : "status-err"}">${escapeHtml(r.status)}</span></div>
          <div class="kpi-sub">mode=${escapeHtml(r.mode)} · exit=${r.exitCode}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Avg Score</div>
          <div class="kpi-value">${(r.summary.averageScore * 100).toFixed(1)}%</div>
          <div class="kpi-sub">Threshold ${(r.threshold * 100).toFixed(0)}%</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Cases Passed</div>
          <div class="kpi-value">${r.summary.casesPassed}/${r.summary.casesTotal}</div>
          <div class="kpi-sub">${(r.summary.passRate * 100).toFixed(1)}% pass rate</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Latency</div>
          <div class="kpi-value">${Math.round(r.summary.totalDurationMs)} ms</div>
          <div class="kpi-sub">${escapeHtml(r.runtime.language)} ${escapeHtml(r.runtime.version)}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Tokens</div>
          <div class="kpi-value">${r.summary.totalTokens.toLocaleString("en-US")}</div>
          <div class="kpi-sub">${formatCostKpi(r.summary.totalCostUsd, r.summary.totalCostUsd > 0 || r.summary.totalTokens === 0)}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Findings</div>
          <div class="kpi-value">${r.summary.findingsCount}</div>
          <div class="kpi-sub">${findingsSub}</div>
        </div>
      </section>
    `;
  }

  if (artifact.kind === "cassette") {
    const c = artifact.cassette;
    const stats = buildTimelineFromCassette(c);
    return `
      <section class="kpi-strip" aria-label="Cassette Telemetry">
        <div class="kpi-cell">
          <div class="kpi-label">Artifact <span class="dot dot-mcp" aria-hidden="true"></span></div>
          <div class="kpi-value"><span class="status-badge status-info">CASSETTE v1</span></div>
          <div class="kpi-sub">${escapeHtml(c.name)}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Interactions</div>
          <div class="kpi-value">${c.interactions.length}</div>
          <div class="kpi-sub">${escapeHtml(c.runtime.language)} ${escapeHtml(c.runtime.sdkVersion)}${state.companionFindings?.kind === "report" ? ` · ${collectReportFindings(state.companionFindings.report).length} companion finding(s)` : ""}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Redacted</div>
          <div class="kpi-value">${c.scrubbing.redactedCount}</div>
          <div class="kpi-sub">${escapeHtml(c.scrubbing.rulesApplied.join(", ") || "none")}</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Latency</div>
          <div class="kpi-value">${Math.round(stats.totalDurationMs)} ms</div>
          <div class="kpi-sub">Total recorded duration</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Tokens</div>
          <div class="kpi-value">${stats.totalTokens.toLocaleString("en-US")}</div>
          <div class="kpi-sub">Across LLM turns</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-label">Recorded Spend</div>
          <div class="kpi-value">${formatCostKpi(stats.totalCostUsd, cassetteHasCost(c))}</div>
          <div class="kpi-sub">Model API estimate</div>
        </div>
      </section>
    `;
  }

  if (artifact.kind === "diff") {
    const diff = artifact.diff;
    return `
      <section class="kpi-strip" aria-label="Imported Diff Telemetry">
        <div class="kpi-cell">
          <div class="kpi-label">Imported Diff</div>
          <div class="kpi-value"><span class="status-badge ${diff.hasDrift ? "status-err" : "status-ok"}">${diff.hasDrift ? "DRIFT" : "MATCH"}</span></div>
          <div class="kpi-sub">${escapeHtml(diff.baseline.name)} \u2192 ${escapeHtml(diff.actual.name)}</div>
        </div>
        <div class="kpi-cell"><div class="kpi-label">Matched</div><div class="kpi-value">${diff.summary.matchedCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Drifted</div><div class="kpi-value">${diff.summary.driftedCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Missing</div><div class="kpi-value">${diff.summary.missingCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Extra</div><div class="kpi-value">${diff.summary.extraCount}</div></div>
        <div class="kpi-cell"><div class="kpi-label">Field Diffs</div><div class="kpi-value">${diff.summary.totalDiffs}</div></div>
      </section>
    `;
  }

  const drift = computeCassetteDrift(artifact.expected, artifact.actual, {
    ignoreResponse: state.ignoreResponseDiffs,
  });
  return `
    <section class="kpi-strip" aria-label="Drift Telemetry">
      <div class="kpi-cell">
        <div class="kpi-label">Strict Replay <span class="dot ${drift.hasDrift ? "dot-err" : "dot-ok"}" aria-hidden="true"></span></div>
        <div class="kpi-value"><span class="status-badge ${drift.hasDrift ? "status-err" : "status-ok"}">${drift.hasDrift ? "DRIFT" : "MATCH"}</span></div>
        <div class="kpi-sub">${escapeHtml(artifact.name)}</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Matched</div>
        <div class="kpi-value">${drift.matchedCount}</div>
        <div class="kpi-sub">Exact SHA-256</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Drifted</div>
        <div class="kpi-value">${drift.driftedCount}</div>
        <div class="kpi-sub">Field / hash mismatch</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Missing</div>
        <div class="kpi-value">${drift.missingCount}</div>
        <div class="kpi-sub">Unconsumed baseline</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Extra</div>
        <div class="kpi-value">${drift.extraCount}</div>
        <div class="kpi-sub">Unexpected calls</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">Runtimes</div>
        <div class="kpi-value">${escapeHtml(artifact.expected.runtime.language)} → ${escapeHtml(artifact.actual.runtime.language)}</div>
        <div class="kpi-sub">Cross-language parity</div>
      </div>
    </section>
  `;
}

export function mountPlayground(root: HTMLElement): void {
  const params = new URLSearchParams(window.location.search);
  const sampleParam = params.get("sample");
  const tabParam = params.get("tab");
  const matchedPreset = SAMPLE_PRESETS.find((preset) => preset.id === sampleParam);
  const initialSample: SampleId = matchedPreset ? matchedPreset.id : "report-passing";
  const initialTab: ActiveTab = resolveInitialTab(sampleParam, tabParam);
  const initial = artifactFromPreset(initialSample);
  const prefersLight =
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-color-scheme: light)").matches;
  let storedTheme: "dark" | "light" = prefersLight ? "light" : "dark";
  try {
    const saved = window.localStorage.getItem("evalvcr-playground-theme");
    if (saved === "light" || saved === "dark") {
      storedTheme = saved;
    }
  } catch {
    // ignore storage restrictions
  }

  const initialEntries = getTimelineSummary(initial.artifact).entries;
  const firstInteresting = resolveSelectedEntry(initialEntries, null)?.id ?? null;
  const initialHash = parseHashFilterState(
    typeof window !== "undefined" ? window.location.hash : ""
  );
  const initialVisible = filterEntries(
    initialEntries,
    initialHash.filter,
    initialHash.q
  );
  const resolvedInitialSpan =
    initialHash.span && initialEntries.some((entry) => entry.id === initialHash.span)
      ? initialHash.span
      : resolveSelectedEntry(initialVisible, firstInteresting)?.id ?? firstInteresting;

  const state: PlaygroundState = {
    theme: storedTheme,
    activeSampleId: initialSample,
    activeTab: initialTab,
    loaderOpen: false,
    shortcutsOpen: false,
    artifact: initial.artifact,
    rawInput: initial.rawInput,
    actualCassetteInput: "",
    customActualCassette: null,
    validationErrors: [],
    findingFilter: "all",
    spanFilter: initialHash.filter,
    spanQuery: initialHash.q,
    jsonExpanded: false,
    selectedEntryId: resolvedInitialSpan,
    badgeLabel: "evalvcr",
    copyStatus: "",
    ignoreResponseDiffs: false,
    companionFindings: initial.companionFindings,
  };

  let copyTimer: number | null = null;
  const updateToastDom = () => {
    const pill = root.querySelector<HTMLElement>("#toast-pill");
    if (!pill) return;
    pill.innerHTML = state.copyStatus
      ? `${ICONS.check} ${escapeHtml(state.copyStatus)}`
      : "";
  };

  const setToast = (msg: string) => {
    state.copyStatus = msg;
    updateToastDom();
    if (copyTimer !== null) {
      window.clearTimeout(copyTimer);
    }
    copyTimer = window.setTimeout(() => {
      state.copyStatus = "";
      updateToastDom();
    }, 2600);
  };

  const applyTheme = () => {
    document.documentElement.setAttribute("data-theme", state.theme);
    try {
      window.localStorage.setItem("evalvcr-playground-theme", state.theme);
    } catch {
      // ignore
    }
  };

  const pickDefaultEntry = (artifact: LoadedArtifact): string | null => {
    const entries = getTimelineSummary(artifact).entries;
    return resolveSelectedEntry(entries, null)?.id ?? null;
  };

  const syncUrl = () => {
    if (typeof history === "undefined") return;
    const params = new URLSearchParams();
    if (state.activeSampleId !== "custom") {
      params.set("sample", state.activeSampleId);
    }
    params.set("tab", state.activeTab);
    const defaultEntryId = pickDefaultEntry(state.artifact);
    const hasFilterOrQuery =
      state.spanFilter !== "all" || state.spanQuery.trim().length > 0;
    const hashSpan =
      state.selectedEntryId &&
      (hasFilterOrQuery || state.selectedEntryId !== defaultEntryId)
        ? state.selectedEntryId
        : null;
    const hash = serializeHashFilterState({
      filter: state.spanFilter,
      q: state.spanQuery,
      span: hashSpan,
    });
    const next = `${location.pathname}?${params.toString()}${hash}`;
    const current = `${location.pathname}${location.search}${location.hash}`;
    if (next === current) return;
    try {
      history.replaceState(null, "", next);
    } catch {
      // ignore restricted history APIs
    }
  };

  const loadJsonText = (rawText: string, sourceLabel: string) => {
    state.rawInput = rawText;
    const res = parseEvalVcrJson(rawText, sourceLabel);
    if (!res.ok) {
      state.validationErrors = res.errors;
      state.loaderOpen = true;
      render();
      return;
    }
    state.validationErrors = [];
    state.activeSampleId = "custom";
    state.artifact = res.artifact;
    state.customActualCassette = null;
    state.companionFindings = null;
    state.findingFilter = "all";
    state.spanFilter = "all";
    state.spanQuery = "";
    state.jsonExpanded = false;
    state.selectedEntryId = pickDefaultEntry(res.artifact);
    state.loaderOpen = false;
    state.activeTab = res.artifact.kind === "drift-pair" || res.artifact.kind === "diff" ? "diff" : "timeline";
    render();
    setToast(`Loaded ${sourceLabel}`);
  };

  const copyText = async (text: string, label: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        setToast(`${label} copied`);
      } else {
        setToast(`Clipboard unavailable — select and copy ${label}`);
      }
    } catch {
      setToast(`Select and copy ${label}`);
    }
  };

  const readFiles = (files: FileList | File[]) => {
    const list = Array.from(files).filter((file) => file);
    if (list.length === 2) {
      const [left, right] = list;
      const readOne = (file: File) =>
        new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () =>
            resolve(typeof reader.result === "string" ? reader.result : "");
          reader.onerror = () => reject(reader.error ?? new Error(`Could not read ${file.name}`));
          reader.readAsText(file);
        });
      void Promise.all([readOne(left), readOne(right)])
        .then(([leftText, rightText]) => {
          const leftParsed = parseEvalVcrJson(leftText, left.name);
          const rightParsed = parseEvalVcrJson(rightText, right.name);
          const leftCassette = leftParsed.ok && leftParsed.artifact.kind === "cassette" ? leftParsed.artifact : null;
          const rightCassette = rightParsed.ok && rightParsed.artifact.kind === "cassette" ? rightParsed.artifact : null;
          const leftReport = leftParsed.ok && leftParsed.artifact.kind === "report" ? leftParsed.artifact : null;
          const rightReport = rightParsed.ok && rightParsed.artifact.kind === "report" ? rightParsed.artifact : null;
          if (leftCassette && rightCassette) {
            state.validationErrors = [];
            state.activeSampleId = "custom";
            state.artifact = {
              kind: "drift-pair",
              name: `${leftCassette.cassette.name} vs ${rightCassette.cassette.name}`,
              expected: leftCassette.cassette,
              actual: rightCassette.cassette,
              label: `${left.name} vs ${right.name}`,
            };
            state.rawInput = leftText;
            state.actualCassetteInput = rightText;
            state.customActualCassette = null;
            state.companionFindings = null;
            state.findingFilter = "all";
            state.spanFilter = "all";
            state.spanQuery = "";
            state.jsonExpanded = false;
            state.loaderOpen = false;
            state.activeTab = "diff";
            state.selectedEntryId = pickDefaultEntry(state.artifact);
            render();
            setToast("Opened drift pair");
            return;
          }
          const cassette = leftCassette ?? rightCassette;
          const report = leftReport ?? rightReport;
          if (cassette && report) {
            state.validationErrors = [];
            state.activeSampleId = "custom";
            state.artifact = cassette;
            state.rawInput = leftCassette ? leftText : rightText;
            state.actualCassetteInput = "";
            state.customActualCassette = null;
            state.companionFindings = report;
            state.findingFilter = "all";
            state.spanFilter = "all";
            state.spanQuery = "";
            state.jsonExpanded = false;
            state.loaderOpen = false;
            state.activeTab = "timeline";
            state.selectedEntryId = pickDefaultEntry(cassette);
            render();
            setToast(`Loaded ${cassette.label} with companion findings`);
            return;
          }
          state.validationErrors = [
            `${left.name} and ${right.name} must be two cassettes, or one cassette and one report`,
          ];
          if (!leftParsed.ok) state.validationErrors.push(`${left.name} failed to parse`);
          if (!rightParsed.ok) state.validationErrors.push(`${right.name} failed to parse`);
          state.loaderOpen = true;
          render();
        })
        .catch((err: unknown) => {
          state.validationErrors = [
            `Could not read dropped files: ${err instanceof Error ? err.message : "read failed"}`,
          ];
          state.loaderOpen = true;
          render();
        });
      return;
    }
    if (list[0]) {
      readFileAndLoad(list[0]);
    }
  };

  const readFileAndLoad = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      loadJsonText(text, file.name);
    };
    reader.onerror = () => {
      state.validationErrors = [
        `Could not read ${file.name}: ${reader.error?.message ?? "read failed"}`,
      ];
      state.loaderOpen = true;
      render();
    };
    reader.readAsText(file);
  };

  let dragDepth = 0;
  let isComposingSearch = false;
  let shortcutsOpenerId = "";
  let prevShortcutsOpen = false;

  const setShortcutsOpen = (open: boolean, openerId?: string) => {
    if (open && !state.shortcutsOpen) {
      const active = document.activeElement;
      shortcutsOpenerId =
        openerId ||
        (active instanceof HTMLElement && active.id && root.contains(active)
          ? active.id
          : "shortcuts-trigger-btn");
    }
    state.shortcutsOpen = open;
    render();
  };

  const toggleDragOverlay = (visible: boolean) => {
    const overlay = root.querySelector<HTMLElement>("#window-drag-overlay");
    if (overlay) {
      overlay.classList.toggle("visible", visible);
    }
  };

  window.addEventListener("dragenter", (e) => {
    if (e.dataTransfer?.types?.includes("Files")) {
      e.preventDefault();
      dragDepth += 1;
      toggleDragOverlay(true);
    }
  });
  window.addEventListener("dragover", (e) => {
    if (e.dataTransfer?.types?.includes("Files")) {
      e.preventDefault();
    }
  });
  window.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) {
      toggleDragOverlay(false);
    }
  });
  window.addEventListener("drop", (e) => {
    if (e.dataTransfer?.files?.length) {
      e.preventDefault();
      dragDepth = 0;
      toggleDragOverlay(false);
      const file = e.dataTransfer.files[0];
      if (file) {
        readFiles(e.dataTransfer.files);
      }
    }
  });

  window.addEventListener("hashchange", () => {
    const parsed = parseHashFilterState(window.location.hash);
    const entries = getTimelineSummary(state.artifact).entries;
    const defaultEntryId = pickDefaultEntry(state.artifact);
    const visible = filterEntries(entries, parsed.filter, parsed.q);
    state.spanFilter = parsed.filter;
    state.spanQuery = parsed.q;
    state.selectedEntryId =
      parsed.span && entries.some((entry) => entry.id === parsed.span)
        ? parsed.span
        : resolveSelectedEntry(visible, defaultEntryId)?.id ?? defaultEntryId;
    render();
  });

  window.addEventListener("keydown", (e) => {
    if (state.shortcutsOpen && e.key === "Tab") {
      const dialog = root.querySelector<HTMLElement>(".shortcuts-dialog");
      const closeBtn = root.querySelector<HTMLElement>("#shortcuts-close-btn");
      if (dialog && closeBtn) {
        e.preventDefault();
        closeBtn.focus();
      }
      return;
    }

    const target = e.target as HTMLElement | null;
    const isTyping =
      target?.tagName === "INPUT" ||
      target?.tagName === "TEXTAREA" ||
      target?.tagName === "SELECT" ||
      Boolean(target?.isContentEditable);
    const tablist = root.querySelector('[role="tablist"]');
    const inTablist = Boolean(tablist && target && tablist.contains(target));

    const action = resolvePlaygroundShortcut({
      key: e.key,
      ctrlKey: e.ctrlKey,
      metaKey: e.metaKey,
      altKey: e.altKey,
      isTyping,
      targetId: target?.id,
      inTablist,
      loaderOpen: state.loaderOpen,
      shortcutsOpen: state.shortcutsOpen,
      activeTab: state.activeTab,
      hasSpanQuery: state.spanQuery.length > 0,
    });

    if (action.type === "noop") return;

    if (action.type === "clear-search") {
      state.spanQuery = "";
      render();
      return;
    }

    if (action.type === "close-shortcuts") {
      setShortcutsOpen(false);
      return;
    }

    if (action.type === "close-loader") {
      state.loaderOpen = false;
      render();
      return;
    }

    if (action.type === "toggle-shortcuts") {
      e.preventDefault();
      setShortcutsOpen(!state.shortcutsOpen);
      return;
    }

    if (action.type === "focus-search") {
      e.preventDefault();
      if (state.activeTab !== "timeline") {
        state.activeTab = "timeline";
        render();
      }
      const searchEl = root.querySelector<HTMLInputElement>("#span-search-input");
      searchEl?.focus();
      return;
    }

    if (action.type === "switch-tab") {
      if (action.tab !== state.activeTab) {
        state.activeTab = action.tab;
        render();
      }
      return;
    }

    if (action.type === "cycle-tab") {
      const order: ActiveTab[] = ["timeline", "diff", "findings", "export"];
      const idx = order.indexOf(state.activeTab);
      const next = order[(idx + action.step + order.length) % order.length];
      if (next && next !== state.activeTab) {
        e.preventDefault();
        state.activeTab = next;
        render();
        root.querySelector<HTMLElement>(`[data-tab="${next}"]`)?.focus();
      }
      return;
    }

    if (action.type === "copy-selected-span") {
      const visible = filterEntries(
        getTimelineSummary(state.artifact).entries,
        state.spanFilter,
        state.spanQuery
      );
      const sel = resolveSelectedEntry(visible, state.selectedEntryId);
      if (sel) {
        e.preventDefault();
        void copyText(formatJson(sel.detail), "Span JSON");
      }
      return;
    }

    if (action.type === "select-span") {
      const visible = filterEntries(
        getTimelineSummary(state.artifact).entries,
        state.spanFilter,
        state.spanQuery
      );
      if (visible.length === 0) return;
      e.preventDefault();
      const current = resolveSelectedEntry(visible, state.selectedEntryId);
      const idx = current ? visible.findIndex((item) => item.id === current.id) : 0;
      let nextIdx = idx;
      if (action.target === "first") nextIdx = 0;
      else if (action.target === "last") nextIdx = visible.length - 1;
      else if (action.target === "next") nextIdx = Math.min(visible.length - 1, idx + 1);
      else if (action.target === "prev") nextIdx = Math.max(0, idx - 1);
      const nextEntry = visible[nextIdx];
      if (nextEntry && nextEntry.id !== current?.id) {
        state.selectedEntryId = nextEntry.id;
        render();
        root.querySelector(".wf-row.selected")?.scrollIntoView({ block: "nearest" });
      }
    }
  });

  const render = () => {
    isComposingSearch = false;
    syncUrl();
    applyTheme();

    const timelineSummary = getTimelineSummary(state.artifact);
    const timelineCount = timelineSummary.entries.length;

    const companionReport =
      state.companionFindings?.kind === "report" ? state.companionFindings.report : null;
    const reportFindings =
      companionReport
        ? collectReportFindings(companionReport)
        : state.artifact.kind === "report"
          ? collectReportFindings(state.artifact.report)
          : [];
    const errorFindingCount = reportFindings.filter((f) => f.severity === "error").length;
    const findingsCount =
      reportFindings.length > 0
        ? reportFindings.length
        : state.artifact.kind === "cassette"
          ? state.artifact.cassette.scrubbing.redactedCount
          : state.artifact.kind === "diff"
            ? 0
            : state.artifact.kind === "drift-pair"
              ? state.artifact.expected.scrubbing.redactedCount +
                state.artifact.actual.scrubbing.redactedCount
              : 0;
    const findingsTabLabel = reportFindings.length > 0 ? "Findings" : "Redacted";

    const diffCount =
      state.artifact.kind === "diff"
        ? state.artifact.diff.entries.filter((e) => e.status !== "match").length
        : state.artifact.kind === "drift-pair"
          ? computeCassetteDrift(state.artifact.expected, state.artifact.actual, {
              ignoreResponse: state.ignoreResponseDiffs,
            }).entries.filter((e) => e.status !== "match").length
          : state.artifact.kind === "cassette" && state.customActualCassette
            ? computeCassetteDrift(
                state.artifact.cassette,
                state.customActualCassette,
                { ignoreResponse: state.ignoreResponseDiffs }
              ).entries.filter((e) => e.status !== "match").length
            : state.artifact.kind === "report"
            ? state.artifact.report.suites.reduce(
                (acc, suite) =>
                  acc +
                  suite.cases.filter(
                    (c) =>
                      !c.passed ||
                      (c.expected !== undefined &&
                        diffValues(c.expected, c.output, "output").length > 0)
                  ).length,
                0
              )
            : 0;

    const samplePills = SAMPLE_PRESETS.map(
      (preset) => `
      <button
        type="button"
        class="sample-pill ${state.activeSampleId === preset.id ? "active" : ""}"
        data-sample-id="${escapeHtml(preset.id)}"
        aria-pressed="${state.activeSampleId === preset.id ? "true" : "false"}"
        title="${escapeHtml(preset.subtitle)}"
      >
        <span class="dot ${sampleDotClass(preset.id)}" aria-hidden="true"></span>
        <span>${escapeHtml(preset.title)}</span>
        <span class="scenario-tag">${sampleShortTag(preset.id)}</span>
      </button>
    `
    ).join("");

    const loaderDrawer = state.loaderOpen
      ? `
        <section class="loader-drawer" aria-label="Load or Paste JSON Artifact">
          <div class="section-head" style="margin-bottom:10px">
            <div>
              <h2 class="section-title">Load Local Artifact or Paste JSON</h2>
              <div class="section-hint">Supports <code>evalvcr.report.v1</code>, <code>evalvcr.cassette.v1</code>, <code>evalvcr.diff.v1</code>, and <code>evalvcr.drift-pair.v1</code>. Drop two cassette files to open a drift pair — parsed entirely in-browser.</div>
            </div>
            <button type="button" class="btn btn-ghost btn-icon" data-action="toggle-loader" aria-label="Close loader">
              ${ICONS.close}
            </button>
          </div>
          <div class="loader-grid">
            <label class="dropzone" id="file-dropzone" tabindex="0">
              <div class="dropzone-icon">${ICONS.upload}</div>
              <p class="dropzone-title">Drop <code>.evalvcr.json</code> or <code>report.json</code></p>
              <p class="dropzone-sub">Press Enter or Space to browse, or drop two cassettes for a drift pair — data never leaves your browser</p>
              <input id="file-picker" class="file-input-hidden" type="file" accept=".json,application/json" multiple />
            </label>
            <div>
              <label class="sr-only" for="json-paste-input">Paste evalvcr JSON payload</label>
              <textarea id="json-paste-input" class="mono-input" spellcheck="false" aria-label="Paste evalvcr JSON payload"></textarea>
              <div class="drawer-actions">
                <div class="btn-group">
                  <button type="button" class="btn btn-primary btn-xs" data-action="load-pasted">Inspect JSON</button>
                  <button type="button" class="btn btn-xs" data-action="format-pasted">Format</button>
                  <button type="button" class="btn btn-xs" data-action="clear-pasted">Clear</button>
                </div>
                <span class="section-hint">Active: ${escapeHtml(state.artifact.label)}</span>
              </div>
            </div>
          </div>
        </section>
      `
      : "";

    const errorBanner =
      state.validationErrors.length > 0
        ? `
        <div class="error-banner" role="alert">
          <div>
            <strong>Schema / JSON Validation Failed</strong>
            <ul>
              ${state.validationErrors.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}
            </ul>
          </div>
          <button type="button" class="btn btn-xs" data-action="dismiss-error">Dismiss</button>
        </div>
      `
        : "";

    let tabBody = "";
    if (state.activeTab === "timeline") {
      tabBody = renderTimelineSection(state);
    } else if (state.activeTab === "diff") {
      tabBody = renderDiffSection(state);
    } else if (state.activeTab === "findings") {
      tabBody = renderFindingsSection(state);
    } else {
      tabBody = renderExportSection(state);
    }

    const waterfallScroll = root.querySelector<HTMLElement>(".waterfall-rows");
    const savedScrollTop = waterfallScroll?.scrollTop ?? 0;
    const activeEl = document.activeElement;
    const restoreFocusId =
      activeEl instanceof HTMLElement && activeEl.id && root.contains(activeEl)
        ? activeEl.id
        : "";

    const shortcutsModal = state.shortcutsOpen
      ? `
      <div class="shortcuts-backdrop" data-action="close-shortcuts">
        <div
          class="shortcuts-dialog"
          role="dialog"
          aria-modal="true"
          aria-labelledby="shortcuts-dialog-title"
        >
          <div class="shortcuts-head">
            <div>
              <h2 class="section-title" id="shortcuts-dialog-title">Keyboard Shortcuts</h2>
              <div class="section-hint">Client-only filter links stay in the URL hash (<code>#filter=&hellip;</code>) and never leave your browser.</div>
            </div>
            <button type="button" id="shortcuts-close-btn" class="btn btn-ghost btn-icon" data-action="close-shortcuts" aria-label="Close keyboard shortcuts">
              ${ICONS.close}
            </button>
          </div>
          <div class="shortcuts-groups">
            ${(["Global", "Waterfall"] as const)
              .map(
                (scope) => `
              <div class="shortcuts-group">
                <div class="shortcuts-group-title">${scope}</div>
                <ul class="shortcuts-list">
                  ${KEYBOARD_SHORTCUTS.filter((item) => item.scope === scope)
                    .map(
                      (item) => `
                    <li class="shortcuts-row">
                      <span class="shortcuts-desc">${escapeHtml(item.description)}</span>
                      <span class="shortcuts-keys">${item.keys.map((k) => `<kbd class="kbd">${escapeHtml(k)}</kbd>`).join(" ")}</span>
                    </li>
                  `
                    )
                    .join("")}
                </ul>
              </div>
            `
              )
              .join("")}
          </div>
        </div>
      </div>
    `
      : "";

    root.innerHTML = `
      ${shortcutsModal}
      <div class="drag-overlay" id="window-drag-overlay" aria-hidden="true">
        <div class="drag-overlay-card">
          <div class="dropzone-icon" style="margin:0 auto 10px">${ICONS.upload}</div>
          <h3 style="margin:0 0 4px">Drop evalvcr JSON to inspect</h3>
          <p class="section-hint" style="margin:0">Drop two cassettes for a drift diff. Cassettes and reports stay in your browser.</p>
        </div>
      </div>

      <div class="toast-region" role="status" aria-live="polite">
        <span class="toast-pill" id="toast-pill">${state.copyStatus ? `${ICONS.check} ${escapeHtml(state.copyStatus)}` : ""}</span>
      </div>

      <header class="topbar">
        <div class="topbar-left">
          <a class="brand-link" href="https://github.com/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer">
            <span class="brand-logo">${ICONS.logo}</span>
            <span>evalvcr</span>
          </a>
          <span class="crumb-sep" aria-hidden="true">/</span>
          <h1 class="crumb-page">Playground</h1>
          <span class="privacy-pill" title="Strict Content-Security-Policy (connect-src 'none') ensures cassettes and reports never leave your browser.">
            ${ICONS.lock} Local Browser · No Uploads
          </span>
        </div>

        <div class="topbar-right">
          <button
            type="button"
            class="btn ${state.loaderOpen ? "" : "btn-primary"}"
            data-action="toggle-loader"
            aria-expanded="${state.loaderOpen ? "true" : "false"}"
          >
            ${ICONS.upload} ${state.loaderOpen ? "Hide Loader" : "Load JSON"}
          </button>
          <a class="nav-link" href="https://evalvcr.mintlify.site" target="_blank" rel="noopener noreferrer" aria-label="Documentation">
            ${ICONS.book} <span class="nav-link-label">Docs</span>
          </a>
          <a class="nav-link" href="https://github.com/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer" aria-label="GitHub repository">
            ${ICONS.github} <span class="nav-link-label">GitHub</span>
          </a>
          <button
            type="button"
            id="shortcuts-trigger-btn"
            class="btn btn-icon"
            data-action="toggle-shortcuts"
            title="Keyboard shortcuts (?)"
            aria-label="Keyboard shortcuts"
            aria-expanded="${state.shortcutsOpen ? "true" : "false"}"
          >
            <span class="kbd-btn-glyph" aria-hidden="true">?</span>
          </button>
          <button type="button" class="btn btn-icon" data-action="toggle-theme" title="Toggle dark/light theme" aria-label="Toggle theme">
            ${state.theme === "dark" ? ICONS.sun : ICONS.moon}
          </button>
        </div>
      </header>

      <div class="workspace">
        <div class="scenario-bar" role="region" aria-label="Sample Scenarios">
          <div class="scenario-pills">
            <span class="scenario-label">Samples</span>
            ${samplePills}
            ${state.activeSampleId === "custom" ? `<span class="sample-pill active"><span class="dot dot-ok" aria-hidden="true"></span><span>${escapeHtml(state.artifact.label)}</span><span class="scenario-tag">custom</span></span>` : ""}
          </div>
          <div class="scenario-meta">
            <span class="section-hint">Drop any <code>.evalvcr.json</code> file anywhere</span>
          </div>
        </div>

        ${loaderDrawer}
        ${errorBanner}
        ${renderKpis(state.artifact, state)}

        <main class="workbench">
          <div class="tabs-header">
            <div class="tabs-list" role="tablist" aria-label="Inspector Views" aria-controls="workbench-panel">
              <button
                type="button"
                role="tab"
                id="tab-timeline"
                aria-selected="${state.activeTab === "timeline" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "timeline" ? "active" : ""}"
                data-tab="timeline"
              >
                ${ICONS.layers} Waterfall <span class="tab-count">${timelineCount}</span>
              </button>
              <button
                type="button"
                role="tab"
                id="tab-diff"
                aria-selected="${state.activeTab === "diff" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "diff" ? "active" : ""}"
                data-tab="diff"
              >
                ${ICONS.diff} Drift &amp; Diffs <span class="tab-count">${diffCount}</span>
              </button>
              <button
                type="button"
                role="tab"
                id="tab-findings"
                aria-selected="${state.activeTab === "findings" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "findings" ? "active" : ""}"
                data-tab="findings"
              >
                ${ICONS.shield} Security <span class="tab-count ${errorFindingCount > 0 ? "tab-count-err" : ""}">${escapeHtml(findingsTabLabel)} ${findingsCount}</span>
              </button>
              <button
                type="button"
                role="tab"
                id="tab-export"
                aria-selected="${state.activeTab === "export" ? "true" : "false"}"
                class="tab-btn ${state.activeTab === "export" ? "active" : ""}"
                data-tab="export"
              >
                ${ICONS.share} PR &amp; Badge
              </button>
            </div>
            <button
              type="button"
              id="shortcuts-hint-btn"
              class="kbd-hint kbd-hint-btn"
              data-action="toggle-shortcuts"
              title="View all keyboard shortcuts (?)"
              aria-label="Open keyboard shortcuts cheat sheet"
            >
              <span class="kbd">↑</span><span class="kbd">↓</span> spans · <span class="kbd">/</span> filter · <span class="kbd">c</span> copy · <span class="kbd">?</span> shortcuts
            </button>
          </div>

          <div id="workbench-panel" role="tabpanel" aria-labelledby="${state.activeTab === "diff" ? "tab-diff" : state.activeTab === "findings" ? "tab-findings" : state.activeTab === "export" ? "tab-export" : "tab-timeline"}">
            ${tabBody}
          </div>
        </main>

        <footer class="footer-bar">
          <span>evalvcr · MIT Open Source · Browser-isolated inspection (<code>connect-src 'none'</code>) · TypeScript &amp; Python v1 parity</span>
          <div class="footer-links">
            <a href="https://evalvcr.mintlify.site" target="_blank" rel="noopener noreferrer">Documentation</a>
            <a href="https://www.npmjs.com/package/evalvcr" target="_blank" rel="noopener noreferrer">npm</a>
            <a href="https://pypi.org/project/evalvcr/" target="_blank" rel="noopener noreferrer">PyPI</a>
            <a href="https://hub.docker.com/r/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer">Docker</a>
            <a href="https://github.com/evalvcr/evalvcr" target="_blank" rel="noopener noreferrer">GitHub</a>
          </div>
        </footer>
      </div>
    `;

    const nextWaterfall = root.querySelector<HTMLElement>(".waterfall-rows");
    if (nextWaterfall) {
      nextWaterfall.scrollTop = savedScrollTop;
    }
    if (state.shortcutsOpen) {
      root.querySelector<HTMLElement>("#shortcuts-close-btn")?.focus();
    } else if (prevShortcutsOpen && shortcutsOpenerId) {
      root.querySelector<HTMLElement>(`#${CSS.escape(shortcutsOpenerId)}`)?.focus();
      shortcutsOpenerId = "";
    } else if (restoreFocusId) {
      root.querySelector<HTMLElement>(`#${CSS.escape(restoreFocusId)}`)?.focus();
    }
    prevShortcutsOpen = state.shortcutsOpen;
    root.querySelectorAll<HTMLElement>("[data-fp-verify]").forEach((el) => {
      const wrap = el.closest<HTMLElement>(".fp-strip");
      const fingerprint = wrap?.dataset.fingerprint ?? "";
      const visible = filterEntries(
        getTimelineSummary(state.artifact).entries,
        state.spanFilter,
        state.spanQuery
      );
      const sel = resolveSelectedEntry(visible, state.selectedEntryId);
      if (!sel || !isCassetteInteraction(sel.detail)) {
        el.textContent = "unavailable";
        return;
      }
      void sha256Hex(fingerprintEnvelope(sel.detail)).then((digest) => {
        if (!digest) {
          el.textContent = "hash unavailable";
          return;
        }
        const ok = fingerprint.length > 0 && digest === fingerprint;
        el.textContent = ok ? "verified" : "mismatch";
        el.classList.toggle("is-ok", ok);
        el.classList.toggle("is-err", !ok);
      });
    });

    // Safe textarea hydration
    const pasteBox = root.querySelector<HTMLTextAreaElement>("#json-paste-input");
    if (pasteBox) {
      pasteBox.value = state.rawInput;
      pasteBox.addEventListener("input", () => {
        state.rawInput = pasteBox.value;
      });
    }

    const actualCassetteBox = root.querySelector<HTMLTextAreaElement>(
      "#actual-cassette-input"
    );
    if (actualCassetteBox) {
      actualCassetteBox.value = state.actualCassetteInput;
      actualCassetteBox.addEventListener("input", () => {
        state.actualCassetteInput = actualCassetteBox.value;
      });
    }

    const mdOutput = root.querySelector<HTMLTextAreaElement>("#pr-markdown-output");
    if (mdOutput) {
      mdOutput.value = generateMarkdownSummary(state.artifact, {
        ignoreResponse: state.ignoreResponseDiffs,
        customActualCassette: state.customActualCassette,
      });
    }

    // IME-safe span search input (preserves caret when re-rendering)
    const spanSearch = root.querySelector<HTMLInputElement>("#span-search-input");
    if (spanSearch) {
      const commitSearch = () => {
        const rawVal = spanSearch.value;
        const normalized = normalizeHashQuery(rawVal);
        const pos = Math.min(spanSearch.selectionStart ?? normalized.length, normalized.length);
        state.spanQuery = normalized;
        render();
        const nextInput = root.querySelector<HTMLInputElement>("#span-search-input");
        if (nextInput) {
          nextInput.focus();
          nextInput.setSelectionRange(pos, pos);
        }
      };
      spanSearch.addEventListener("compositionstart", () => {
        isComposingSearch = true;
      });
      spanSearch.addEventListener("compositionend", () => {
        isComposingSearch = false;
        commitSearch();
      });
      spanSearch.addEventListener("input", () => {
        if (!isComposingSearch) {
          commitSearch();
        }
      });
    }

    // Live SVG badge label editor
    const badgeInput = root.querySelector<HTMLInputElement>("#badge-label-input");
    if (badgeInput) {
      badgeInput.addEventListener("input", () => {
        state.badgeLabel = badgeInput.value;
        const spec = buildBadgeSpecFromArtifact(
          state.artifact,
          state.badgeLabel,
          { ignoreResponse: state.ignoreResponseDiffs, customActualCassette: state.customActualCassette }
        );
        const svg = generateSvgBadge(spec);
        const img = root.querySelector<HTMLImageElement>(".badge-canvas img");
        if (img) {
          img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
          img.alt = `${spec.label}: ${spec.message}`;
        }
        const rawCode = root.querySelector<HTMLElement>("#svg-raw-output");
        if (rawCode) {
          rawCode.textContent = svg;
        }
      });
    }

    // Sample scenario switcher
    root.querySelectorAll<HTMLButtonElement>("[data-sample-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.sampleId as SampleId;
        const loaded = artifactFromPreset(id);
        state.activeSampleId = id;
        state.artifact = loaded.artifact;
        state.rawInput = loaded.rawInput;
        state.validationErrors = [];
        state.customActualCassette = null;
        state.actualCassetteInput = "";
        state.companionFindings = loaded.companionFindings;
        state.findingFilter = "all";
        state.spanFilter = "all";
        state.spanQuery = "";
        state.selectedEntryId = pickDefaultEntry(loaded.artifact);
        if (id === "drift-pair") {
          state.findingFilter = "all";
          state.spanFilter = "all";
          state.spanQuery = "";
          state.loaderOpen = false;
          state.activeTab = "diff";
        } else {
          state.activeTab = "timeline";
        }
        render();
      });
    });

    // Inspector tab switching
    root.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeTab = normalizeTab(btn.dataset.tab ?? null);
        render();
      });
    });

    // Waterfall row selection
    root.querySelectorAll<HTMLButtonElement>("[data-entry-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedEntryId = btn.dataset.entryId ?? null;
        render();
      });
    });

    // Waterfall kind filters
    root.querySelectorAll<HTMLButtonElement>("[data-span-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.spanFilter = btn.dataset.spanFilter as SpanFilter;
        render();
      });
    });

    // Finding severity filters
    root
      .querySelectorAll<HTMLButtonElement>("[data-finding-filter]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          state.findingFilter = btn.dataset.findingFilter as
            | "all"
            | FindingSeverity;
          render();
        });
      });

    // Local file dropzone inside drawer
    const dropzone = root.querySelector<HTMLElement>("#file-dropzone");
    const filePicker = root.querySelector<HTMLInputElement>("#file-picker");
    if (dropzone && filePicker) {
      dropzone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          filePicker.click();
        }
      });
      dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
      dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("dragover");
      });
      dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        e.stopPropagation();
        dragDepth = 0;
        toggleDragOverlay(false);
        dropzone.classList.remove("dragover");
        const files = e.dataTransfer?.files;
        if (files && files.length > 0) {
          readFiles(files);
        }
      });
      filePicker.addEventListener("change", () => {
        const files = filePicker.files;
        if (files && files.length > 0) {
          readFiles(files);
          filePicker.value = "";
        }
      });
    }

    const compareDrop = root.querySelector<HTMLElement>("#compare-dropzone");
    const comparePicker = root.querySelector<HTMLInputElement>("#compare-file-picker");
    if (compareDrop && comparePicker) {
      compareDrop.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          comparePicker.click();
        }
      });
      compareDrop.addEventListener("dragover", (e) => {
        e.preventDefault();
        compareDrop.classList.add("dragover");
      });
      compareDrop.addEventListener("dragleave", () => compareDrop.classList.remove("dragover"));
      const loadCompareFile = (file: File) => {
        const reader = new FileReader();
        reader.onload = () => {
          state.actualCassetteInput = typeof reader.result === "string" ? reader.result : "";
          const box = root.querySelector<HTMLTextAreaElement>("#actual-cassette-input");
          if (box) box.value = state.actualCassetteInput;
          setToast(`Loaded ${file.name} as actual cassette`);
        };
        reader.onerror = () => {
          state.validationErrors = [`Could not read ${file.name}`];
          render();
        };
        reader.readAsText(file);
      };
      compareDrop.addEventListener("drop", (e) => {
        e.preventDefault();
        e.stopPropagation();
        compareDrop.classList.remove("dragover");
        const file = e.dataTransfer?.files?.[0];
        if (file) loadCompareFile(file);
      });
      comparePicker.addEventListener("change", () => {
        const file = comparePicker.files?.[0];
        comparePicker.value = "";
        if (file) loadCompareFile(file);
      });
    }

    // Action buttons (plus modal backdrop click-to-dismiss)
    root.querySelectorAll<HTMLElement>("[data-action]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        const action = btn.dataset.action;
        if (btn.classList.contains("shortcuts-backdrop") && e.target !== btn) {
          return;
        }
        if (action === "toggle-theme") {
          state.theme = state.theme === "dark" ? "light" : "dark";
          render();
        } else if (action === "toggle-shortcuts") {
          setShortcutsOpen(!state.shortcutsOpen, btn.id || undefined);
        } else if (action === "close-shortcuts") {
          setShortcutsOpen(false);
        } else if (action === "toggle-loader") {
          state.shortcutsOpen = false;
          state.loaderOpen = !state.loaderOpen;
          render();
        } else if (action === "load-pasted") {
          loadJsonText(state.rawInput, "Pasted JSON");
        } else if (action === "format-pasted") {
          try {
            const parsed = JSON.parse(state.rawInput);
            state.rawInput = JSON.stringify(parsed, null, 2);
            state.validationErrors = [];
          } catch (err) {
            state.validationErrors = [
              `Cannot format invalid JSON: ${err instanceof Error ? err.message : "Syntax error"}`,
            ];
          }
          render();
        } else if (action === "clear-pasted") {
          state.rawInput = "";
          state.validationErrors = [];
          render();
        } else if (action === "dismiss-error") {
          state.validationErrors = [];
          render();
        } else if (action === "clear-span-query") {
          state.spanQuery = "";
          render();
        } else if (action === "swap-drift") {
          if (state.artifact.kind === "drift-pair") {
            const expected = state.artifact.actual;
            const actual = state.artifact.expected;
            const nextLabel = `${expected.name} vs ${actual.name}`;
            state.artifact = {
              ...state.artifact,
              expected,
              actual,
              name: nextLabel,
              label: nextLabel,
            };
            state.rawInput = formatJson(expected);
            state.actualCassetteInput = formatJson(actual);
            state.selectedEntryId = pickDefaultEntry(state.artifact);
            render();
          } else if (state.artifact.kind === "cassette" && state.customActualCassette) {
            const baseline = state.customActualCassette;
            const previous = state.artifact.cassette;
            state.customActualCassette = previous;
            state.artifact = {
              kind: "cassette",
              cassette: baseline,
              label: baseline.name || state.artifact.label,
            };
            state.rawInput = formatJson(baseline);
            state.actualCassetteInput = formatJson(previous);
            state.activeSampleId = "custom";
            state.selectedEntryId = pickDefaultEntry(state.artifact);
            render();
          }
        } else if (action === "toggle-ignore-response") {
          state.ignoreResponseDiffs = !state.ignoreResponseDiffs;
          render();
        } else if (action === "compare-cassette") {
          try {
            const parsed = JSON.parse(state.actualCassetteInput);
            const validated = validateCassetteV1(parsed);
            if (!validated.valid) {
              state.validationErrors = validated.errors.map(
                (err) => `Actual Cassette: ${err}`
              );
            } else {
              state.validationErrors = [];
              state.customActualCassette = validated.data;
            }
          } catch (err) {
            state.validationErrors = [
              `Actual Cassette JSON error: ${err instanceof Error ? err.message : "Syntax error"}`,
            ];
          }
          render();
        } else if (action === "clear-compare") {
          state.actualCassetteInput = "";
          state.customActualCassette = null;
          state.validationErrors = [];
          render();
        } else if (action === "copy-span-json") {
          const visible = filterEntries(
            getTimelineSummary(state.artifact).entries,
            state.spanFilter,
            state.spanQuery
          );
          const sel = resolveSelectedEntry(visible, state.selectedEntryId);
          if (sel) {
            void copyText(formatJson(sel.detail), "Span JSON");
          }
        } else if (action === "expand-json") {
          state.jsonExpanded = true;
          render();
        } else if (action === "copy-fp-chip") {
          void copyText(btn.dataset.fp ?? "", "Fingerprint");
        } else if (action === "copy-fingerprint" || action === "copy-jcs") {
          const visible = filterEntries(
            getTimelineSummary(state.artifact).entries,
            state.spanFilter,
            state.spanQuery
          );
          const sel = resolveSelectedEntry(visible, state.selectedEntryId);
          if (sel && isCassetteInteraction(sel.detail)) {
            void copyText(
              action === "copy-fingerprint" ? sel.detail.fingerprint : fingerprintEnvelope(sel.detail),
              action === "copy-fingerprint" ? "SHA-256" : "JCS envelope"
            );
          }
        } else if (action === "jump-finding") {
          const entries = getTimelineSummary(state.artifact).entries;
          const companionReport =
            state.companionFindings?.kind === "report"
              ? state.companionFindings.report
              : null;
          const match = resolveFindingJumpTarget(
            entries,
            {
              suite: btn.dataset.suite ?? "",
              caseName: btn.dataset.case ?? "",
              evidence: btn.dataset.evidence ?? "",
              file: btn.dataset.file ?? "",
            },
            {
              artifact: state.artifact,
              companionReport,
            }
          );
          if (match) {
            const revealed = revealTimelineEntryFilters(entries, match.id, {
              spanFilter: state.spanFilter,
              spanQuery: state.spanQuery,
            });
            state.spanFilter = revealed.spanFilter;
            state.spanQuery = revealed.spanQuery;
            state.activeTab = "timeline";
            state.selectedEntryId = match.id;
            render();
            root.querySelector(".wf-row.selected")?.scrollIntoView({ block: "nearest" });
          } else {
            setToast("No matching span");
          }
        } else if (action === "jump-seq") {
          const entries = getTimelineSummary(state.artifact).entries;
          const match = resolveSeqJumpTarget(entries, btn.dataset.seq ?? "");
          if (match) {
            const revealed = revealTimelineEntryFilters(entries, match.id, {
              spanFilter: state.spanFilter,
              spanQuery: state.spanQuery,
            });
            state.spanFilter = revealed.spanFilter;
            state.spanQuery = revealed.spanQuery;
            state.activeTab = "timeline";
            state.selectedEntryId = match.id;
            render();
            root.querySelector(".wf-row.selected")?.scrollIntoView({ block: "nearest" });
          }
        } else if (action === "copy-sarif" || action === "download-sarif") {
          const report =
            state.companionFindings?.kind === "report"
              ? state.companionFindings.report
              : state.artifact.kind === "report"
                ? state.artifact.report
                : null;
          if (!report) {
            setToast("No report findings to export");
            return;
          }
          const sarif = JSON.stringify(reportToSarif(report), null, 2);
          if (action === "copy-sarif") {
            void copyText(sarif, "SARIF");
          } else {
            const blob = new Blob([sarif], { type: "application/sarif+json" });
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");
            link.href = url;
            link.download = "evalvcr.sarif";
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            window.setTimeout(() => URL.revokeObjectURL(url), 1000);
            setToast("Downloaded evalvcr.sarif");
          }
        } else if (action === "copy-markdown") {
          void copyText(
            generateMarkdownSummary(state.artifact, {
              ignoreResponse: state.ignoreResponseDiffs,
              customActualCassette: state.customActualCassette,
            }),
            "Markdown"
          );
        } else if (action === "copy-svg") {
            const svg = generateSvgBadge(
              buildBadgeSpecFromArtifact(state.artifact, state.badgeLabel, {
                ignoreResponse: state.ignoreResponseDiffs,
                customActualCassette: state.customActualCassette,
              })
            );
          void copyText(svg, "SVG");
        } else if (action === "export-csv") {
          const visible = filterEntries(
            getTimelineSummary(state.artifact).entries,
            state.spanFilter,
            state.spanQuery
          );
          if (visible.length === 0) {
            setToast("No spans to export");
            return;
          }
          const csv = serializeTimelineCsv(visible);
          const filename = `evalvcr-${slugifyFilename(state.artifact.label)}-timeline.csv`;
          const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const link = document.createElement("a");
          link.href = url;
          link.download = filename;
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
          setToast(
            `Exported ${visible.length} ${visible.length === 1 ? "span" : "spans"} to ${filename}`
          );
        } else if (action === "download-svg") {
            const svg = generateSvgBadge(
              buildBadgeSpecFromArtifact(state.artifact, state.badgeLabel, {
                ignoreResponse: state.ignoreResponseDiffs,
                customActualCassette: state.customActualCassette,
              })
            );
          const blob = new Blob([svg], { type: "image/svg+xml;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const link = document.createElement("a");
          link.href = url;
          link.download = "evalvcr-badge.svg";
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
          setToast("Downloaded evalvcr-badge.svg");
        }
      });
    });
  };

  render();
}
