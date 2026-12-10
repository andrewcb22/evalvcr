// packages/core/src/reporters/index.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | report formatters barrel

import type { ReportV1 } from "../types.js";
import { toJson } from "./json.js";
import { toJunit } from "./junit.js";
import { toMarkdown } from "./markdown.js";
import { formatPretty, type PrettyFormatOptions } from "./pretty.js";
import { toSarif, type SarifLog } from "./sarif.js";

export { formatPretty, type PrettyFormatOptions } from "./pretty.js";
export { toJson } from "./json.js";
export { toSarif, type SarifLog } from "./sarif.js";
export { toMarkdown } from "./markdown.js";
export { toJunit } from "./junit.js";

export type ReportFormat = "pretty" | "json" | "sarif" | "markdown" | "junit";

export function formatReport(
  report: ReportV1,
  format: ReportFormat,
  options?: PrettyFormatOptions
): string {
  switch (format) {
    case "pretty":
      return formatPretty(report, options);
    case "json":
      return toJson(report, true);
    case "sarif":
      return `${JSON.stringify(toSarif(report), null, 2)}\n`;
    case "markdown":
      return toMarkdown(report);
    case "junit":
      return toJunit(report);
  }
}
