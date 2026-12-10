// apps/playground/src/url-state.ts
// language: TypeScript | runtime: Browser SPA (ES2022) | pure URL hash filter & keyboard shortcut helpers

import type { SpanFilter } from "./viewer";

const VALID_SPAN_FILTERS: ReadonlySet<string> = new Set([
  "all",
  "llm",
  "mcp",
  "tool",
  "eval",
  "http",
  "custom",
  "error",
]);

const MAX_QUERY_LEN = 256;
const MAX_SPAN_ID_LEN = 128;

export interface HashFilterState {
  filter: SpanFilter;
  q: string;
  span: string | null;
}

export interface KeyboardShortcutDescriptor {
  keys: readonly string[];
  description: string;
  scope: "Global" | "Waterfall";
}

export const KEYBOARD_SHORTCUTS: readonly KeyboardShortcutDescriptor[] = [
  { keys: ["?"], description: "Toggle keyboard shortcuts cheat sheet", scope: "Global" },
  { keys: ["Esc"], description: "Dismiss dialog or clear active search", scope: "Global" },
  { keys: ["/"], description: "Focus waterfall span search", scope: "Global" },
  { keys: ["1–4"], description: "Switch tabs (Waterfall, Drift, Security, Export)", scope: "Global" },
  { keys: ["←", "→"], description: "Cycle focused tab bar (or [ / ])", scope: "Global" },
  { keys: ["↑", "↓"], description: "Select previous / next visible span (or k / j)", scope: "Waterfall" },
  { keys: ["Home", "End"], description: "Jump to first / last visible span", scope: "Waterfall" },
  { keys: ["c"], description: "Copy selected span JSON payload", scope: "Waterfall" },
] as const;

/**
 * Strip ASCII control characters, replace unpaired UTF-16 surrogates, and truncate at
 * Unicode code-point boundaries so encodeURIComponent can never throw URIError.
 */
function sanitizeUnicodeString(input: string, maxCodePoints: number): string {
  let out = "";
  let count = 0;
  for (let i = 0; i < input.length && count < maxCodePoints; i += 1) {
    const code = input.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += input.slice(i, i + 2);
        i += 1;
        count += 1;
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    out += input[i]!;
    count += 1;
  }
  return out;
}

function safeDecodeParam(raw: string): string {
  const plusNormalized = raw.replace(/\+/g, " ");
  try {
    return decodeURIComponent(plusNormalized);
  } catch {
    return plusNormalized;
  }
}

export function normalizeHashQuery(raw: string): string {
  return sanitizeUnicodeString(raw, MAX_QUERY_LEN);
}

export function normalizeSpanFilter(raw: string | null | undefined): SpanFilter {
  if (typeof raw === "string" && VALID_SPAN_FILTERS.has(raw)) {
    return raw as SpanFilter;
  }
  return "all";
}

/**
 * Parse client-only filter/search/selection state from a URL fragment (`#filter=mcp&q=refund&span=...`).
 * Never throws on malformed percent-encoding or unknown values; falls back gracefully to defaults.
 */
export function parseHashFilterState(rawHash: string | null | undefined): HashFilterState {
  const result: HashFilterState = { filter: "all", q: "", span: null };
  if (typeof rawHash !== "string") {
    return result;
  }
  const body = rawHash.startsWith("#") ? rawHash.slice(1) : rawHash;
  if (!body.trim()) {
    return result;
  }

  for (const part of body.split("&")) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = safeDecodeParam(part.slice(0, eqIdx));
    const val = safeDecodeParam(part.slice(eqIdx + 1));

    if (key === "filter") {
      result.filter = normalizeSpanFilter(val.trim().toLowerCase());
    } else if (key === "q") {
      result.q = normalizeHashQuery(val);
    } else if (key === "span") {
      const cleaned = sanitizeUnicodeString(val, MAX_SPAN_ID_LEN).trim();
      result.span = cleaned.length > 0 ? cleaned : null;
    }
  }

  return result;
}

/**
 * Serialize non-default timeline filter state to a client-only URL hash fragment.
 * Returns "" when all fields are at default values.
 */
export function serializeHashFilterState(state: HashFilterState): string {
  const parts: string[] = [];
  if (state.filter !== "all" && VALID_SPAN_FILTERS.has(state.filter)) {
    parts.push(`filter=${encodeURIComponent(state.filter)}`);
  }
  const cleanedQuery = normalizeHashQuery(state.q);
  if (cleanedQuery.trim().length > 0) {
    parts.push(`q=${encodeURIComponent(cleanedQuery)}`);
  }
  const cleanedSpan = state.span
    ? sanitizeUnicodeString(state.span, MAX_SPAN_ID_LEN).trim()
    : "";
  if (cleanedSpan.length > 0) {
    parts.push(`span=${encodeURIComponent(cleanedSpan)}`);
  }
  return parts.length > 0 ? `#${parts.join("&")}` : "";
}

export interface ShortcutKeyInput {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  isTyping: boolean;
  targetId?: string;
  inTablist?: boolean;
  loaderOpen: boolean;
  shortcutsOpen: boolean;
  activeTab: "timeline" | "diff" | "findings" | "export";
  hasSpanQuery: boolean;
}

export type PlaygroundShortcutAction =
  | { type: "noop" }
  | { type: "clear-search" }
  | { type: "close-shortcuts" }
  | { type: "close-loader" }
  | { type: "toggle-shortcuts" }
  | { type: "focus-search" }
  | { type: "switch-tab"; tab: "timeline" | "diff" | "findings" | "export" }
  | { type: "cycle-tab"; step: -1 | 1 }
  | { type: "select-span"; target: "first" | "last" | "prev" | "next" }
  | { type: "copy-selected-span" };

const TAB_ORDER: readonly ("timeline" | "diff" | "findings" | "export")[] = [
  "timeline",
  "diff",
  "findings",
  "export",
];

export function resolvePlaygroundShortcut(input: ShortcutKeyInput): PlaygroundShortcutAction {
  if (input.ctrlKey || input.metaKey || input.altKey) {
    return { type: "noop" };
  }

  if (input.key === "Escape") {
    if (input.shortcutsOpen) {
      return { type: "close-shortcuts" };
    }
    if (input.targetId === "span-search-input") {
      return { type: "clear-search" };
    }
    if (input.loaderOpen) {
      return { type: "close-loader" };
    }
    if (!input.isTyping && input.hasSpanQuery) {
      return { type: "clear-search" };
    }
    return { type: "noop" };
  }

  if (input.isTyping || input.loaderOpen) {
    return { type: "noop" };
  }

  if (input.key === "?") {
    return { type: "toggle-shortcuts" };
  }

  if (input.shortcutsOpen) {
    return { type: "noop" };
  }

  if (input.key === "/") {
    return { type: "focus-search" };
  }

  if (input.key === "1" || input.key === "2" || input.key === "3" || input.key === "4") {
    const tab = TAB_ORDER[Number(input.key) - 1];
    return tab ? { type: "switch-tab", tab } : { type: "noop" };
  }

  if (
    input.inTablist &&
    (input.key === "ArrowLeft" || input.key === "ArrowRight" || input.key === "[" || input.key === "]")
  ) {
    return {
      type: "cycle-tab",
      step: input.key === "ArrowRight" || input.key === "]" ? 1 : -1,
    };
  }

  if (input.activeTab === "timeline") {
    if (input.key === "Home") {
      return { type: "select-span", target: "first" };
    }
    if (input.key === "End") {
      return { type: "select-span", target: "last" };
    }
    if (input.key === "ArrowDown" || input.key === "j") {
      return { type: "select-span", target: "next" };
    }
    if (input.key === "ArrowUp" || input.key === "k") {
      return { type: "select-span", target: "prev" };
    }
    if (input.key === "c") {
      return { type: "copy-selected-span" };
    }
  }

  return { type: "noop" };
}
