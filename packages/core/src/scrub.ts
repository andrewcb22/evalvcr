// packages/core/src/scrub.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic 7-step ASCII scrubber

import { computeFingerprintFromScrubbed } from "./schemas.js";
import type { CassetteV1 } from "./types.js";

export const REDACTED_SECRET = "[REDACTED:SECRET]";
export const REDACTED_PII = "[REDACTED:PII]";

export const SENSITIVE_HEADER_NAMES: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "apikey",
  "anthropic-api-key",
  "x-anthropic-api-key",
  "openai-api-key",
  "x-openai-api-key",
  "x-goog-api-key",
  "x-gemini-api-key",
  "google-api-key",
  "gemini-api-key",
  "cookie",
  "set-cookie",
  "x-auth-token",
  "x-access-token",
  "x-secret-key",
  "x-api-secret",
  "x-session-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-amz-security-token",
  "ocp-apim-subscription-key",
  "private-token",
  "x-gitlab-token",
  "x-github-token",
]);

const SENSITIVE_KEY_NAMES: ReadonlySet<string> = new Set([
  "apikey",
  "password",
  "passwd",
  "passphrase",
  "secret",
  "clientsecret",
  "appsecret",
  "webhooksecret",
  "signingsecret",
  "jwtsecret",
  "secretkey",
  "secretaccesskey",
  "awssecretaccesskey",
  "privatekey",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "sessiontoken",
  "awssessiontoken",
  "bearertoken",
  "apitoken",
  "csrftoken",
  "oauthtoken",
  "connectionstring",
  "databaseurl",
  "dburl",
]);

const DB_SCHEMES: ReadonlySet<string> = new Set([
  "postgres",
  "postgresql",
  "mysql",
  "mariadb",
  "mongodb",
  "mongodb+srv",
  "redis",
  "rediss",
  "amqp",
  "amqps",
  "mssql",
  "clickhouse",
]);

const URL_CRED_SCHEMES: ReadonlySet<string> = new Set([
  ...DB_SCHEMES,
  "http",
  "https",
  "ftp",
  "ftps",
  "sftp",
  "ws",
  "wss",
  "smtps",
  "ldaps",
  "ssh",
]);

type NormalizeSensitiveKey<S extends string> = S extends `${infer A}_${infer B}`
  ? NormalizeSensitiveKey<`${A}${B}`>
  : S extends `${infer A}-${infer B}`
    ? NormalizeSensitiveKey<`${A}${B}`>
    : Lowercase<S>;

type SensitiveHeaderName =
  | "authorization"
  | "proxy-authorization"
  | "x-api-key"
  | "api-key"
  | "apikey"
  | "anthropic-api-key"
  | "x-anthropic-api-key"
  | "openai-api-key"
  | "x-openai-api-key"
  | "x-goog-api-key"
  | "x-gemini-api-key"
  | "google-api-key"
  | "gemini-api-key"
  | "cookie"
  | "set-cookie"
  | "x-auth-token"
  | "x-access-token"
  | "x-secret-key"
  | "x-api-secret"
  | "x-session-token"
  | "x-csrf-token"
  | "x-xsrf-token"
  | "x-amz-security-token"
  | "ocp-apim-subscription-key"
  | "private-token"
  | "x-gitlab-token"
  | "x-github-token";

type SensitiveNormalizedKey =
  | "apikey"
  | "password"
  | "passwd"
  | "passphrase"
  | "secret"
  | "clientsecret"
  | "appsecret"
  | "webhooksecret"
  | "signingsecret"
  | "jwtsecret"
  | "secretkey"
  | "secretaccesskey"
  | "awssecretaccesskey"
  | "privatekey"
  | "accesstoken"
  | "refreshtoken"
  | "idtoken"
  | "authtoken"
  | "sessiontoken"
  | "awssessiontoken"
  | "bearertoken"
  | "apitoken"
  | "csrftoken"
  | "oauthtoken"
  | "connectionstring"
  | "databaseurl"
  | "dburl";

export type RedactedSensitiveValue<T> =
  0 extends 1 & T
    ? unknown
    : T extends string | number | bigint | URL | ReadonlyMap<unknown, unknown>
      ? string
      : T extends ReadonlyArray<unknown> | ReadonlySet<unknown>
        ? string[]
        : T extends object
          ? { [K in keyof T]: RedactedSensitiveValue<T[K]> } | string
          : T;

export type ScrubbedValue<T> =
  0 extends 1 & T
    ? unknown
    : T extends string | number | boolean | null | undefined | symbol | bigint
      ? T
      : T extends URL
        ? string
        : T extends Date | ArrayBufferView
          ? T
          : T extends Error
            ? { name: string; message: string }
            : T extends ReadonlySet<infer U>
              ? Array<ScrubbedValue<U>>
              : T extends ReadonlyMap<unknown, infer V>
                ? Record<string, ScrubbedValue<V> | RedactedSensitiveValue<V>>
                : T extends Headers
                  ? Record<string, string>
                  : T extends ReadonlyArray<infer U>
                    ? Array<ScrubbedValue<U>>
                    : T extends object
                      ? {
                          [K in keyof T]: K extends string
                            ? string extends K
                              ? ScrubbedValue<T[K]>
                              : Lowercase<K> extends SensitiveHeaderName
                                ? RedactedSensitiveValue<T[K]>
                                : NormalizeSensitiveKey<K> extends SensitiveNormalizedKey
                                  ? RedactedSensitiveValue<T[K]>
                                  : ScrubbedValue<T[K]>
                            : ScrubbedValue<T[K]>;
                        }
                      : unknown;

export interface ScrubDetailedResult<T> {
  value: T;
  redactedCount: number;
  rulesApplied: string[];
  scrubbedFields: string[];
}

export interface ScrubTextDetailedResult {
  text: string;
  redactedCount: number;
  rulesApplied: string[];
}

const PEM_BEGIN_PREFIX = "-----BEGIN ";
const PEM_END_PREFIX = "-----END ";
const PEM_SUFFIXES = ["PRIVATE KEY BLOCK-----", "PRIVATE KEY-----"] as const;
const MAX_PEM_LABEL_LENGTH = 48;
const MAX_WALK_DEPTH = 64;

function isPemLabelSegment(segment: string): boolean {
  if (segment.length > MAX_PEM_LABEL_LENGTH) return false;
  for (let i = 0; i < segment.length; i += 1) {
    const code = segment.charCodeAt(i);
    const ok =
      code === 32 ||
      code === 45 ||
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90);
    if (!ok) return false;
  }
  return true;
}

interface PemMarker {
  start: number;
  end: number;
  label: string;
}

function findPemMarker(
  input: string,
  prefix: string,
  fromIndex: number
): PemMarker | null {
  let pos = fromIndex;
  while (pos < input.length) {
    const start = input.indexOf(prefix, pos);
    if (start === -1) return null;
    const labelStart = start + prefix.length;
    const windowStr = input.slice(
      labelStart,
      Math.min(input.length, labelStart + MAX_PEM_LABEL_LENGTH + 24)
    );
    for (const suffix of PEM_SUFFIXES) {
      const idx = windowStr.indexOf(suffix);
      if (idx !== -1 && isPemLabelSegment(windowStr.slice(0, idx))) {
        return {
          start,
          end: labelStart + idx + suffix.length,
          label: `${windowStr.slice(0, idx)}${suffix}`,
        };
      }
    }
    pos = labelStart;
  }
  return null;
}

function isPemBodyLine(line: string): boolean {
  const trimmed = line.trim();
  if (trimmed.length === 0) return false;
  if (/^(?:Proc-Type|DEK-Info|Version|Comment):/i.test(trimmed)) return true;
  return /^[A-Za-z0-9+/=]{16,}$/.test(trimmed);
}

function findUnclosedPemEnd(input: string, afterBegin: number): number {
  let pos = afterBegin;
  if (input[pos] === "\r") pos += 1;
  if (input[pos] !== "\n") return -1;
  pos += 1;
  let bodyEnd = -1;
  while (pos < input.length) {
    const nl = input.indexOf("\n", pos);
    const lineEnd = nl === -1 ? input.length : nl;
    const line = input.slice(pos, lineEnd);
    if (line.trim().length === 0 && bodyEnd !== -1) {
      pos = lineEnd + 1;
      continue;
    }
    if (!isPemBodyLine(line)) break;
    bodyEnd = lineEnd;
    pos = lineEnd + 1;
  }
  return bodyEnd;
}

function redactPemPrivateKeys(input: string): { text: string; count: number } {
  if (!input.includes(PEM_BEGIN_PREFIX)) return { text: input, count: 0 };
  let out = "";
  let cursor = 0;
  let count = 0;
  let cachedEnd: PemMarker | null | undefined;
  while (cursor < input.length) {
    const begin = findPemMarker(input, PEM_BEGIN_PREFIX, cursor);
    if (!begin) break;
    const nextBegin = findPemMarker(input, PEM_BEGIN_PREFIX, begin.end);
    if (cachedEnd === undefined || (cachedEnd !== null && cachedEnd.start < begin.end)) {
      cachedEnd = findPemMarker(input, PEM_END_PREFIX, begin.end);
    }
    const end = cachedEnd;
    if (end && end.label === begin.label && (!nextBegin || end.start < nextBegin.start)) {
      out += input.slice(cursor, begin.start) + REDACTED_SECRET;
      cursor = end.end;
      count += 1;
      continue;
    }
    const unclosedEnd = findUnclosedPemEnd(input, begin.end);
    if (unclosedEnd !== -1 && (!nextBegin || unclosedEnd <= nextBegin.start)) {
      out += input.slice(cursor, begin.start) + REDACTED_SECRET;
      cursor = unclosedEnd;
      count += 1;
      continue;
    }
    out += input.slice(cursor, begin.end);
    cursor = begin.end;
  }
  return count === 0 ? { text: input, count: 0 } : { text: out + input.slice(cursor), count };
}

function isAsciiSchemeChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 43 ||
    code === 45 ||
    code === 46
  );
}

function isUrlBoundary(code: number): boolean {
  return (
    code <= 32 ||
    code === 47 ||
    code === 63 ||
    code === 35 ||
    code === 34 ||
    code === 39 ||
    code === 60 ||
    code === 62
  );
}

function redactUrlCredentials(
  input: string
): { text: string; dbCount: number; urlCount: number } {
  if (!input.includes("://") || !input.includes("@")) {
    return { text: input, dbCount: 0, urlCount: 0 };
  }
  let out = "";
  let cursor = 0;
  let searchFrom = 0;
  let dbCount = 0;
  let urlCount = 0;
  while (searchFrom < input.length) {
    const sep = input.indexOf("://", searchFrom);
    if (sep === -1) break;
    searchFrom = sep + 3;
    let sStart = sep;
    while (sStart > 0 && sep - sStart < 16 && isAsciiSchemeChar(input.charCodeAt(sStart - 1))) {
      sStart -= 1;
    }
    if (sStart > 0 && isAsciiSchemeChar(input.charCodeAt(sStart - 1))) continue;
    const scheme = input.slice(sStart, sep).toLowerCase();
    if (!URL_CRED_SCHEMES.has(scheme)) continue;

    let authEnd = sep + 3;
    while (authEnd < input.length && !isUrlBoundary(input.charCodeAt(authEnd))) {
      authEnd += 1;
    }
    const auth = input.slice(sep + 3, authEnd);
    const atIdx = auth.lastIndexOf("@");
    if (atIdx === -1) continue;
    const userInfo = auth.slice(0, atIdx);
    let colonIdx = -1;
    for (let i = 0; i < userInfo.length; i += 1) {
      const marker = [REDACTED_SECRET, REDACTED_PII].find((value) => userInfo.startsWith(value, i));
      if (marker) i += marker.length - 1;
      else if (userInfo[i] === ":") { colonIdx = i; break; }
    }
    if (colonIdx === -1 || colonIdx === userInfo.length - 1) continue;
    const passStart = sep + 3 + colonIdx + 1;
    const passEnd = sep + 3 + atIdx;
    if ([REDACTED_SECRET, REDACTED_PII].includes(input.slice(passStart, passEnd))) continue;

    out += input.slice(cursor, passStart) + REDACTED_SECRET;
    cursor = passEnd;
    searchFrom = authEnd;
    if (DB_SCHEMES.has(scheme)) dbCount += 1;
    else urlCount += 1;
  }
  if (dbCount === 0 && urlCount === 0) return { text: input, dbCount: 0, urlCount: 0 };
  return { text: out + input.slice(cursor), dbCount, urlCount };
}

const URL_QUERY_SECRET_RE =
  /((?:^|[?&#\n])(?:(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|auth|sig|signature|x-amz-security-token|aws[_-]?session[_-]?token)|(?:key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|x-amz-signature))(?:=|%3[Dd]))([^&# \t\r\n"'<>]+)/gi;

function trimQuerySecretValue(value: string, followedByQuote: boolean): string {
  let end = value.length;
  if (end > 0 && followedByQuote && value.charCodeAt(end - 1) === 92) {
    end -= 1;
  }
  let open = 0;
  let close = 0;
  for (let i = 0; i < end; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 40) open += 1;
    else if (code === 41) close += 1;
  }
  while (end > 0 && value.charCodeAt(end - 1) === 41 && open < close) {
    end -= 1;
    close -= 1;
  }
  return value.slice(0, end);
}

const TOKEN_PATTERNS: ReadonlyArray<RegExp> = [
  /\bBearer[ \t]{1,8}[A-Za-z0-9._~+/=:-]{16,}/gi,
  /\bBasic[ \t]{1,8}[A-Za-z0-9+/]{12,}={0,2}/gi,
  /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|admin-|live_|test_)?[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}/g,
  /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}/g,
  /(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{16,}/g,
  /(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])sbp_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])npg_[A-Za-z0-9]{16,}/g,
  /(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{22,}/g,
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9_])(?:FwoGZXIvYXdz|IQoJb3JpZ2luX2Vj)[A-Za-z0-9+/=]{40,}/g,
  /(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35,}/g,
  /(?<![A-Za-z0-9_])ya29\.[0-9A-Za-z._-]{16,}/g,
  /(?<![A-Za-z0-9_])xox[baprs]-[0-9A-Za-z-]{10,}/g,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}={0,2}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_])(?:hf|gsk|npm)_[A-Za-z0-9]{20,}/g,
  /(?<![A-Za-z0-9_])(?:pplx|xai|pypi)-[A-Za-z0-9_-]{20,}/g,
];

const US_SSN_RE = /(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])/g;

const CARD_CANDIDATE_RE =
  /(?<![0-9])(?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{3}|[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}[ -][0-9]{4}|[0-9]{4}[ -][0-9]{6}[ -][0-9]{5}|[0-9]{13,19})(?![0-9])/g;

export function passesLuhn(digits: string): boolean {
  if (!/^[0-9]{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function isKnownCardIin(digits: string): boolean {
  const len = digits.length;
  const p2 = Number(digits.slice(0, 2));
  const p3 = Number(digits.slice(0, 3));
  const p4 = Number(digits.slice(0, 4));
  if (digits[0] === "4" && (len === 13 || len === 16 || len === 19)) return true;
  if (len === 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))) return true;
  if (len === 15 && (p2 === 34 || p2 === 37)) return true;
  if (len >= 16 && len <= 19 && (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649))) return true;
  if (len >= 16 && len <= 19 && p4 >= 3528 && p4 <= 3589) return true;
  if (len >= 14 && len <= 19 && ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38)) return true;
  return len >= 16 && len <= 19 && p2 === 62;
}

function isAsciiAlphaNum(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122)
  );
}

function isEmailLocalChar(code: number): boolean {
  return (
    isAsciiAlphaNum(code) ||
    code === 46 ||
    code === 95 ||
    code === 37 ||
    code === 43 ||
    code === 45
  );
}

function isEmailDomainChar(code: number): boolean {
  return isAsciiAlphaNum(code) || code === 45 || code === 46;
}

function isValidEmailDomain(domain: string): boolean {
  if (domain.length < 4 || domain.length > 253) return false;
  const labels = domain.split(".");
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1]!;
  if (tld.length < 2 || tld.length > 24 || !/^[A-Za-z]+$/.test(tld)) return false;
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false;
    if (label.startsWith("-") || label.endsWith("-")) return false;
  }
  return true;
}

function redactEmails(input: string): { text: string; count: number } {
  if (!input.includes("@")) return { text: input, count: 0 };
  let out = "";
  let cursor = 0;
  let searchFrom = 0;
  let count = 0;
  while (searchFrom < input.length) {
    const at = input.indexOf("@", searchFrom);
    if (at === -1) break;
    searchFrom = at + 1;

    let localStart = at;
    while (localStart > cursor && at - localStart < 64 && isEmailLocalChar(input.charCodeAt(localStart - 1))) {
      localStart -= 1;
    }
    if (localStart === at) continue;
    if (localStart > cursor && isEmailLocalChar(input.charCodeAt(localStart - 1))) continue;
    const local = input.slice(localStart, at);
    if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) continue;

    let domEnd = at + 1;
    while (domEnd < input.length && domEnd - (at + 1) < 253 && isEmailDomainChar(input.charCodeAt(domEnd))) {
      domEnd += 1;
    }
    while (domEnd > at + 1 && input.charCodeAt(domEnd - 1) === 46) {
      domEnd -= 1;
    }
    if (domEnd < input.length && isAsciiAlphaNum(input.charCodeAt(domEnd))) continue;
    const domain = input.slice(at + 1, domEnd);
    if (!isValidEmailDomain(domain)) continue;
    if (local === "git" && input.charCodeAt(domEnd) === 58) continue;
    const tld = domain.slice(domain.lastIndexOf(".") + 1).toLowerCase();
    if (
      (tld === "png" || tld === "jpg" || tld === "jpeg" || tld === "webp" || tld === "svg" || tld === "gif" || tld === "avif" || tld === "ico" || tld === "mp4" || tld === "pdf" || tld === "css" || tld === "js" || tld === "ts" || tld === "json") &&
      (local === "2x" || local === "3x" || domain.startsWith("2x.") || domain.startsWith("3x."))
    ) {
      continue;
    }

    out += input.slice(cursor, localStart) + REDACTED_PII;
    cursor = domEnd;
    searchFrom = domEnd;
    count += 1;
  }
  return count === 0 ? { text: input, count: 0 } : { text: out + input.slice(cursor), count };
}

function redactCardCandidate(match: string): { text: string; matched: boolean } {
  const digits = match.replace(/[ -]/g, "");
  if (isKnownCardIin(digits) && passesLuhn(digits)) {
    return { text: REDACTED_PII, matched: true };
  }
  for (let i = match.length - 1; i >= 0; i -= 1) {
    const ch = match[i];
    if (ch !== " " && ch !== "-") continue;
    const prefix = match.slice(0, i);
    const prefixDigits = prefix.replace(/[ -]/g, "");
    if (prefixDigits.length < 13) break;
    if (isKnownCardIin(prefixDigits) && passesLuhn(prefixDigits)) {
      return { text: `${REDACTED_PII}${match.slice(i)}`, matched: true };
    }
  }
  return { text: match, matched: false };
}

function recordRule(rules: string[], ruleId: string): void {
  if (!rules.includes(ruleId)) {
    rules.push(ruleId);
  }
}

function scrubTextPass(input: string): ScrubTextDetailedResult {
  let current = input;
  let redactedCount = 0;
  const rulesApplied: string[] = [];

  // Step 2: PEM Private Keys (linear O(n) scan)
  const pemResult = redactPemPrivateKeys(current);
  if (pemResult.count > 0) {
    current = pemResult.text;
    redactedCount += pemResult.count;
    recordRule(rulesApplied, "pem-private-key");
  }

  // Step 3: URL & Database Connection Strings (linear O(n) scan, password only)
  const credResult = redactUrlCredentials(current);
  if (credResult.dbCount > 0 || credResult.urlCount > 0) {
    current = credResult.text;
    redactedCount += credResult.dbCount + credResult.urlCount;
    if (credResult.dbCount > 0) recordRule(rulesApplied, "database-url");
    if (credResult.urlCount > 0) recordRule(rulesApplied, "url-credentials");
  }

  // Step 3b: URL query / fragment secret parameters
  if (current.includes("=") || current.toLowerCase().includes("%3d")) {
    current = current.replace(URL_QUERY_SECRET_RE, (full, prefix: string, val: string, offset: number, source: string) => {
      const trimmed = trimQuerySecretValue(val, source.charCodeAt(offset + full.length) === 34);
      const secret = trimmed || (val && val !== REDACTED_SECRET && val !== REDACTED_PII ? val : "");
      if (!secret || secret === REDACTED_SECRET || secret === REDACTED_PII) {
        return full;
      }
      redactedCount += 1;
      recordRule(rulesApplied, "url-query-secret");
      return `${prefix}${REDACTED_SECRET}${val.slice(secret.length)}`;
    });
  }

  // Step 4: Bearer, Basic, JWT & Provider API Tokens
  for (const pattern of TOKEN_PATTERNS) {
    current = current.replace(pattern, () => {
      redactedCount += 1;
      recordRule(rulesApplied, "bearer-and-api-token");
      return REDACTED_SECRET;
    });
  }

  // Step 5: US SSN
  current = current.replace(US_SSN_RE, (match) => {
    const [area, group, serial] = match.split("-");
    const areaNum = Number.parseInt(area ?? "", 10);
    if (
      area === "000" ||
      area === "666" ||
      areaNum >= 900 ||
      group === "00" ||
      serial === "0000"
    ) {
      return match;
    }
    redactedCount += 1;
    recordRule(rulesApplied, "us-ssn");
    return REDACTED_PII;
  });

  // Step 6: Payment Cards (Luhn + IIN validated, with shorter grouped-prefix fallback)
  current = current.replace(CARD_CANDIDATE_RE, (match) => {
    const cardRes = redactCardCandidate(match);
    if (!cardRes.matched) {
      return match;
    }
    redactedCount += 1;
    recordRule(rulesApplied, "payment-card");
    return cardRes.text;
  });

  // Step 7: Email Addresses (linear O(n) scan)
  const emailResult = redactEmails(current);
  if (emailResult.count > 0) {
    current = emailResult.text;
    redactedCount += emailResult.count;
    recordRule(rulesApplied, "email-address");
  }

  return { text: current, redactedCount, rulesApplied };
}

export function scrubTextDetailed(input: string): ScrubTextDetailedResult {
  let text = input;
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  for (let pass = 0; pass < 4; pass += 1) {
    const result = scrubTextPass(text);
    redactedCount += result.redactedCount;
    for (const rule of result.rulesApplied) recordRule(rulesApplied, rule);
    if (result.text === text) break;
    text = result.text;
  }
  return { text, redactedCount, rulesApplied };
}

export function scrubText(input: string): string {
  return scrubTextDetailed(input).text;
}

function setOwnProp(obj: Record<string, unknown>, key: string, value: unknown): void {
  if (key === "__proto__") {
    Object.defineProperty(obj, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  } else {
    obj[key] = value;
  }
}

function normalizeSensitiveKey(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, "");
}

export function isSensitiveFieldKey(key: string): boolean {
  return (
    SENSITIVE_HEADER_NAMES.has(key.toLowerCase()) ||
    SENSITIVE_KEY_NAMES.has(normalizeSensitiveKey(key))
  );
}

function redactSensitiveValue(
  val: unknown,
  ancestors: Set<object>,
  depth: number
): { value: unknown; changed: boolean } {
  if (typeof val === "string") {
    if (val.length === 0) {
      return { value: val, changed: false };
    }
    return { value: REDACTED_SECRET, changed: val !== REDACTED_SECRET };
  }
  if (typeof val === "number" || typeof val === "bigint") {
    return { value: REDACTED_SECRET, changed: true };
  }
  if (val instanceof URL || val instanceof Map) {
    return { value: REDACTED_SECRET, changed: true };
  }
  if (val instanceof Set) {
    const arr = Array.from(val);
    const changed = arr.some((item) => item !== REDACTED_SECRET);
    return { value: arr.map(() => REDACTED_SECRET), changed };
  }
  if (Array.isArray(val)) {
    let changed = false;
    const out = val.map((item) => {
      if (item !== REDACTED_SECRET) changed = true;
      return REDACTED_SECRET;
    });
    return { value: out, changed };
  }
  if (typeof val === "object" && val !== null) {
    if (depth >= MAX_WALK_DEPTH || ancestors.has(val)) {
      return { value: REDACTED_SECRET, changed: true };
    }
    ancestors.add(val);
    try {
      let changed = false;
      const out: Record<string, unknown> = {};
      for (const [k, v] of toScrubbableEntries(val)) {
        const res = redactSensitiveValue(v, ancestors, depth + 1);
        if (res.changed) changed = true;
        setOwnProp(out, k, res.value);
      }
      return { value: out, changed };
    } finally {
      ancestors.delete(val);
    }
  }
  return { value: val, changed: false };
}

export function scrubHeadersDetailed(
  headers: Record<string, string>,
  fieldPrefix?: string
): ScrubDetailedResult<Record<string, string>>;
export function scrubHeadersDetailed(
  headers: Record<string, string> | undefined,
  fieldPrefix?: string
): ScrubDetailedResult<Record<string, string> | undefined>;
export function scrubHeadersDetailed(
  headers: Record<string, string | string[]> | undefined,
  fieldPrefix?: string
): ScrubDetailedResult<Record<string, string | string[]> | undefined>;
export function scrubHeadersDetailed(
  headers: Record<string, string | string[]> | undefined,
  fieldPrefix = "headers"
): ScrubDetailedResult<Record<string, string | string[]> | undefined> {
  if (!headers) {
    return { value: headers, redactedCount: 0, rulesApplied: [], scrubbedFields: [] };
  }

  const out: Record<string, string | string[]> = {};
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  const scrubbedFields: string[] = [];

  for (const [key, val] of Object.entries(headers)) {
    const fieldPath = `${fieldPrefix}.${key}`;
    if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
      if (Array.isArray(val)) {
        const changed = val.some((item) => item !== REDACTED_SECRET);
        if (changed) {
          redactedCount += 1;
          recordRule(rulesApplied, "sensitive-header");
          scrubbedFields.push(fieldPath);
        }
        setOwnProp(out, key, val.map(() => REDACTED_SECRET));
      } else {
        if (val !== "" && val !== REDACTED_SECRET) {
          redactedCount += 1;
          recordRule(rulesApplied, "sensitive-header");
          scrubbedFields.push(fieldPath);
        }
        setOwnProp(out, key, REDACTED_SECRET);
      }
      continue;
    }
    if (Array.isArray(val)) {
      const scrubbedArr = val.map((item) => {
        if (typeof item !== "string") return item;
        const res = scrubTextDetailed(item);
        if (res.redactedCount > 0) {
          redactedCount += res.redactedCount;
          for (const r of res.rulesApplied) recordRule(rulesApplied, r);
          if (!scrubbedFields.includes(fieldPath)) scrubbedFields.push(fieldPath);
        }
        return res.text;
      });
      setOwnProp(out, key, scrubbedArr);
    } else if (typeof val === "string") {
      const res = scrubTextDetailed(val);
      setOwnProp(out, key, res.text);
      if (res.redactedCount > 0) {
        redactedCount += res.redactedCount;
        for (const r of res.rulesApplied) recordRule(rulesApplied, r);
        scrubbedFields.push(fieldPath);
      }
    } else {
      setOwnProp(out, key, val);
    }
  }

  return { value: out, redactedCount, rulesApplied, scrubbedFields };
}

export function scrubHeaders(headers: Record<string, string>): Record<string, string>;
export function scrubHeaders(
  headers: Record<string, string> | undefined
): Record<string, string> | undefined;
export function scrubHeaders(
  headers: Record<string, string | string[]> | undefined
): Record<string, string | string[]> | undefined {
  return scrubHeadersDetailed(headers).value;
}

function toScrubbableEntries(node: object): Array<[string, unknown]> {
  if (typeof Headers !== "undefined" && node instanceof Headers) {
    const pairs: Array<[string, unknown]> = [];
    node.forEach((v, k) => pairs.push([k, v]));
    return pairs;
  }
  if (node instanceof Map) {
    const pairs: Array<[string, unknown]> = [];
    for (const [k, v] of node.entries()) pairs.push([String(k), v]);
    return pairs;
  }
  const maybeToJson = (node as { toJSON?: unknown }).toJSON;
  if (typeof maybeToJson === "function") {
    const jsonVal = maybeToJson.call(node);
    if (jsonVal && typeof jsonVal === "object" && !Array.isArray(jsonVal)) {
      return Object.entries(jsonVal as Record<string, unknown>);
    }
  }
  return Object.entries(node as Record<string, unknown>);
}

function isHeaderTupleArray(val: unknown): val is Array<[string, unknown]> {
  return (
    Array.isArray(val) &&
    val.length > 0 &&
    val.every((entry) => Array.isArray(entry) && entry.length === 2 && typeof entry[0] === "string")
  );
}

export function scrubValueDetailed<T>(
  value: T,
  fieldPrefix = ""
): ScrubDetailedResult<ScrubbedValue<T>> {
  let redactedCount = 0;
  const rulesApplied: string[] = [];
  const scrubbedFields: string[] = [];
  const ancestors = new Set<object>();

  const mergeMeta = (count: number, rules: string[], fields: string[]): void => {
    redactedCount += count;
    for (const r of rules) recordRule(rulesApplied, r);
    for (const f of fields) {
      if (!scrubbedFields.includes(f)) scrubbedFields.push(f);
    }
  };

  const scrubSpecialObject = (
    node: object,
    path: string,
    depth: number
  ): { handled: boolean; value: unknown } => {
    if (node instanceof URL) {
      const res = scrubTextDetailed(node.toString());
      if (res.redactedCount > 0) mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
      return { handled: true, value: res.text };
    }
    if (node instanceof Date) return { handled: true, value: node };
    if (ArrayBuffer.isView(node)) {
      const view = node as ArrayBufferView;
      const bytes = Buffer.from(view.buffer, view.byteOffset, view.byteLength);
      const asText = bytes.toString("utf8");
      const roundTrip = Buffer.from(asText, "utf8");
      if (
        roundTrip.length === bytes.length &&
        roundTrip.equals(bytes)
      ) {
        const res = scrubTextDetailed(asText);
        if (res.redactedCount > 0) {
          mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
          return { handled: true, value: Buffer.from(res.text, "utf8") };
        }
      }
      return { handled: true, value: node };
    }
    if (node instanceof Error) {
      const res = scrubTextDetailed(node.message);
      if (res.redactedCount > 0) mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
      return { handled: true, value: { name: node.name, message: res.text } };
    }
    if (node instanceof Set) {
      return {
        handled: true,
        value: Array.from(node).map((item, idx) =>
          walk(item, path ? `${path}[${idx}]` : `[${idx}]`, depth + 1)
        ),
      };
    }
    return { handled: false, value: node };
  };

  const scrubHeaderEntries = (
    entries: Array<[string, unknown]>,
    path: string,
    depth: number
  ): Array<[string, unknown]> =>
    entries.map(([k, v]) => {
      const entryPath = `${path}.${k}`;
      if (SENSITIVE_HEADER_NAMES.has(k.toLowerCase())) {
        const red = redactSensitiveValue(v, ancestors, depth + 1);
        if (red.changed) mergeMeta(1, ["sensitive-header"], [entryPath]);
        return [k, red.value];
      }
      return [k, walk(v, entryPath, depth + 1)];
    });

  const walk = (node: unknown, path: string, depth: number): unknown => {
    if (typeof node === "string") {
      const res = scrubTextDetailed(node);
      if (res.redactedCount > 0) mergeMeta(res.redactedCount, res.rulesApplied, [path || "<root>"]);
      return res.text;
    }
    if (node === null || typeof node !== "object") return node;
    if (depth >= MAX_WALK_DEPTH) return "[MAX_DEPTH]";
    if (ancestors.has(node)) return "[CIRCULAR]";

    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        return node.map((item, idx) =>
          walk(item, path ? `${path}[${idx}]` : `[${idx}]`, depth + 1)
        );
      }

      const special = scrubSpecialObject(node, path, depth);
      if (special.handled) return special.value;

      const out: Record<string, unknown> = {};
      for (const [key, val] of toScrubbableEntries(node)) {
        const nextPath = path ? `${path}.${key}` : key;
        const lowerKey = key.toLowerCase();

        if (SENSITIVE_HEADER_NAMES.has(lowerKey)) {
          const red = redactSensitiveValue(val, ancestors, depth + 1);
          if (red.changed) mergeMeta(1, ["sensitive-header"], [nextPath]);
          setOwnProp(out, key, red.value);
          continue;
        }
        if (SENSITIVE_KEY_NAMES.has(normalizeSensitiveKey(key))) {
          const red = redactSensitiveValue(val, ancestors, depth + 1);
          if (red.changed) mergeMeta(1, ["sensitive-key"], [nextPath]);
          setOwnProp(out, key, red.value);
          continue;
        }
        if (lowerKey === "headers" && isHeaderTupleArray(val)) {
          setOwnProp(out, key, scrubHeaderEntries(val, nextPath, depth));
          continue;
        }
        setOwnProp(out, key, walk(val, nextPath, depth + 1));
      }
      return out;
    } finally {
      ancestors.delete(node);
    }
  };

  const scrubbed = walk(value, fieldPrefix, 0) as ScrubbedValue<T>;
  return { value: scrubbed, redactedCount, rulesApplied, scrubbedFields };
}

export function scrubValue<T>(value: T): ScrubbedValue<T> {
  return scrubValueDetailed(value).value;
}

export function scrubCassette(cassette: CassetteV1): CassetteV1 {
  let totalRedacted = 0;
  const allRules: string[] = [];

  const nameRes = scrubTextDetailed(cassette.name);
  totalRedacted += nameRes.redactedCount;
  for (const r of nameRes.rulesApplied) recordRule(allRules, r);

  const metaRes =
    cassette.metadata !== undefined
      ? scrubValueDetailed(cassette.metadata, "metadata")
      : undefined;
  if (metaRes) {
    totalRedacted += metaRes.redactedCount;
    for (const r of metaRes.rulesApplied) recordRule(allRules, r);
  }

  const interactions = cassette.interactions.map((interaction) => {
    const reqRes = scrubValueDetailed(interaction.request, "request");
    const respRes = scrubValueDetailed(interaction.response, "response");
    totalRedacted += reqRes.redactedCount + respRes.redactedCount;
    for (const r of [...reqRes.rulesApplied, ...respRes.rulesApplied]) {
      recordRule(allRules, r);
    }
    const existingFields = interaction.scrubbedFields ?? [];
    const mergedFields = Array.from(
      new Set([...existingFields, ...reqRes.scrubbedFields, ...respRes.scrubbedFields])
    );
    const fingerprint = computeFingerprintFromScrubbed(
      interaction.kind,
      interaction.provider,
      reqRes.value
    );

    return {
      ...interaction,
      fingerprint,
      request: reqRes.value,
      response: respRes.value,
      ...(mergedFields.length > 0 ? { scrubbedFields: mergedFields } : {}),
    };
  });

  const existingRules = cassette.scrubbing?.rulesApplied ?? [];
  for (const r of existingRules) recordRule(allRules, r);

  return {
    ...cassette,
    name: nameRes.text,
    ...(metaRes ? { metadata: metaRes.value } : {}),
    scrubbing: {
      enabled: true,
      redactedCount: (cassette.scrubbing?.redactedCount ?? 0) + totalRedacted,
      rulesApplied: allRules,
    },
    interactions,
  };
}
