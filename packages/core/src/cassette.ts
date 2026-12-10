// packages/core/src/cassette.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic VCR cassette engine

import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  buildFingerprintEnvelope,
  buildFingerprintEnvelopeFromScrubbed,
  canonicalJson,
  computeFingerprint,
  computeFingerprintFromScrubbed,
  validateCassetteV1,
} from "./schemas.js";
import { scrubValue, scrubValueDetailed } from "./scrub.js";
import type {
  CassetteInteractionV1,
  CassetteV1,
  DriftDiffItem,
  InteractionKind,
  VCRController,
  VCRInteractionInput,
  VCRMode,
} from "./types.js";
import { EVALVCR_VERSION } from "./version.js";

export interface VCREngineOptions {
  name: string;
  cassettePath?: string;
  cassetteDir?: string;
  mode?: VCRMode;
  scrub?: boolean;
  saveOnError?: boolean;
  allowFallbackMatch?: boolean;
  sdkVersion?: string;
  metadata?: Record<string, unknown>;
}

export class CassetteMissError extends Error {
  readonly cassetteName: string;
  readonly kind: InteractionKind;
  readonly provider: string;
  readonly target: string;
  readonly fingerprint: string;
  readonly diffs?: DriftDiffItem[];

  constructor(params: {
    cassetteName: string;
    kind: InteractionKind;
    provider: string;
    target: string;
    fingerprint: string;
    diffs?: DriftDiffItem[];
    message?: string;
  }) {
    const diffSummary = (params.diffs ?? [])
      .slice(0, 3)
      .map(
        (d) =>
          `${d.path}: expected=${JSON.stringify(d.expected)} actual=${JSON.stringify(d.actual)}`
      )
      .join("; ");
    super(
      params.message ??
        `Cassette miss in "${params.cassetteName}" for ${params.kind} (${params.provider}) target "${params.target}" [fingerprint=${params.fingerprint}]${diffSummary ? `: ${diffSummary}` : ""}`
    );
    this.name = "CassetteMissError";
    this.cassetteName = params.cassetteName;
    this.kind = params.kind;
    this.provider = params.provider;
    this.target = params.target;
    this.fingerprint = params.fingerprint;
    if (params.diffs !== undefined) {
      this.diffs = params.diffs;
    }
  }
}

export class CassetteDriftError extends Error {
  readonly cassetteName: string;
  readonly seq: number;
  readonly diffs: DriftDiffItem[];

  constructor(params: {
    cassetteName: string;
    seq: number;
    diffs: DriftDiffItem[];
    message?: string;
  }) {
    const summary = params.diffs
      .slice(0, 5)
      .map(
        (d) =>
          `${d.path}: expected=${JSON.stringify(d.expected)} actual=${JSON.stringify(d.actual)}`
      )
      .join("; ");
    super(
      params.message ??
        `Cassette strict drift in "${params.cassetteName}" at seq=${params.seq}: ${summary}`
    );
    this.name = "CassetteDriftError";
    this.cassetteName = params.cassetteName;
    this.seq = params.seq;
    this.diffs = params.diffs;
  }
}

function trimDashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === "-") start += 1;
  while (end > start && value[end - 1] === "-") end -= 1;
  return value.slice(start, end);
}

export function sanitizeCassetteName(name: string): string {
  const cleaned = trimDashes(
    name
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
  );
  return cleaned || "default";
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sanitizeDiffValue(value: unknown, ancestors: Map<object, number>): unknown {
  if (typeof value !== "object" || value === null) return value;
  if (ancestors.has(value)) return "[CIRCULAR]";
  if (value instanceof Date) return value;
  ancestors.set(value, ancestors.size);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => sanitizeDiffValue(item, ancestors));
    }
    if (isPlainObject(value)) {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(value)) {
        Object.defineProperty(out, key, {
          value: sanitizeDiffValue(value[key], ancestors),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    }
    return value;
  } finally {
    ancestors.delete(value);
  }
}

export function diffValues(
  expected: unknown,
  actual: unknown,
  path = ""
): DriftDiffItem[] {
  return compareDiffValues(expected, actual, path, new Map(), new Map(), 0);
}

function compareDiffValues(
  expected: unknown,
  actual: unknown,
  path: string,
  expectedAncestors: Map<object, number>,
  actualAncestors: Map<object, number>,
  depth: number
): DriftDiffItem[] {
  const expDepth = typeof expected === "object" && expected !== null ? expectedAncestors.get(expected) : undefined;
  const actDepth = typeof actual === "object" && actual !== null ? actualAncestors.get(actual) : undefined;
  if (expDepth !== undefined || actDepth !== undefined) {
    if (expDepth !== undefined && actDepth !== undefined && expDepth === actDepth) {
      return [];
    }
    const safeExp = expDepth !== undefined ? "[CIRCULAR]" : sanitizeDiffValue(expected, expectedAncestors);
    const safeAct = actDepth !== undefined ? "[CIRCULAR]" : sanitizeDiffValue(actual, actualAncestors);
    return [{ path: path || "<root>", expected: safeExp, actual: safeAct }];
  }

  if (Array.isArray(expected) && Array.isArray(actual)) {
    expectedAncestors.set(expected, depth);
    actualAncestors.set(actual, depth);
    try {
      const diffs: DriftDiffItem[] = [];
      const maxLen = Math.max(expected.length, actual.length);
      if (expected.length !== actual.length) {
        diffs.push({
          path: `${path}.length`,
          expected: expected.length,
          actual: actual.length,
        });
      }
      for (let i = 0; i < maxLen; i += 1) {
        if (i >= expected.length) {
          diffs.push({
            path: `${path}[${i}]`,
            expected: undefined,
            actual: sanitizeDiffValue(actual[i], actualAncestors),
          });
        } else if (i >= actual.length) {
          diffs.push({
            path: `${path}[${i}]`,
            expected: sanitizeDiffValue(expected[i], expectedAncestors),
            actual: undefined,
          });
        } else {
          diffs.push(...compareDiffValues(expected[i], actual[i], `${path}[${i}]`, expectedAncestors, actualAncestors, depth + 1));
        }
      }
      return diffs;
    } finally {
      expectedAncestors.delete(expected);
      actualAncestors.delete(actual);
    }
  }

  if (isPlainObject(expected) && isPlainObject(actual)) {
    expectedAncestors.set(expected, depth);
    actualAncestors.set(actual, depth);
    try {
      const diffs: DriftDiffItem[] = [];
      const keys = Array.from(
        new Set([...Object.keys(expected), ...Object.keys(actual)])
      ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const key of keys) {
        const nextPath = path ? `${path}.${key}` : key;
        const expHas = Object.prototype.hasOwnProperty.call(expected, key) && expected[key] !== undefined && typeof expected[key] !== "function" && typeof expected[key] !== "symbol";
        const actHas = Object.prototype.hasOwnProperty.call(actual, key) && actual[key] !== undefined && typeof actual[key] !== "function" && typeof actual[key] !== "symbol";
        if (!expHas && !actHas) continue;
        if (!expHas) {
          diffs.push({ path: nextPath, expected: undefined, actual: sanitizeDiffValue(actual[key], actualAncestors) });
        } else if (!actHas) {
          diffs.push({ path: nextPath, expected: sanitizeDiffValue(expected[key], expectedAncestors), actual: undefined });
        } else {
          diffs.push(...compareDiffValues(expected[key], actual[key], nextPath, expectedAncestors, actualAncestors, depth + 1));
        }
      }
      return diffs;
    } finally {
      expectedAncestors.delete(expected);
      actualAncestors.delete(actual);
    }
  }

  if (canonicalJson(expected) === canonicalJson(actual)) {
    return [];
  }

  return [{
    path: path || "<root>",
    expected: sanitizeDiffValue(expected, expectedAncestors),
    actual: sanitizeDiffValue(actual, actualAncestors),
  }];
}

export class VCREngine implements VCRController {
  readonly name: string;
  readonly mode: VCRMode;
  readonly cassettePath: string;
  private readonly scrubEnabled: boolean;
  private readonly saveOnError: boolean;
  private readonly allowFallbackMatch: boolean;
  private readonly sdkVersion: string;
  private readonly metadata?: Record<string, unknown>;

  private fileExistedOnLoad = false;
  private hadExistingFileOnDisk = false;
  private loadedCassette: CassetteV1 | null = null;
  private recorded: CassetteInteractionV1[] = [];
  private captured: CassetteInteractionV1[] = [];
  private consumedIndices = new Set<number>();
  private cursor = 0;
  private dirty = false;
  private totalRedactedCount = 0;
  private rulesApplied: string[] = [];

  constructor(options: VCREngineOptions) {
    this.name = options.name;
    this.mode = options.mode ?? "replay";
    this.scrubEnabled = options.scrub ?? true;
    this.saveOnError = options.saveOnError ?? false;
    this.allowFallbackMatch = options.allowFallbackMatch ?? false;
    this.sdkVersion = options.sdkVersion ?? EVALVCR_VERSION;
    this.metadata = options.metadata;

    const cassetteDir = options.cassetteDir ?? ".evalvcr/cassettes";
    this.cassettePath =
      options.cassettePath ??
      join(cassetteDir, `${sanitizeCassetteName(options.name)}.evalvcr.json`);

    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!existsSync(this.cassettePath)) {
      this.fileExistedOnLoad = false;
      this.recorded = [];
      return;
    }

    if (this.mode === "record") {
      // record mode overwrites existing cassette cleanly, but only after a successful run
      this.fileExistedOnLoad = false;
      this.hadExistingFileOnDisk = true;
      this.recorded = [];
      return;
    }

    const rawText = readFileSync(this.cassettePath, "utf8");
    const parsed: unknown = JSON.parse(rawText);
    const validated = validateCassetteV1(parsed);
    if (!validated.valid) {
      throw new Error(
        `Invalid cassette file "${this.cassettePath}": ${validated.errors.join("; ")}`
      );
    }
    this.fileExistedOnLoad = true;
    this.loadedCassette = validated.data;
    this.recorded = validated.data.interactions;
  }

  private isRecordingEffectiveMode(): boolean {
    if (this.mode === "record") {
      return true;
    }
    if (this.mode === "auto" && !this.fileExistedOnLoad) {
      return true;
    }
    return false;
  }

  async interact(input: VCRInteractionInput): Promise<CassetteInteractionV1> {
    const snapshotRequest = <T>(val: T): T => {
      try {
        return JSON.parse(JSON.stringify(val)) as T;
      } catch {
        try {
          return structuredClone(val);
        } catch {
          return val;
        }
      }
    };
    const scrubbedReq = this.scrubEnabled
      ? scrubValueDetailed(input.request, "request")
      : {
          value: snapshotRequest(input.request),
          redactedCount: 0,
          rulesApplied: [] as string[],
          scrubbedFields: [] as string[],
        };
    const fingerprint = this.scrubEnabled
      ? computeFingerprintFromScrubbed(
          input.kind,
          input.provider,
          scrubbedReq.value
        )
      : computeFingerprint(input.kind, input.provider, input.request);

    if (this.isRecordingEffectiveMode()) {
      const start = performance.now();
      const slotIndex = this.captured.length;
      this.captured.push(undefined as unknown as CassetteInteractionV1);
      let result: Awaited<ReturnType<VCRInteractionInput["execute"]>>;
      try {
        result = await input.execute();
      } catch (err) {
        // Leave the reserved undefined tombstone so concurrent captures keep their slots.
        throw err;
      }
      const durationMs = Math.max(
        0,
        Math.round((performance.now() - start) * 100) / 100
      );

      const scrubbedResp = this.scrubEnabled
        ? scrubValueDetailed(result.response, "response")
        : {
            value: result.response,
            redactedCount: 0,
            rulesApplied: [] as string[],
            scrubbedFields: [] as string[],
          };

      this.totalRedactedCount +=
        scrubbedReq.redactedCount + scrubbedResp.redactedCount;
      for (const r of [
        ...scrubbedReq.rulesApplied,
        ...scrubbedResp.rulesApplied,
      ]) {
        if (!this.rulesApplied.includes(r)) {
          this.rulesApplied.push(r);
        }
      }

      const scrubbedFields = Array.from(
        new Set([...scrubbedReq.scrubbedFields, ...scrubbedResp.scrubbedFields])
      );

      const interaction: CassetteInteractionV1 = {
        seq: slotIndex,
        kind: input.kind,
        provider: input.provider,
        fingerprint,
        timestamp: new Date().toISOString(),
        durationMs,
        request: scrubbedReq.value,
        response: scrubbedResp.value,
        ...(result.usage !== undefined ? { usage: result.usage } : {}),
        ...(scrubbedFields.length > 0 ? { scrubbedFields } : {}),
      };

      this.captured[slotIndex] = interaction;
      this.dirty = true;
      return interaction;
    }

    if (!this.fileExistedOnLoad) {
      throw new CassetteMissError({
        cassetteName: this.name,
        kind: input.kind,
        provider: input.provider,
        target: scrubbedReq.value.target,
        fingerprint,
        message: `Cassette file not found on disk: ${this.cassettePath}. Use --mode auto or --mode record to create it.`,
      });
    }

    if (this.mode === "strict") {
      const seq = this.cursor;
      this.cursor += 1;

      if (seq >= this.recorded.length) {
        throw new CassetteDriftError({
          cassetteName: this.name,
          seq,
          diffs: [
            {
              path: `interactions[${seq}]`,
              expected: undefined,
              actual: buildFingerprintEnvelope(
                input.kind,
                input.provider,
                input.request
              ),
            },
          ],
          message: `Cassette strict drift in "${this.name}" at seq=${seq}: unexpected interaction beyond ${this.recorded.length} recorded interaction(s)`,
        });
      }

      const recordedItem = this.recorded[seq];
      this.consumedIndices.add(seq);

      if (recordedItem.fingerprint !== fingerprint) {
        const expectedEnv = buildFingerprintEnvelope(
          recordedItem.kind,
          recordedItem.provider,
          recordedItem.request
        );
        const actualEnv = buildFingerprintEnvelope(
          input.kind,
          input.provider,
          input.request
        );
        const diffs = diffValues(expectedEnv, actualEnv);
        if (diffs.length === 0) {
          diffs.push({
            path: "fingerprint",
            expected: recordedItem.fingerprint,
            actual: fingerprint,
          });
        }
        throw new CassetteDriftError({
          cassetteName: this.name,
          seq,
          diffs,
        });
      }

      return recordedItem;
    }

    // replay or auto (when cassette existed on disk): FIFO unconsumed match
    let matchedIndex = -1;
    for (let i = 0; i < this.recorded.length; i += 1) {
      if (!this.consumedIndices.has(i) && this.recorded[i].fingerprint === fingerprint) {
        matchedIndex = i;
        break;
      }
    }

    if (matchedIndex === -1 && this.allowFallbackMatch) {
      const scrubbedTarget = scrubValue(input.request.target);
      for (let i = 0; i < this.recorded.length; i += 1) {
        if (
          !this.consumedIndices.has(i) &&
          this.recorded[i].kind === input.kind &&
          this.recorded[i].request.target === scrubbedTarget
        ) {
          matchedIndex = i;
          break;
        }
      }
    }

    if (matchedIndex === -1) {
      const actualEnv = this.scrubEnabled
        ? buildFingerprintEnvelopeFromScrubbed(
            input.kind,
            input.provider,
            scrubbedReq.value
          )
        : buildFingerprintEnvelope(input.kind, input.provider, input.request);
      let bestIndex = -1;
      let bestRank = 0;
      for (let i = 0; i < this.recorded.length; i += 1) {
        if (this.consumedIndices.has(i)) {
          continue;
        }
        const item = this.recorded[i];
        let rank = 0;
        if (item.kind === input.kind) {
          rank = 1;
          if (item.provider === input.provider) {
            rank = item.request.target === scrubbedReq.value.target ? 3 : 2;
          }
        }
        if (rank > bestRank) {
          bestRank = rank;
          bestIndex = i;
        }
      }
      const diffs =
        bestIndex >= 0
          ? diffValues(
              buildFingerprintEnvelope(
                this.recorded[bestIndex].kind,
                this.recorded[bestIndex].provider,
                this.recorded[bestIndex].request
              ),
              actualEnv
            )
          : [];
      const diffSummary = diffs
        .slice(0, 3)
        .map(
          (d) =>
            `${d.path}: expected=${JSON.stringify(d.expected)} actual=${JSON.stringify(d.actual)}`
        )
        .join("; ");
      throw new CassetteMissError({
        cassetteName: this.name,
        kind: input.kind,
        provider: input.provider,
        target: scrubbedReq.value.target,
        fingerprint,
        diffs,
        message: `Cassette miss in "${this.name}" for ${input.kind} (${input.provider}) target "${scrubbedReq.value.target}" [fingerprint=${fingerprint}]${diffSummary ? `: ${diffSummary}` : ""}`,
      });
    }

    this.consumedIndices.add(matchedIndex);
    return this.recorded[matchedIndex];
  }

  verifyComplete(): void {
    if (this.mode !== "strict") {
      return;
    }
    if (this.consumedIndices.size < this.recorded.length) {
      const unconsumed: DriftDiffItem[] = [];
      for (let i = 0; i < this.recorded.length; i += 1) {
        if (!this.consumedIndices.has(i)) {
          unconsumed.push({
            path: `interactions[${i}]`,
            expected: {
              kind: this.recorded[i].kind,
              provider: this.recorded[i].provider,
              target: this.recorded[i].request.target,
            },
            actual: undefined,
          });
        }
      }
      throw new CassetteDriftError({
        cassetteName: this.name,
        seq: this.cursor,
        diffs: unconsumed,
        message: `Cassette strict drift in "${this.name}": ${unconsumed.length} unconsumed trailing interaction(s)`,
      });
    }
  }

  getCassette(): CassetteV1 {
    const now = new Date().toISOString();
    const interactions = this.isRecordingEffectiveMode()
      ? this.captured
          .filter((item): item is CassetteInteractionV1 => item !== undefined)
          .map((item, index) => ({ ...item, seq: index }))
      : this.recorded;

    return {
      schemaVersion: "evalvcr.cassette.v1",
      id: this.loadedCassette?.id ?? randomUUID(),
      name: this.name,
      createdAt: this.loadedCassette?.createdAt ?? now,
      updatedAt: now,
      runtime: {
        language: "typescript",
        sdkVersion: this.sdkVersion,
        nodeVersion: process.version,
      },
      scrubbing: {
        enabled: this.scrubEnabled,
        redactedCount: this.totalRedactedCount,
        rulesApplied: [...this.rulesApplied],
      },
      ...(this.metadata !== undefined ? { metadata: this.metadata } : {}),
      interactions,
    };
  }

  getStats(): {
    recordedCount: number;
    capturedCount: number;
    consumedCount: number;
    cursor: number;
    dirty: boolean;
  } {
    return {
      recordedCount: this.recorded.length,
      capturedCount: this.captured.filter((item) => item !== undefined).length,
      consumedCount: this.consumedIndices.size,
      cursor: this.cursor,
      dirty: this.dirty,
    };
  }

  /** Package-visible: whether a failed `withVCR` callback should still persist. */
  shouldSaveOnError(): boolean {
    return this.saveOnError;
  }

  async save(): Promise<string> {
    const cassette = this.getCassette();
    mkdirSync(dirname(this.cassettePath), { recursive: true });
    const tmpPath = `${this.cassettePath}.tmp-${process.pid}-${Date.now()}`;
    try {
      writeFileSync(tmpPath, `${JSON.stringify(cassette, null, 2)}\n`, "utf8");
      renameSync(tmpPath, this.cassettePath);
    } catch (err) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // Temp file may not exist if the write itself failed.
      }
      throw err;
    }
    this.loadedCassette = cassette;
    this.recorded = cassette.interactions;
    this.fileExistedOnLoad = true;
    this.hadExistingFileOnDisk = true;
    this.dirty = false;
    return this.cassettePath;
  }

  async saveIfDirty(): Promise<void> {
    if (this.dirty || (this.mode === "record" && !this.hadExistingFileOnDisk)) {
      await this.save();
    }
  }

  async close(): Promise<void> {
    await this.saveIfDirty();
    this.verifyComplete();
  }
}

export async function withVCR<T>(
  options: VCREngineOptions,
  fn: (vcr: VCREngine) => Promise<T>
): Promise<T> {
  const vcr = new VCREngine(options);
  let fnError: unknown;
  try {
    return await fn(vcr);
  } catch (err) {
    fnError = err;
    throw err;
  } finally {
    if (fnError === undefined || vcr.shouldSaveOnError()) {
      await vcr.saveIfDirty();
    }
    if (fnError === undefined) {
      vcr.verifyComplete();
    }
  }
}
