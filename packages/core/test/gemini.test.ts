// packages/core/test/gemini.test.ts
// language: TypeScript | runtime: Vitest | unit & cross-language tests for `wrapGoogleGenAI`

import { spawnSync } from "node:child_process";
import { findPython } from "./python-bin.js";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { CassetteDriftError, withVCR } from "../src/cassette.js";
import { wrapGoogleGenAI } from "../src/interceptors/gemini.js";
import { validateCassetteV1 } from "../src/schemas.js";

const here = dirname(fileURLToPath(import.meta.url));
const pySrcPath = resolve(here, "../../../python/evalvcr/src");

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-gemini-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

class FakeGenerateContentResponse {
  readonly candidates: Array<Record<string, unknown>>;
  readonly usageMetadata: Record<string, number>;
  readonly modelVersion: string;

  constructor(
    text: string,
    functionCall?: { id?: string; name: string; args: Record<string, unknown> }
  ) {
    const parts: Array<Record<string, unknown>> = [{ text }];
    if (functionCall) {
      parts.push({ functionCall });
    }
    this.candidates = [
      {
        content: { role: "model", parts },
        finishReason: "STOP",
      },
    ];
    this.usageMetadata = {
      promptTokenCount: 18,
      candidatesTokenCount: 11,
      totalTokenCount: 29,
    };
    this.modelVersion = "gemini-2.5-flash";
  }

  get text(): string {
    const first = this.candidates[0] as {
      content: { parts: Array<{ text?: string }> };
    };
    return first.content.parts.map((p) => p.text ?? "").join("");
  }

  get functionCalls(): Array<{ id?: string; name: string; args: Record<string, unknown> }> {
    const first = this.candidates[0] as {
      content: {
        parts: Array<{
          functionCall?: { id?: string; name: string; args: Record<string, unknown> };
        }>;
      };
    };
    return first.content.parts
      .filter((p) => p.functionCall !== undefined)
      .map((p) => p.functionCall!);
  }
}

describe("wrapGoogleGenAI", () => {
  it("records and strictly replays generateContent with prototype getters, usage, functionCalls, and pre-disk scrubbing", async () => {
    const dir = makeTempDir();
    let liveCalls = 0;

    await withVCR(
      { name: "gemini-basic", cassetteDir: dir, mode: "record" },
      async (vcr) => {
        const fakeClient = {
          extraTag: "preserved",
          models: {
            async generateContent(params: Record<string, unknown>) {
              liveCalls += 1;
              return new FakeGenerateContentResponse(
                `Checked policy for ${String(params.contents)} (contact support@example.com)`,
                { id: "fc_1", name: "lookup_order", args: { orderId: "ORD-77" } }
              ) as unknown as Record<string, unknown>;
            },
          },
        };

        const ai = wrapGoogleGenAI(fakeClient, vcr);
        expect(ai.extraTag).toBe("preserved");
        const res = await ai.models.generateContent({
          model: "models/gemini-2.5-flash",
          contents: "Refund order ORD-77 for alice@example.com",
        });
        expect(res.text).toContain("Checked policy");
        expect(res.functionCalls).toEqual([
          { id: "fc_1", name: "lookup_order", args: { orderId: "ORD-77" } },
        ]);
      }
    );

    expect(liveCalls).toBe(1);

    const cassetteRaw = readFileSync(
      join(dir, "gemini-basic.evalvcr.json"),
      "utf8"
    );
    expect(cassetteRaw).not.toContain("alice@example.com");
    expect(cassetteRaw).not.toContain("support@example.com");
    expect(cassetteRaw).toContain("[REDACTED:PII]");

    const validated = validateCassetteV1(JSON.parse(cassetteRaw));
    expect(validated.valid).toBe(true);
    if (validated.valid) {
      const ix = validated.data.interactions[0]!;
      expect(ix.provider).toBe("google");
      expect(ix.request.target).toBe(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
      );
      expect(ix.request.sdk).toEqual({
        adapter: "google-genai",
        model: "gemini-2.5-flash",
        operation: "models.generateContent",
      });
      expect(ix.usage).toEqual({
        inputTokens: 18,
        outputTokens: 11,
        totalTokens: 29,
      });
      expect(ix.response.sdk?.toolCalls).toEqual([
        { id: "fc_1", name: "lookup_order", args: { orderId: "ORD-77" } },
      ]);
    }

    // Strict replay works offline with a throwing upstream AND with a rotated email (scrub-before-hash)
    await withVCR(
      { name: "gemini-basic", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        const deadClient = wrapGoogleGenAI(
          {
            models: {
              async generateContent() {
                throw new Error("live call forbidden");
              },
            },
          },
          vcr
        );
        const replayed = await deadClient.models.generateContent({
          model: "models/gemini-2.5-flash",
          contents: "Refund order ORD-77 for bob@other.org",
        });
        expect(replayed.text).toContain("[REDACTED:PII]");
        expect(replayed.functionCalls).toEqual([
          { id: "fc_1", name: "lookup_order", args: { orderId: "ORD-77" } },
        ]);
      }
    );

    // Strict mode catches prompt drift
    await expect(
      withVCR(
        { name: "gemini-basic", cassetteDir: dir, mode: "strict" },
        async (vcr) => {
          const deadClient = wrapGoogleGenAI(
            {
              models: {
                async generateContent() {
                  throw new Error("live call forbidden");
                },
              },
            },
            vcr
          );
          await deadClient.models.generateContent({
            model: "gemini-2.5-flash",
            contents: "Different prompt altogether",
          });
        }
      )
    ).rejects.toThrow(CassetteDriftError);
  });

  it("records and replays generateContentStream deterministically", async () => {
    const dir = makeTempDir();
    let liveStreams = 0;

    await withVCR(
      { name: "gemini-stream", cassetteDir: dir, mode: "record" },
      async (vcr) => {
        const ai = wrapGoogleGenAI(
          {
            models: {
              async generateContent() {
                throw new Error("unused");
              },
              async generateContentStream() {
                liveStreams += 1;
                async function* gen() {
                  yield new FakeGenerateContentResponse("Hello ") as unknown as Record<
                    string,
                    unknown
                  >;
                  yield new FakeGenerateContentResponse("Gemini!") as unknown as Record<
                    string,
                    unknown
                  >;
                }
                return gen();
              },
            },
          },
          vcr
        );

        const stream = await ai.models.generateContentStream!({
          model: "gemini-2.5-flash",
          contents: "Greet me",
        });
        const texts: string[] = [];
        for await (const chunk of stream) {
          texts.push(String(chunk.text));
        }
        expect(texts).toEqual(["Hello ", "Gemini!"]);
      }
    );
    expect(liveStreams).toBe(1);

    await withVCR(
      { name: "gemini-stream", cassetteDir: dir, mode: "strict" },
      async (vcr) => {
        const deadAi = wrapGoogleGenAI(
          {
            models: {
              async generateContent() {
                throw new Error("no live");
              },
              async generateContentStream() {
                throw new Error("no live stream");
              },
            },
          },
          vcr
        );
        const stream = await deadAi.models.generateContentStream!({
          model: "gemini-2.5-flash",
          contents: "Greet me",
        });
        const texts: string[] = [];
        for await (const chunk of stream) {
          texts.push(String(chunk.text));
        }
        expect(texts).toEqual(["Hello ", "Gemini!"]);
      }
    );
  });

  it("replays a TypeScript-recorded Gemini cassette strictly in Python via wrap_google_genai", async () => {
    const py = findPython();
    if (!py) {
      return;
    }

    const dir = makeTempDir();
    await withVCR(
      { name: "gemini-interop", cassetteDir: dir, mode: "record" },
      async (vcr) => {
        const ai = wrapGoogleGenAI(
          {
            models: {
              async generateContent() {
                return new FakeGenerateContentResponse("Cross-language Gemini OK", {
                  id: "fc_interop",
                  name: "get_weather",
                  args: { city: "Hanoi" },
                }) as unknown as Record<string, unknown>;
              },
            },
          },
          vcr
        );
        await ai.models.generateContent({
          model: "gemini-2.5-flash",
          contents: "Weather in Hanoi?",
        });
      }
    );

    const pyScript = [
      "import json, sys",
      "from evalvcr import CassetteVCR, wrap_google_genai",
      "class DeadModels:",
      "    def generate_content(self, **kw):",
      "        raise RuntimeError('live call forbidden')",
      "class DeadClient:",
      "    models = DeadModels()",
      "vcr = CassetteVCR('gemini-interop', cassette_dir=sys.argv[1], mode='strict')",
      "wrapped = wrap_google_genai(vcr, DeadClient())",
      "res = wrapped.models.generate_content(model='gemini-2.5-flash', contents='Weather in Hanoi?')",
      "vcr.verify_complete()",
      "print(json.dumps({'text': res.text, 'calls': res.function_calls}))",
    ].join("\n");

    const proc = spawnSync(py, ["-c", pyScript, dir], {
      encoding: "utf8",
      env: {
        ...process.env,
        PYTHONPATH: process.env.PYTHONPATH
          ? `${pySrcPath}${process.platform === "win32" ? ";" : ":"}${process.env.PYTHONPATH}`
          : pySrcPath,
        PYTHONIOENCODING: "utf-8",
      },
    });
    expect(proc.status, proc.stderr).toBe(0);
    expect(JSON.parse(proc.stdout)).toEqual({
      text: "Cross-language Gemini OK",
      calls: [{ id: "fc_interop", name: "get_weather", args: { city: "Hanoi" } }],
    });
  });
});
