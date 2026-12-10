// packages/core/test/streaming.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | Vitest suite for OpenAI & Anthropic streaming replay + benchmark

import { spawnSync } from "node:child_process";
import { findPython } from "./python-bin.js";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { CassetteDriftError, withVCR } from "../src/cassette.js";
import { createVCRFetch, wrapAnthropic, wrapOpenAI } from "../src/interceptors/index.js";
import { validateCassetteV1 } from "../src/schemas.js";

const tempDirs: string[] = [];
const repoRoot = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const pySrcPath = join(repoRoot, "python", "evalvcr", "src");

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-streaming-test-"));
  tempDirs.push(dir);
  return dir;
}

async function collectAsync<T>(iter: AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const item of iter) {
    out.push(item);
  }
  return out;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("OpenAI & Anthropic streaming VCR replay", () => {
  it("records, scrubs, and strictly replays OpenAI chat.completions & responses streams", async () => {
    const dir = makeTempDir();
    let liveCount = 0;

    await withVCR({ name: "openai-streams", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                liveCount += 1;
                async function* gen() {
                  yield {
                    id: "chatcmpl_s1",
                    choices: [{ index: 0, delta: { role: "assistant", content: "Refund for " } }],
                  };
                  yield {
                    id: "chatcmpl_s1",
                    choices: [{ index: 0, delta: { content: "alice@example.com approved." }, finish_reason: "stop" }],
                    usage: { prompt_tokens: 14, completion_tokens: 7, total_tokens: 21 },
                  };
                }
                return gen();
              },
            },
          },
          responses: {
            async create() {
              liveCount += 1;
              async function* gen() {
                yield { type: "response.output_text.delta", delta: "Order " };
                yield { type: "response.output_text.delta", delta: "ORD-42" };
                yield { type: "response.completed", status: "completed" };
              }
              return gen();
            },
          },
        },
        vcr
      );

      const chatStream = (await openai.chat!.completions.create({
        model: "gpt-4o-mini",
        stream: true,
        messages: [{ role: "user", content: "Check alice@example.com" }],
      })) as AsyncIterable<Record<string, unknown>>;
      const chatChunks = await collectAsync(chatStream);
      expect(chatChunks).toHaveLength(2);

      const respStream = (await openai.responses!.create({
        model: "gpt-4o-mini",
        stream: true,
        input: "Order status",
      })) as AsyncIterable<Record<string, unknown>>;
      const respChunks = await collectAsync(respStream);
      expect(respChunks).toHaveLength(3);
    });

    expect(liveCount).toBe(2);

    const rawJson = readFileSync(join(dir, "openai-streams.evalvcr.json"), "utf8");
    expect(rawJson).not.toContain("alice@example.com");
    expect(rawJson).toContain("[REDACTED:PII]");
    const parsed = validateCassetteV1(JSON.parse(rawJson));
    expect(parsed.valid).toBe(true);
    if (parsed.valid) {
      expect(parsed.data.interactions[0]!.request.sdk?.operation).toBe("chat.completions.create.stream");
      expect(parsed.data.interactions[0]!.response.sdk?.text).toBe("Refund for [REDACTED:PII] approved.");
      expect(parsed.data.interactions[0]!.response.sdk?.finishReason).toBe("stop");
      expect(parsed.data.interactions[0]!.usage).toEqual({
        inputTokens: 14,
        outputTokens: 7,
        totalTokens: 21,
      });
      expect(parsed.data.interactions[1]!.request.sdk?.operation).toBe("responses.create.stream");
      expect(parsed.data.interactions[1]!.response.sdk?.text).toBe("Order ORD-42");
      expect(parsed.data.interactions[1]!.response.sdk?.finishReason).toBe("completed");
    }

    // Strict replay offline with throwing upstreams + rotated PII email
    await withVCR({ name: "openai-streams", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const deadOpenAI = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                throw new Error("live call forbidden");
              },
            },
          },
          responses: {
            async create() {
              throw new Error("live call forbidden");
            },
          },
        },
        vcr
      );

      const chatChunks = await collectAsync(
        (await deadOpenAI.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          messages: [{ role: "user", content: "Check bob@other.org" }],
        })) as AsyncIterable<Record<string, unknown>>
      );
      expect(chatChunks).toHaveLength(2);
      expect(JSON.stringify(chatChunks)).toContain("[REDACTED:PII]");

      const respChunks = await collectAsync(
        (await deadOpenAI.responses!.create({
          model: "gpt-4o-mini",
          stream: true,
          input: "Order status",
        })) as AsyncIterable<Record<string, unknown>>
      );
      expect(respChunks).toHaveLength(3);
    });

    // Strict mode rejects drifted prompt
    await expect(
      withVCR({ name: "openai-streams", cassetteDir: dir, mode: "strict" }, async (vcr) => {
        const deadOpenAI = wrapOpenAI(
          {
            chat: {
              completions: {
                async create() {
                  throw new Error("live call forbidden");
                },
              },
            },
          },
          vcr
        );
        await deadOpenAI.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          messages: [{ role: "user", content: "DRIFTED PROMPT" }],
        });
      })
    ).rejects.toThrow();
  });

  it("records and strictly replays Anthropic messages.create({ stream: true }) and messages.stream()", async () => {
    const dir = makeTempDir();
    let liveCount = 0;

    async function* makeAnthropicEvents(prefix: string) {
      yield { type: "message_start", message: { id: "msg_s1", usage: { input_tokens: 19 } } };
      yield { type: "content_block_delta", delta: { type: "text_delta", text: `${prefix}: ` } };
      yield { type: "content_block_delta", delta: { type: "text_delta", text: "deterministic" } };
      yield { type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: 6 } };
    }

    await withVCR({ name: "anthropic-streams", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const anthropic = wrapAnthropic(
        {
          messages: {
            async create() {
              liveCount += 1;
              return makeAnthropicEvents("create");
            },
            stream() {
              liveCount += 1;
              return makeAnthropicEvents("stream");
            },
          },
        },
        vcr
      );

      const createChunks = await collectAsync(
        (await anthropic.messages.create({
          model: "claude-sonnet-4-5",
          stream: true,
          messages: [{ role: "user", content: "Ping create" }],
        })) as AsyncIterable<Record<string, unknown>>
      );
      expect(createChunks).toHaveLength(4);

      const streamChunks = await collectAsync(
        anthropic.messages.stream!({
          model: "claude-sonnet-4-5",
          messages: [{ role: "user", content: "Ping stream" }],
        }) as AsyncIterable<Record<string, unknown>>
      );
      expect(streamChunks).toHaveLength(4);
    });

    expect(liveCount).toBe(2);

    const parsed = validateCassetteV1(
      JSON.parse(readFileSync(join(dir, "anthropic-streams.evalvcr.json"), "utf8"))
    );
    expect(parsed.valid).toBe(true);
    if (parsed.valid) {
      expect(parsed.data.interactions[0]!.request.sdk?.operation).toBe("messages.create.stream");
      expect(parsed.data.interactions[0]!.response.sdk?.text).toBe("create: deterministic");
      expect(parsed.data.interactions[0]!.response.sdk?.finishReason).toBe("end_turn");
      expect(parsed.data.interactions[0]!.usage).toEqual({
        inputTokens: 19,
        outputTokens: 6,
        totalTokens: 25,
      });
      expect(parsed.data.interactions[1]!.request.sdk?.operation).toBe("messages.stream");
      expect(parsed.data.interactions[1]!.response.sdk?.text).toBe("stream: deterministic");
    }

    await withVCR({ name: "anthropic-streams", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const deadAnthropic = wrapAnthropic(
        {
          messages: {
            async create() {
              throw new Error("live call forbidden");
            },
            stream() {
              throw new Error("live call forbidden");
            },
          },
        },
        vcr
      );

      const createChunks = await collectAsync(
        (await deadAnthropic.messages.create({
          model: "claude-sonnet-4-5",
          stream: true,
          messages: [{ role: "user", content: "Ping create" }],
        })) as AsyncIterable<Record<string, unknown>>
      );
      expect(createChunks).toHaveLength(4);

      const streamChunks = await collectAsync(
        deadAnthropic.messages.stream!({
          model: "claude-sonnet-4-5",
          messages: [{ role: "user", content: "Ping stream" }],
        }) as AsyncIterable<Record<string, unknown>>
      );
      expect(streamChunks).toHaveLength(4);
      expect((streamChunks[1]!.delta as { text: string }).text).toBe("stream: ");
    });
  });

  it.skipIf(!findPython())(
    "replays a TypeScript-recorded OpenAI stream strictly in Python wrap_client",
    async () => {
    const pyExe = findPython()!;

    const dir = makeTempDir();
    await withVCR({ name: "stream-interop", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                return (async function* () {
                  yield { choices: [{ delta: { content: "cross-" } }] };
                  yield { choices: [{ delta: { content: "lang" }, finish_reason: "stop" }] };
                })();
              },
            },
          },
        },
        vcr
      );
      await collectAsync(
        (await openai.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          messages: [{ role: "user", content: "say hi" }],
        })) as AsyncIterable<Record<string, unknown>>
      );
    });

    const sep = process.platform === "win32" ? ";" : ":";
    const pyEnv = {
      ...process.env,
      PYTHONPATH: [pySrcPath, process.env.PYTHONPATH].filter(Boolean).join(sep),
      PYTHONIOENCODING: "utf-8",
    };
    const inlinePy =
      "import json, sys; from types import SimpleNamespace; " +
      "from evalvcr import CassetteVCR, wrap_client; " +
      "dead = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_k: (_ for _ in ()).throw(RuntimeError('live'))))); " +
      "vcr = CassetteVCR('stream-interop', cassette_dir=sys.argv[1], mode='strict'); " +
      "oa = wrap_client(vcr, dead, adapter='openai'); " +
      "chunks = list(oa.chat.completions.create(model='gpt-4o-mini', stream=True, messages=[{'role':'user','content':'say hi'}])); " +
      "vcr.verify_complete(); print(json.dumps(chunks))";
    const proc = spawnSync(pyExe, ["-c", inlinePy, dir], { encoding: "utf8", env: pyEnv });
    expect(proc.status, proc.stderr).toBe(0);
    const chunks = JSON.parse(proc.stdout) as Array<{ choices: Array<{ delta: { content: string } }> }>;
    expect(chunks.map((c) => c.choices[0]!.delta.content).join("")).toBe("cross-lang");
  }, 15_000);

  it.skipIf(!findPython())(
    "maintains bidirectional strict HTTP streaming interop between TS createVCRFetch and Python wrap_async_http_client",
    async () => {
    const pyExe = findPython()!;

    const dir = makeTempDir();
    const url = "https://api.example.com/v1/events";
    const body = { prompt: "stream check", stream: true };

    // 1) TypeScript createVCRFetch records -> Python wrap_async_http_client replays strictly via stream()
    await withVCR({ name: "ts-to-py-async-http", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const vcrFetch = createVCRFetch(vcr, async () => {
        return new Response("data: ts-chunk-1\n\ndata: ts-chunk-2\n\n", {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      });
      const res = await vcrFetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(200);
      await res.text();
    });

    const sep = process.platform === "win32" ? ";" : ":";
    const pyEnv = {
      ...process.env,
      PYTHONPATH: [pySrcPath, process.env.PYTHONPATH].filter(Boolean).join(sep),
      PYTHONIOENCODING: "utf-8",
    };

    const pyReplayAndRecord = `
import asyncio, json, sys
from evalvcr import CassetteVCR, wrap_async_http_client

class Dead:
    def stream(self, *a, **k): raise AssertionError("no live")

class FakeResp:
    status_code = 200
    headers = {"content-type": "text/event-stream"}
    async def aiter_bytes(self):
        yield b"data: py-chunk-1\\n\\n"
        yield b"data: py-chunk-2\\n\\n"
    async def aclose(self): pass

class FakeCtx:
    async def __aenter__(self): return FakeResp()
    async def __aexit__(self, *a): return False

class FakeClient:
    def stream(self, *a, **k): return FakeCtx()

async def main(cassette_dir):
    async with CassetteVCR("ts-to-py-async-http", cassette_dir=cassette_dir, mode="strict") as vcr:
        c = wrap_async_http_client(vcr, Dead())
        async with c.stream("POST", "${url}", json=json.loads(${JSON.stringify(JSON.stringify(body))})) as resp:
            lines = [line async for line in resp.aiter_lines()]

    async with CassetteVCR("py-to-ts-async-http", cassette_dir=cassette_dir, mode="record") as vcr:
        c = wrap_async_http_client(vcr, FakeClient())
        async with c.stream("POST", "${url}", json=json.loads(${JSON.stringify(JSON.stringify(body))})) as resp:
            _ = await resp.aread()
    print(json.dumps(lines))

asyncio.run(main(sys.argv[1]))
`;

    const proc = spawnSync(pyExe, ["-c", pyReplayAndRecord, dir], { encoding: "utf8", env: pyEnv });
    expect(proc.status, proc.stderr).toBe(0);
    expect(JSON.parse(proc.stdout)).toEqual(["data: ts-chunk-1", "", "data: ts-chunk-2", ""]);

    // 2) Python wrap_async_http_client recorded -> TypeScript createVCRFetch replays strictly
    await withVCR({ name: "py-to-ts-async-http", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const deadFetch = createVCRFetch(vcr, async () => {
        throw new Error("live fetch forbidden");
      });
      const res = await deadFetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("data: py-chunk-1\n\ndata: py-chunk-2\n\n");
    });
  }, 15_000);

  it("throws CassetteDriftError on strict stream replay when the user prompt changes", async () => {
    const dir = makeTempDir();
    let liveCount = 0;

    await withVCR({ name: "openai-stream-drift", cassetteDir: dir, mode: "record" }, async (vcr) => {
      const openai = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                liveCount += 1;
                return (async function* () {
                  yield { choices: [{ delta: { content: "recorded" }, finish_reason: "stop" }] };
                })();
              },
            },
          },
        },
        vcr
      );
      await collectAsync(
        (await openai.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          messages: [{ role: "user", content: "original prompt" }],
        })) as AsyncIterable<Record<string, unknown>>
      );
    });
    expect(liveCount).toBe(1);

    await withVCR({ name: "openai-stream-drift", cassetteDir: dir, mode: "strict" }, async (vcr) => {
      const dead = wrapOpenAI(
        {
          chat: {
            completions: {
              async create() {
                liveCount += 1;
                throw new Error("live call forbidden");
              },
            },
          },
        },
        vcr
      );
      await expect(
        dead.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          messages: [{ role: "user", content: "changed prompt" }],
        })
      ).rejects.toBeInstanceOf(CassetteDriftError);
    });
    expect(liveCount).toBe(1);

    try {
      await withVCR({ name: "openai-stream-drift", cassetteDir: dir, mode: "strict" }, async (vcr) => {
        const dead = wrapOpenAI(
          {
            chat: {
              completions: {
                async create() {
                  throw new Error("live call forbidden");
                },
              },
            },
          },
          vcr
        );
        await dead.chat!.completions.create({
          model: "gpt-4o-mini",
          stream: true,
          messages: [{ role: "user", content: "changed prompt" }],
        });
      });
      expect.fail("expected CassetteDriftError");
    } catch (err) {
      expect(err).toBeInstanceOf(CassetteDriftError);
      const drift = err as CassetteDriftError;
      expect(drift.diffs.length).toBeGreaterThan(0);
      expect(drift.diffs.some((item) => item.path.length > 0 && item.actual !== item.expected)).toBe(true);
      expect(JSON.stringify(drift.diffs)).toContain("changed prompt");
    }
  });

  it("runs reproducible offline benchmark script in JSON mode with zero network calls", () => {
    const proc = spawnSync(
      process.execPath,
      [join(repoRoot, "scripts", "benchmark.mjs"), "--runs", "10", "--json"],
      { encoding: "utf8" }
    );
    expect(proc.status, proc.stderr).toBe(0);
    const summary = JSON.parse(proc.stdout) as Record<string, unknown>;
    expect(summary.runs).toBe(10);
    expect(summary.interactionsPerTrace).toBe(4);
    expect(summary.liveNetworkCalls).toBe(0);
    expect(typeof summary.meanMs).toBe("number");
    expect((summary.meanMs as number) > 0).toBe(true);
    expect(typeof summary.tracesPerSec).toBe("number");
  }, 15_000);
});
