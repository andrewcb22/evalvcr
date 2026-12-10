// packages/core/test/interop.test.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | bidirectional TS <-> Python Cassette v1 & Report v1 strict interop tests

import { spawnSync } from "node:child_process";
import { findPython } from "./python-bin.js";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { CassetteDriftError, VCREngine, withVCR } from "../src/cassette.js";
import { wrapMCPClient } from "../src/interceptors/mcp.js";
import {
  canonicalJson,
  computeFingerprint,
  validateCassetteV1,
  validateReportV1,
} from "../src/schemas.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const pythonSrcDir = resolve(repoRoot, "python/evalvcr/src");
const pythonBin = findPython();

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-interop-test-"));
  tempDirs.push(dir);
  return dir;
}

function runPython(args: string[], cwd?: string) {
  if (!pythonBin) throw new Error("Interop tests require Python (set PYTHON or install python3/python).");
  return spawnSync(pythonBin, args, {
    cwd: cwd ?? repoRoot,
    env: {
      ...process.env,
      PYTHONPATH: pythonSrcDir,
      PYTHONIOENCODING: "utf-8",
    },
    encoding: "utf8",
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("TS <-> Python Cassette v1 & Report v1 interop", () => {
  it("matches JCS canonicalJson and SHA-256 fingerprints across floats, falsy values, UTF-8 unicode keys, and mcp.id normalization", () => {
    const syntheticBearer = ["Bearer ", "interop_dummy_1234567890abcdef"].join("");
    const unicodePayload = {
      zFloatOne: 1.0,
      aFloatZero: 0.0,
      negZero: -0,
      emptyStr: "",
      zeroNum: 0,
      falseBool: false,
      emptyArr: [],
      emptyObj: {},
      "\uffff": "bmp-max",
      "\ud801\udc37": "astral-deseret",
      "clé": "utf8-french",
      "日本語": "utf8-jp",
    };

    const mcpReqId1 = {
      method: "POST" as const,
      target: "stdio://interop-mcp",
      headers: {
        authorization: syntheticBearer,
      },
      mcp: {
        jsonrpc: "2.0" as const,
        id: 1,
        method: "tools/call",
        params: {
          name: "echo",
          arguments: unicodePayload,
        },
        transport: "stdio" as const,
      },
    };

    const mcpReqId999 = {
      ...mcpReqId1,
      mcp: {
        ...mcpReqId1.mcp,
        id: 999,
      },
    };

    const tsCanon = canonicalJson(unicodePayload);
    const tsFp1 = computeFingerprint("mcp.stdio", "interop-mcp", mcpReqId1);
    const tsFp999 = computeFingerprint("mcp.stdio", "interop-mcp", mcpReqId999);
    expect(tsFp1).toBe(tsFp999);

    const pyProbe = [
      "import json",
      "from evalvcr.cassette import canonical_json, compute_fingerprint",
      'synthetic_bearer = "Bearer " + "interop_dummy_1234567890abcdef"',
      "payload = {",
      '    "zFloatOne": 1.0,',
      '    "aFloatZero": 0.0,',
      '    "negZero": -0.0,',
      '    "emptyStr": "",',
      '    "zeroNum": 0,',
      '    "falseBool": False,',
      '    "emptyArr": [],',
      '    "emptyObj": {},',
      '    "\\uffff": "bmp-max",',
      '    "\\U00010437": "astral-deseret",',
      '    "cl\\u00e9": "utf8-french",',
      '    "\\u65e5\\u672c\\u8a9e": "utf8-jp",',
      "}",
      "req = {",
      '    "method": "POST",',
      '    "target": "stdio://interop-mcp",',
      '    "headers": {"authorization": synthetic_bearer},',
      '    "mcp": {',
      '        "jsonrpc": "2.0",',
      '        "id": "custom-py-id",',
      '        "method": "tools/call",',
      '        "params": {"name": "echo", "arguments": payload},',
      '        "transport": "stdio",',
      "    },",
      "}",
      'print(json.dumps({"canon": canonical_json(payload), "fp": compute_fingerprint("mcp.stdio", "interop-mcp", req)}, ensure_ascii=False))',
    ].join("\n");

    const proc = runPython(["-c", pyProbe]);
    expect(proc.status, proc.stderr).toBe(0);
    const pyOut = JSON.parse(proc.stdout.trim()) as { canon: string; fp: string };
    expect(pyOut.canon).toBe(tsCanon);
    expect(pyOut.fp).toBe(tsFp1);
  });

  it("replays a TS-recorded Cassette v1 strictly in Python via `python -m evalvcr` and emits valid Report v1", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const cassettePath = join(cassetteDir, "ts-to-py.evalvcr.json");
    const syntheticBearer = ["Bearer ", "ts_secret_dummy_1234567890"].join("");

    await withVCR(
      { name: "ts-to-py", cassettePath, mode: "record" },
      async (vcr) => {
        const mcpClient = wrapMCPClient(
          {
            callTool: async (params: {
              name: string;
              arguments?: Record<string, unknown>;
            }) => ({
              content: [{ type: "text", text: `ok:${params.name}` }],
            }),
          },
          vcr,
          {
            provider: "interop-mcp",
            target: "stdio://interop-mcp",
            transport: "stdio",
          }
        );

        const mcpResult = await mcpClient.callTool({
          name: "compute",
          arguments: {
            ratio: 1.0,
            offset: 0.0,
            empty: "",
            count: 0,
            flag: false,
            "\uffff": 1,
            "\ud801\udc37": 2,
          },
        });
        expect(mcpResult).toEqual({
          content: [{ type: "text", text: "ok:compute" }],
        });

        const llmRes = await vcr.interact({
          kind: "llm.chat",
          provider: "openai",
          request: {
            method: "POST",
            target: "https://api.openai.com/v1/chat/completions",
            headers: {
              authorization: syntheticBearer,
            },
            body: {
              model: "gpt-4o-mini",
              temperature: 1.0,
              frequency_penalty: 0.0,
              seed: 0,
              stream: false,
              user: "",
              meta: {
                "clé": "valeur",
                "\uffff": "bmp",
                "\ud801\udc37": "astral",
              },
            },
            sdk: {
              adapter: "openai",
              model: "gpt-4o-mini",
              operation: "chat.completions.create",
            },
          },
          execute: () => ({
            response: {
              status: 200,
              sdk: { text: "ts-recorded-ok" },
            },
            usage: {
              inputTokens: 12,
              outputTokens: 4,
              totalTokens: 16,
              costUsd: 0.0002,
            },
          }),
        });
        expect(llmRes.response.sdk?.text).toBe("ts-recorded-ok");
      }
    );

    const inspectTsCassette = runPython([
      "-m",
      "evalvcr",
      "inspect",
      cassettePath,
      "--json",
    ]);
    expect(inspectTsCassette.status, inspectTsCassette.stderr).toBe(0);
    const inspected = JSON.parse(inspectTsCassette.stdout) as {
      scrubbing: { redactedCount: number };
    };
    expect(inspected.scrubbing.redactedCount).toBeGreaterThanOrEqual(1);

    const pyEvalPath = join(dir, "py_strict_eval.py");
    writeFileSync(
      pyEvalPath,
      `from evalvcr import define_eval
from evalvcr.interceptors import wrap_mcp_stdio
from evalvcr.scorers import exact_match

def run_task(_inp, ctx):
    def live_fail(_payload):
        raise AssertionError("live MCP handler must not execute in strict replay")

    mcp_call = wrap_mcp_stdio(
        ctx.vcr,
        live_fail,
        provider="interop-mcp",
        target="stdio://interop-mcp",
    )
    mcp_resp = mcp_call(
        "tools/call",
        {
            "name": "compute",
            "arguments": {
                "ratio": 1.0,
                "offset": 0.0,
                "empty": "",
                "count": 0,
                "flag": False,
                "\\uffff": 1,
                "\\U00010437": 2,
            },
        },
        request_id=9876,
    )
    assert mcp_resp["id"] == 9876

    llm_resp = ctx.vcr.interact(
        "llm.chat",
        "openai",
        {
            "method": "POST",
            "target": "https://api.openai.com/v1/chat/completions",
            "headers": {"authorization": "Bearer " + "different_live_dummy_9876543210"},
            "body": {
                "model": "gpt-4o-mini",
                "temperature": 1.0,
                "frequency_penalty": 0.0,
                "seed": 0,
                "stream": False,
                "user": "",
                "meta": {
                    "cl\\u00e9": "valeur",
                    "\\uffff": "bmp",
                    "\\U00010437": "astral",
                },
            },
            "sdk": {
                "adapter": "openai",
                "model": "gpt-4o-mini",
                "operation": "chat.completions.create",
            },
        },
        lambda: (_ for _ in ()).throw(AssertionError("live LLM must not execute in strict replay")),
    )
    return f"{mcp_resp['result']['content'][0]['text']}|{llm_resp['response']['sdk']['text']}"

define_eval(
    "ts-to-py-suite",
    data=[{
        "name": "strict-interop",
        "input": "go",
        "expected": "ok:compute|ts-recorded-ok",
        "cassette": "ts-to-py",
    }],
    task=run_task,
    scorers=[exact_match()],
)
`,
      "utf8"
    );

    const pyRun = runPython([
      "-m",
      "evalvcr",
      "run",
      pyEvalPath,
      "--mode",
      "strict",
      "--cassette-dir",
      cassetteDir,
      "--json",
    ]);
    expect(pyRun.status, pyRun.stderr).toBe(0);
    const pyReport = JSON.parse(pyRun.stdout) as unknown;
    const validReport = validateReportV1(pyReport);
    expect(validReport.valid, JSON.stringify(validReport)).toBe(true);
    if (validReport.valid) {
      expect(validReport.data.status).toBe("passed");
      expect(validReport.data.runtime.language).toBe("python");
      expect(validReport.data.summary.casesPassed).toBe(1);
    }
  });

  it("records a Cassette v1 and Report v1 in Python via `python -m evalvcr` and replays strictly in TS", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const pyReportPath = join(dir, "py-report.json");
    const pyEvalPath = join(dir, "py_record_eval.py");
    const syntheticToken = ["py-token-", "dummy_value_1234567890"].join("");

    writeFileSync(
      pyEvalPath,
      `from evalvcr import define_eval
from evalvcr.interceptors import wrap_mcp_stdio
from evalvcr.scorers import exact_match

def run_task(_inp, ctx):
    def live_mcp(payload):
        return {
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {"content": [{"type": "text", "text": "py-mcp-ok"}]},
        }

    mcp_call = wrap_mcp_stdio(
        ctx.vcr,
        live_mcp,
        provider="py-mcp",
        target="stdio://py-mcp",
    )
    mcp_resp = mcp_call(
        "tools/call",
        {
            "name": "lookup",
            "arguments": {
                "scale": 1.0,
                "zeroFloat": 0.0,
                "negZero": -0.0,
                "empty": "",
                "zeroInt": 0,
                "boolFalse": False,
                "\\uffff": "bmp",
                "\\U00010437": "astral",
                "cl\\u00e9": "fr",
            },
        },
        request_id=42,
    )

    llm_resp = ctx.vcr.interact(
        "llm.chat",
        "anthropic",
        {
            "method": "POST",
            "target": "https://api.anthropic.com/v1/messages",
            "headers": {"x-api-key": "py-token-" + "dummy_value_1234567890"},
            "body": {
                "model": "claude-sonnet-4-5",
                "temperature": 0.0,
                "top_p": 1.0,
                "stream": False,
                "system": "",
                "max_tokens": 0,
                "labels": {"\\u65e5\\u672c\\u8a9e": True, "\\U00010437": 1.0},
            },
            "sdk": {
                "adapter": "anthropic",
                "model": "claude-sonnet-4-5",
                "operation": "messages.create",
            },
        },
        lambda: {
            "response": {
                "status": 200,
                "sdk": {"text": "py-llm-ok"},
            },
            "usage": {"inputTokens": 7, "outputTokens": 3, "totalTokens": 10, "costUsd": 0.0001},
        },
    )
    return f"{mcp_resp['result']['content'][0]['text']}|{llm_resp['response']['sdk']['text']}"

define_eval(
    "py-to-ts-suite",
    data=[{
        "name": "record-interop",
        "input": "start",
        "expected": "py-mcp-ok|py-llm-ok",
        "cassette": "py-to-ts",
    }],
    task=run_task,
    scorers=[exact_match()],
)
`,
      "utf8"
    );

    const pyRun = runPython([
      "-m",
      "evalvcr",
      "run",
      pyEvalPath,
      "--mode",
      "record",
      "--cassette-dir",
      cassetteDir,
      "--json",
      "--output",
      pyReportPath,
    ]);
    expect(pyRun.status, pyRun.stderr).toBe(0);

    const pyReportRaw = JSON.parse(readFileSync(pyReportPath, "utf8")) as unknown;
    const validReport = validateReportV1(pyReportRaw);
    expect(validReport.valid, JSON.stringify(validReport)).toBe(true);

    const cassettePath = join(cassetteDir, "py-to-ts.evalvcr.json");
    const pyCassetteRaw = JSON.parse(readFileSync(cassettePath, "utf8")) as unknown;
    const validCassette = validateCassetteV1(pyCassetteRaw);
    expect(validCassette.valid, JSON.stringify(validCassette)).toBe(true);
    if (validCassette.valid) {
      expect(validCassette.data.runtime.language).toBe("python");
      expect(validCassette.data.scrubbing.redactedCount).toBeGreaterThanOrEqual(1);
      expect(JSON.stringify(pyCassetteRaw)).not.toContain(syntheticToken);
      expect(JSON.stringify(pyCassetteRaw)).toContain("[REDACTED:SECRET]");
    }

    // Strict replay in TS (note: wrapMCPClient starts at id=1 whereas Python recorded id=42)
    await withVCR(
      { name: "py-to-ts", cassettePath, mode: "strict" },
      async (vcr) => {
        const mcpClient = wrapMCPClient(
          {
            callTool: async () => {
              throw new Error("live MCP must not execute in TS strict replay");
            },
          },
          vcr,
          {
            provider: "py-mcp",
            target: "stdio://py-mcp",
            transport: "stdio",
          }
        );

        const mcpRes = await mcpClient.callTool({
          name: "lookup",
          arguments: {
            scale: 1.0,
            zeroFloat: 0.0,
            negZero: -0,
            empty: "",
            zeroInt: 0,
            boolFalse: false,
            "\uffff": "bmp",
            "\ud801\udc37": "astral",
            "clé": "fr",
          },
        });
        expect(mcpRes).toEqual({
          content: [{ type: "text", text: "py-mcp-ok" }],
        });

        const llmRes = await vcr.interact({
          kind: "llm.chat",
          provider: "anthropic",
          request: {
            method: "POST",
            target: "https://api.anthropic.com/v1/messages",
            headers: { "x-api-key": ["ts-different-", "dummy_key_1234"].join("") },
            body: {
              model: "claude-sonnet-4-5",
              temperature: 0.0,
              top_p: 1.0,
              stream: false,
              system: "",
              max_tokens: 0,
              labels: { "日本語": true, "\ud801\udc37": 1.0 },
            },
            sdk: {
              adapter: "anthropic",
              model: "claude-sonnet-4-5",
              operation: "messages.create",
            },
          },
          execute: () => {
            throw new Error("live LLM must not execute in TS strict replay");
          },
        });
        expect(llmRes.response.sdk?.text).toBe("py-llm-ok");
      }
    );

    // Negative falsy-preservation check: changing 0 -> false must trigger CassetteDriftError
    const driftVcr = new VCREngine({
      name: "py-to-ts-drift",
      cassettePath,
      mode: "strict",
    });
    await expect(
      driftVcr.interact({
        kind: "mcp.stdio",
        provider: "py-mcp",
        request: {
          method: "POST",
          target: "stdio://py-mcp",
          mcp: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "lookup",
              arguments: {
                scale: 1.0,
                zeroFloat: 0.0,
                negZero: 0,
                empty: "",
                zeroInt: false,
                boolFalse: false,
                "\uffff": "bmp",
                "\ud801\udc37": "astral",
                "clé": "fr",
              },
            },
            transport: "stdio",
          },
        },
        execute: () => ({ response: {} }),
      })
    ).rejects.toBeInstanceOf(CassetteDriftError);
  });

  it("matches TS and Python canonical JSON and SHA-256 fingerprints for integer-index and own __proto__ keys", () => {
    const rawJson = '{"10":1,"2":2,"!":5,"__proto__":{"a":1},"b":2}';
    const payload = JSON.parse(rawJson) as Record<string, unknown>;
    const tsCanonical = canonicalJson(payload);
    expect(tsCanonical).toBe('{"!":5,"10":1,"2":2,"__proto__":{"a":1},"b":2}');

    const req = {
      method: "POST" as const,
      target: "https://example.test/v1/parity",
      body: payload,
    };
    const tsFingerprint = computeFingerprint("http.fetch", "parity", req);

    const pyCheck = runPython([
      "-c",
      `import json
from evalvcr.cassette import canonical_json, compute_fingerprint
payload = json.loads(${JSON.stringify(rawJson)})
req = {"method": "POST", "target": "https://example.test/v1/parity", "body": payload}
print(json.dumps({
    "canonical": canonical_json(payload),
    "fingerprint": compute_fingerprint("http.fetch", "parity", req),
}))`,
    ]);
    expect(pyCheck.status, pyCheck.stderr).toBe(0);
    const pyOut = JSON.parse(pyCheck.stdout) as { canonical: string; fingerprint: string };
    expect(pyOut.canonical).toBe(tsCanonical);
    expect(pyOut.fingerprint).toBe(tsFingerprint);
  });

  it("migrates pre-fix cassettes via scrub --check -> --write -> --check and strictly replays in TS and Python", async () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const cassettePath = join(cassetteDir, "migration-case.evalvcr.json");
    const cliPath = resolve(repoRoot, "packages/core/dist/cli.js");
    const syntheticLongKey = ["AIza", "x".repeat(45)].join("");
    const rawTarget = "https://[REDACTED:PII]:secretpass@example.test/v1/query";
    const rawBodyJson = `{"2":2,"10":1,"__proto__":{"a":1},"note":"${syntheticLongKey}"}`;
    const rawBody = JSON.parse(rawBodyJson) as Record<string, unknown>;

    const preFixCassette = {
      schemaVersion: "evalvcr.cassette.v1",
      id: "00000000-0000-4000-8000-000000000001",
      name: "migration-case",
      createdAt: "2026-12-08T00:00:00.000Z",
      updatedAt: "2026-12-08T00:00:00.000Z",
      runtime: { language: "typescript", sdkVersion: "0.2.0" },
      scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
      interactions: [
        {
          seq: 0,
          kind: "http.fetch",
          provider: "example.test",
          fingerprint: "0".repeat(64),
          timestamp: "2026-12-08T00:00:00.000Z",
          durationMs: 1,
          request: {
            method: "POST",
            target: rawTarget,
            body: rawBody,
          },
          response: {
            status: 200,
            body: { ok: true },
          },
        },
      ],
    };
    const fsModule = await import("node:fs");
    fsModule.mkdirSync(cassetteDir, { recursive: true });
    writeFileSync(cassettePath, JSON.stringify(preFixCassette, null, 2), "utf8");

    const preCheck = spawnSync(process.execPath, [cliPath, "scrub", cassetteDir, "--check", "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(preCheck.status, preCheck.stderr).toBe(1);
    expect((JSON.parse(preCheck.stdout) as { changed: string[] }).changed).toHaveLength(1);

    const migrateWrite = spawnSync(process.execPath, [cliPath, "scrub", cassetteDir, "--write", "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(migrateWrite.status, migrateWrite.stderr).toBe(0);
    const writeSummary = JSON.parse(migrateWrite.stdout) as {
      files: Array<{ file: string; changed: boolean; redactedCount: number }>;
    };
    expect(writeSummary.files).toHaveLength(1);
    expect(writeSummary.files[0]?.changed).toBe(true);

    const migratedRaw = readFileSync(cassettePath, "utf8");
    expect(migratedRaw).not.toContain("secretpass");
    expect(migratedRaw).not.toContain(syntheticLongKey);
    expect(validateCassetteV1(JSON.parse(migratedRaw)).valid).toBe(true);

    const postCheckTs = spawnSync(process.execPath, [cliPath, "scrub", cassetteDir, "--check", "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(postCheckTs.status, postCheckTs.stderr).toBe(0);
    expect((JSON.parse(postCheckTs.stdout) as { changed: string[] }).changed).toEqual([]);

    const postCheckPy = runPython(["-m", "evalvcr", "scrub", cassetteDir, "--check", "--json"]);
    expect(postCheckPy.status, postCheckPy.stderr).toBe(0);
    expect((JSON.parse(postCheckPy.stdout) as { changed: string[] }).changed).toEqual([]);

    await withVCR({ name: "migration-case", cassettePath, mode: "strict" }, async (vcr) => {
      const replayed = await vcr.interact({
        kind: "http.fetch",
        provider: "example.test",
        request: {
          method: "POST",
          target: rawTarget,
          body: JSON.parse(rawBodyJson) as Record<string, unknown>,
        },
        execute: () => {
          throw new Error("live call must not run in strict replay");
        },
      });
      expect(replayed.response.body).toEqual({ ok: true });
    });

    const pyReplay = runPython([
      "-c",
      `import json
from evalvcr.cassette import VCREngine
vcr = VCREngine(name="migration-case", cassette_path=${JSON.stringify(cassettePath)}, mode="strict")
res = vcr.interact(
    kind="http.fetch",
    provider="example.test",
    request={"method": "POST", "target": ${JSON.stringify(rawTarget)}, "body": json.loads(${JSON.stringify(rawBodyJson)})},
    execute=lambda: (_ for _ in ()).throw(AssertionError("live call must not run")),
)
assert res["response"]["body"] == {"ok": True}, res
print("PY_MIGRATION_REPLAY_OK")`,
    ]);
    expect(pyReplay.status, pyReplay.stderr).toBe(0);
    expect(pyReplay.stdout).toContain("PY_MIGRATION_REPLAY_OK");
  });
});
