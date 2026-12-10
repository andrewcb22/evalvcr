<div align="center">

# evalvcr

**Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite.**

Record LLM, Claude Agent SDK, OpenAI, Vercel AI SDK, and MCP (`stdio` + Streamable HTTP) interactions once, scrub secrets and PII automatically before disk writes, and replay deterministically in TypeScript, Python (`pytest`), Docker, or GitHub Actions — with **zero** third-party runtime dependencies and **zero** telemetry.

[![CI](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml/badge.svg)](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/evalvcr?color=10b981)](https://www.npmjs.com/package/evalvcr)
[![PyPI](https://img.shields.io/pypi/v/evalvcr?color=3776ab)](https://pypi.org/project/evalvcr/)
[![Docker Hub](https://img.shields.io/docker/v/evalvcr/evalvcr?sort=semver&label=docker)](https://hub.docker.com/r/evalvcr/evalvcr)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17957/badge)](https://www.bestpractices.dev/projects/17957)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](https://github.com/evalvcr/evalvcr/blob/main/LICENSE)

**[Documentation](https://evalvcr.mintlify.site)** · **[Interactive Playground](https://evalvcr.vercel.app)** · **[npm](https://www.npmjs.com/package/evalvcr)** · **[PyPI](https://pypi.org/project/evalvcr/)** · **[Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr)** · **[GitHub](https://github.com/evalvcr/evalvcr)**

</div>

---

![evalvcr architecture diagram](https://raw.githubusercontent.com/evalvcr/evalvcr/main/docs/assets/evalvcr-architecture.svg)

## Why `evalvcr`?

Testing AI agents and Model Context Protocol (MCP) servers in CI breaks down when suites call live model APIs: runs turn flaky, slow, expensive, and unsafe to execute on untrusted pull requests.

`evalvcr` solves this with **open, deterministic VCR cassettes (`evalvcr.cassette.v1`)** and **structured evaluation reports (`evalvcr.report.v1`)** shared identically across TypeScript and Python:

- **Zero External Runtime Dependencies:** `evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`, `@evalvcr/playground`, and Python `evalvcr` run on Node `>= 20` and Python `>= 3.10` standard libraries alone.
- **Pre-Disk Secret & PII Scrubbing:** A deterministic 7-step ASCII scrubber redacts sensitive headers, PEM keys, database passwords, API/Bearer tokens, SSNs, Luhn-validated payment cards, and email addresses *before* writing cassettes and *before* hashing fingerprints.
- **Strict Drift Detection:** `strict` mode enforces exact `seq` ordering and canonical JSON (JCS-aligned) SHA-256 fingerprints, emitting field-level diffs when prompts, tools, or MCP parameters drift.
- **MCP + Multi-SDK Native:** Intercepts MCP Client & Server (`stdio` and Streamable HTTP JSON-RPC 2.0), Vercel AI SDK (`wrapAISDKModel`), Anthropic / Claude Agent SDK (`wrapAnthropic`, `wrapClaudeAgent`), OpenAI (`wrapOpenAI`), Google Gemini (`wrapGoogleGenAI`), and `fetch` (`createVCRFetch`), including streaming replay.
- **22 Atomic Scorers (21 Deterministic + Cached `llmJudge`):** 12 quality, tool, and budget scorers, 9 SARIF-compatible security/integrity guards, and SHA-256 cached `llmJudge`.
- **Smooth `evalite` Migration:** Ships `evalvcr/evalite-compat` and `evalvcr migrate-evalite` (`--dry-run` / `--write`).

---

## Interactive Playground

Inspect `.evalvcr.json` cassettes, trace waterfalls, strict replay drift diffs, SARIF findings, CSV exports, and SVG badges locally in your browser at **[evalvcr.vercel.app](https://evalvcr.vercel.app)** (`connect-src 'none'` — files never leave your machine):

[![evalvcr Playground — Passing Run trace waterfall across MCP, LLM, and tool spans](https://raw.githubusercontent.com/evalvcr/evalvcr/main/docs/assets/playground-passing.png)](https://evalvcr.vercel.app)

[![evalvcr Playground — Strict Replay Drift diff catching model, temperature, and tool-argument mutations](https://raw.githubusercontent.com/evalvcr/evalvcr/main/docs/assets/playground-drift.png)](https://evalvcr.vercel.app)

---

## Quick Start (TypeScript)

```bash
npm install -D evalvcr @evalvcr/scorers
```

Create `evals/agent.eval.mjs` (or `.ts` on Node `>= 22.6`). Leave `mode` unset inside `defineEval` so `--mode auto` records locally and `--mode strict` enforces CI:

```js
import { defineEval, wrapAISDKModel } from "evalvcr";
import { toolCallAccuracy, secretLeakGuard } from "@evalvcr/scorers";

// Replace with any Vercel AI SDK LanguageModel, e.g. openai("gpt-4o-mini")
const demoModel = {
  provider: "openai",
  modelId: "gpt-4o-mini",
  async doGenerate({ prompt }) {
    return {
      text: `Forecast for ${prompt}: 28C sunny.`,
      toolCalls: [{ name: "get_weather", args: { city: "Hanoi" } }],
      usage: { promptTokens: 24, completionTokens: 12, totalTokens: 36 },
      finishReason: "stop",
    };
  },
};

defineEval("weather-agent", {
  scoreThreshold: 0.8,
  data: [
    {
      name: "fetches forecast",
      input: "What is the weather in Hanoi?",
      expected: { toolCalls: [{ name: "get_weather" }] },
    },
  ],
  scorers: [toolCallAccuracy(), secretLeakGuard()],
  async task(input, ctx) {
    const model = wrapAISDKModel(demoModel, ctx.vcr);
    const res = await model.doGenerate({ prompt: input });
    return {
      text: res.text,
      toolCalls: res.toolCalls ?? [],
    };
  },
});
```

Run evaluations locally or in CI:

```bash
# Record on first run, replay on subsequent runs
npx evalvcr run ./evals --mode auto

# Enforce strict sequence + SHA-256 fingerprint matching in CI
npx evalvcr run ./evals --mode strict --threshold 0.8 --fail-on error

# Open the built-in local Web UI (SQLite on Node 22.5+, JSON fallback on Node 20)
npx evalvcr serve --host 127.0.0.1 --port 4310
```

---

## Quick Start (Docker & Python)

Run the multi-arch (`linux/amd64`, `linux/arm64`) CLI container directly:

```bash
docker run --rm -v "$(pwd):/workspace" evalvcr/evalvcr:latest run ./evals --mode strict
# Also mirrored publicly on GitHub Container Registry:
docker run --rm -v "$(pwd):/workspace" ghcr.io/evalvcr/evalvcr:latest run ./evals --mode strict
```

Or install the pure-Python companion (`>= 3.10`, zero runtime dependencies):

```bash
pip install "evalvcr[pytest]"
pytest --evalvcr-mode=strict --evalvcr-cassette-dir=.evalvcr/cassettes
```

---

## CLI Reference

```text
evalvcr run [paths...] [options]
  --format <pretty|json|sarif|markdown|junit>   Output format (default: pretty)
  --json                                  Alias for --format json
  --mode <record|replay|auto|strict>      VCR mode (default: replay)
  --threshold <0..1>                      Pass threshold override (default: 0.7)
  --fail-on <error|warning|off>           Exit non-zero on findings (default: error)
  --cassette-dir <dir>                    Cassette directory (default: .evalvcr/cassettes)
  --storage-dir <dir>                     Local SQLite/JSON storage directory (default: .evalvcr)
  --filter <pattern>                      Run suites or cases whose name contains pattern
  --no-persist                            Do not write the run to local storage
  --watch                                 Watch files and re-run on changes
  --output <file>                         Write formatted output to a file

evalvcr init [dir] [--ci] [--force] [--format pretty|json] [--json]
evalvcr diff <baseline.json> <actual.json> [--format pretty|json|markdown] [--json] [--ignore-response] [--output <file>]
evalvcr migrate-evalite [dir] [--dry-run|--write] [--native] [--format json|--json]
evalvcr serve [--host 127.0.0.1] [--port 4310] [--dir .evalvcr] [--cassette-dir <dir>]
evalvcr inspect <file.json> [--format pretty|json] [--json] [--output <file>]
evalvcr scrub <path...> [--write]
evalvcr scrub <path...> --check [--format pretty|json] [--json]
evalvcr export <report.json> --format <sarif|markdown|json|junit> [--json] [--output <file>]
evalvcr --version
```

Exit codes: `0` = passed, `1` = threshold / drift / `--fail-on` failure, `2` = invalid CLI usage, missing file, or malformed schema.

---

## Documentation & Links

- **[Documentation (Mintlify)](https://evalvcr.mintlify.site)** — [Quickstart](https://evalvcr.mintlify.site/quickstart) · [CLI](https://evalvcr.mintlify.site/cli) · [VCR Cassettes](https://evalvcr.mintlify.site/vcr-cassettes) · [MCP & SDKs](https://evalvcr.mintlify.site/mcp-and-sdks) · [Scorers](https://evalvcr.mintlify.site/scorers) · [Python](https://evalvcr.mintlify.site/python) · [GitHub Action & Neon Self-Hosting](https://evalvcr.mintlify.site/ci-and-action#optional-neon-pr-branch-storage)
- **[Interactive Playground](https://evalvcr.vercel.app)** — Inspect `.evalvcr.json` cassettes, trace waterfalls, drift diffs, and SARIF findings locally in your browser.
- **Companion Packages:** [`@evalvcr/scorers`](https://www.npmjs.com/package/@evalvcr/scorers) (22 atomic scorers & SARIF guards) · [`@evalvcr/storage-neon`](https://www.npmjs.com/package/@evalvcr/storage-neon) (self-hosted [Neon](https://neon.com) Serverless Postgres PR-branch run history)
- **[Runnable Examples](https://github.com/evalvcr/evalvcr/tree/main/examples)** · **[Contributing](https://github.com/evalvcr/evalvcr/blob/main/CONTRIBUTING.md)** · **[Security Policy](https://github.com/evalvcr/evalvcr/blob/main/SECURITY.md)** · **[Changelog](https://github.com/evalvcr/evalvcr/blob/main/CHANGELOG.md)**

## License

[MIT](https://github.com/evalvcr/evalvcr/blob/main/LICENSE) © 2026 `evalvcr` contributors
