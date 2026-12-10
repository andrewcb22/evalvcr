<div align="center">

# evalvcr

**Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite.**

Record LLM, Claude Agent SDK, OpenAI, Vercel AI SDK, and MCP (`stdio` + Streamable HTTP) interactions once, scrub secrets and PII automatically before disk writes, and replay deterministically in TypeScript, Python (`pytest`), Docker, or GitHub Actions — with **zero** third-party runtime dependencies and **zero** telemetry.

[![CI](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml/badge.svg)](https://github.com/evalvcr/evalvcr/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/evalvcr?color=10b981)](https://www.npmjs.com/package/evalvcr)
[![PyPI](https://img.shields.io/pypi/v/evalvcr?color=3776ab)](https://pypi.org/project/evalvcr/)
[![Docker Hub](https://img.shields.io/docker/v/evalvcr/evalvcr?sort=semver&label=docker)](https://hub.docker.com/r/evalvcr/evalvcr)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17957/badge)](https://www.bestpractices.dev/projects/17957)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**[Documentation](https://evalvcr.mintlify.site)** · **[Interactive Playground](https://evalvcr.vercel.app)** · **[npm](https://www.npmjs.com/package/evalvcr)** · **[PyPI](https://pypi.org/project/evalvcr/)** · **[Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr)** · **[Good First Issues](https://github.com/evalvcr/evalvcr/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)**

</div>

---

![evalvcr architecture diagram](docs/assets/evalvcr-architecture.svg)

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

Inspect `.evalvcr.json` cassettes, trace waterfalls, strict replay drift diffs, SARIF findings, CSV exports, and SVG badges directly in your browser at **[evalvcr.vercel.app](https://evalvcr.vercel.app)** (`connect-src 'none'` — files never leave your machine):

[![evalvcr Playground — Passing Run trace waterfall across MCP, LLM, and tool spans](docs/assets/playground-passing.png)](https://evalvcr.vercel.app)

*Split-pane trace waterfall (`Passing Run`) showing nested `eval → mcp → llm → tool` spans, token/latency telemetry, syntax-highlighted JSON payload inspection, and one-click CSV export.*

[![evalvcr Playground — Strict Replay Drift diff catching model, temperature, and tool-argument mutations](docs/assets/playground-drift.png)](https://evalvcr.vercel.app)

*Cross-language (`typescript → python`) strict replay drift viewer pinpointing canonical JCS SHA-256 mismatches, mutated tool arguments (`amountUsd: 49 → 490`), and unexpected HTTP calls.*

---

## Feature Comparison

| Capability | `evalvcr` | `evalite` | `mcp-evals` | `vitest-evals` |
| :--- | :---: | :---: | :---: | :---: |
| Deterministic VCR Cassette Replay (`record`/`replay`/`auto`/`strict`) | Yes | No | No | No |
| Pre-disk Secret & PII Scrubbing | Yes (7-step) | No | No | No |
| MCP `stdio` + Streamable HTTP JSON-RPC 2.0 Replay | Yes | No | Partial (live LLM) | No |
| Claude Agent SDK + Anthropic + OpenAI + Vercel AI SDK | Yes | AI SDK focus | MCP only | Custom |
| Local Zero-Config SQLite / JSON UI (`evalvcr serve`) | Yes | Yes (Vitest UI) | No | No |
| Built-in Security & Integrity Guard Scorers + SARIF 2.1.0 | Yes | No | No | No |
| Cross-Language Python + `pytest` Companion (Same Schemas) | Yes | No | No | No |
| `evalite` Compatibility Layer & CLI Migrator | Yes | Native | No | No |

---

## Quick Start (TypeScript)

```bash
npm install -D evalvcr @evalvcr/scorers
```

Or clone this repository and run the offline MCP + LLM demo right away (no API keys required):

```bash
git clone https://github.com/evalvcr/evalvcr.git
cd evalvcr && pnpm install && pnpm build && pnpm demo
```

```text
evalvcr PASSED (mode=strict, threshold=0.7, duration=10.4ms)
Suites: 1/1 passed | Cases: 2/2 passed | Avg Score: 100.0% | Pass Rate: 100.0%

  [PASS] support-agent-mcp (examples/ts-agent-eval/agent.eval.mjs, avg=100.0%)
    ✓ refund-lookup-and-reply — score 100.0%
    ✓ general-policy-reply — score 100.0%
```

See [`examples/`](examples/) for runnable TypeScript and Python (`pytest`) demos.

Create `evals/agent.eval.mjs` (or `.ts` on Node `>= 22.6`). Leave `mode` unset inside `defineEval` so `--mode auto` records locally and `--mode strict` enforces CI without overriding CLI flags:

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

## Quick Start (Python & `pytest`)

`python/evalvcr` requires only Python `>= 3.10` stdlib (`pytest` is optional):

```bash
pip install "evalvcr[pytest]"
# Or pure stdlib without pytest:
pip install evalvcr
```

Omit `mode` from `@pytest.mark.evalvcr(...)` so `--evalvcr-mode=auto` records locally and `--evalvcr-mode=strict` enforces CI:

```python
import pytest
from evalvcr import CassetteVCR, exact_match


@pytest.mark.evalvcr(cassette="weather-agent")
def test_agent_replay(evalvcr_cassette: CassetteVCR) -> None:
    interaction = evalvcr_cassette.interact(
        kind="llm.chat",
        provider="anthropic",
        request={"method": "POST", "target": "/v1/messages", "body": {"prompt": "hi"}},
        execute=lambda: {"response": {"status": 200, "sdk": {"text": "hello"}}},
    )
    res = exact_match()({"output": interaction["response"]["sdk"]["text"], "expected": "hello"})
    assert res["score"] == 1.0
```

Run via `pytest` (for `@pytest.mark.evalvcr` tests) or `python -m evalvcr run` (for `define_eval` suites):

```bash
# Record once locally, then enforce strict replay in CI
pytest --evalvcr-mode=auto --evalvcr-cassette-dir=.evalvcr/cassettes
pytest --evalvcr-mode=strict --evalvcr-cassette-dir=.evalvcr/cassettes

# Or execute define_eval() suites directly via CLI
python -m evalvcr run ./evals --mode strict
```

Cassettes recorded in TypeScript replay strictly in Python and vice versa with identical JCS canonical JSON + SHA-256 fingerprints.

---

## CLI & Docker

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

Run via the official multi-arch (`linux/amd64`, `linux/arm64`) non-root container image on [Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr) (also mirrored publicly on [GHCR](https://github.com/evalvcr/evalvcr/pkgs/container/evalvcr)):

```bash
docker run --rm -v "$(pwd):/workspace" evalvcr/evalvcr:latest run ./evals --mode strict
# Or from GitHub Container Registry:
docker run --rm -v "$(pwd):/workspace" ghcr.io/evalvcr/evalvcr:latest run ./evals --mode strict
```

Exit codes: `0` = passed, `1` = evaluation threshold / drift / `--fail-on` failure, `2` = invalid CLI usage, missing file, or malformed schema (concise error on `stderr`, no stack trace).

---

## Packages & Integrations

| Component | Package / Path | Registry / Link | Purpose |
| :--- | :--- | :--- | :--- |
| Core Engine & CLI | `evalvcr` (`packages/core`) | [npm](https://www.npmjs.com/package/evalvcr) | VCR engine, 7-step scrubber, runner, interceptors, storage, local Web UI, CLI |
| Atomic Scorers | `@evalvcr/scorers` (`packages/scorers`) | [npm](https://www.npmjs.com/package/@evalvcr/scorers) | 22 scorers (12 quality/tool/budget, 9 SARIF security/integrity guards, cached `llmJudge`) |
| Neon Adapter | `@evalvcr/storage-neon` (`packages/storage-neon`) | [npm](https://www.npmjs.com/package/@evalvcr/storage-neon) | Optional [Neon](https://neon.com) Postgres PR-branch evaluation run history storage |
| Python SDK | `evalvcr` (`python/evalvcr`) | [PyPI](https://pypi.org/project/evalvcr/) | Pure-Python stdlib VCR engine, scorers, CLI, and `pytest11` plugin |
| Playground | `@evalvcr/playground` (`apps/playground`) | [Live App](https://evalvcr.vercel.app) | Browser-isolated (`connect-src 'none'`) trace waterfall, drift diff, security findings, CSV/Markdown/SVG studio |
| GitHub Action | `action.yml` (`action/`) | [Source](action.yml) | Composite action writing Step Summary, SARIF 2.1.0, outputs, and opt-in sticky PR comments |
| Container | `Dockerfile` | [Docker Hub](https://hub.docker.com/r/evalvcr/evalvcr) | Multi-arch `node:22-alpine` non-root CLI image |

---

## GitHub Action

```yaml
name: AI Evals
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  evalvcr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: evalvcr/evalvcr@v0.2.1
        with:
          paths: ./evals
          mode: strict
          threshold: "0.8"
          fail-on: error
          comment: "true"
```

---

## Documentation

Full guides are live at **[evalvcr.mintlify.site](https://evalvcr.mintlify.site)** and maintained under [`docs/`](docs/):

- [Introduction](https://evalvcr.mintlify.site/index)
- [Quickstart](https://evalvcr.mintlify.site/quickstart)
- [CLI Reference](https://evalvcr.mintlify.site/cli)
- [VCR Cassettes & Scrubbing](https://evalvcr.mintlify.site/vcr-cassettes)
- [MCP & SDK Interceptors](https://evalvcr.mintlify.site/mcp-and-sdks)
- [Scorers & Security Guards](https://evalvcr.mintlify.site/scorers)
- [Python & pytest Companion](https://evalvcr.mintlify.site/python)
- [GitHub Action & CI](https://evalvcr.mintlify.site/ci-and-action) (including [Self-Hosting Run History with Neon](https://evalvcr.mintlify.site/ci-and-action#optional-neon-pr-branch-storage))
- [Migrating from Evalite](https://evalvcr.mintlify.site/migration-evalite)

---

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, writing new scorers, and maintaining TS/Python schema parity. Security disclosures follow [SECURITY.md](SECURITY.md), and releases are tracked in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE) © 2026 `evalvcr` contributors
