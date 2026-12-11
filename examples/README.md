# Runnable `evalvcr` Examples

Self-contained examples that run 100% offline with zero API keys.

## 1. TypeScript MCP + LLM Strict Replay Demo

From the repository root:

```bash
pnpm install
pnpm build
pnpm demo
```

This runs `examples/ts-agent-eval/agent.eval.mjs` in `--mode strict` against the checked-in `.evalvcr.json` cassettes under `examples/ts-agent-eval/cassettes/` (writing local run history to `.evalvcr/demo`), verifying exact JCS SHA-256 fingerprints, `toolCallAccuracy`, `toolCallOrder`, `secretLeakGuard`, `piiLeakGuard`, and `latencyBudget`.

To re-record the demo cassettes locally:

```bash
node packages/core/dist/cli.js run examples/ts-agent-eval --mode record --cassette-dir examples/ts-agent-eval/cassettes --storage-dir .evalvcr/demo
```

## 2. Python Offline & Cross-Language Replay Demo

Includes both a standalone stdlib replay test and a `pytest` test that strictly replays the TypeScript MCP + LLM cassette (`support-agent-mcp--refund-lookup-and-reply.evalvcr.json`):

**macOS / Linux (bash / zsh):**

```bash
PYTHONPATH=python/evalvcr/src python examples/python-pytest/test_support_agent.py
PYTHONPATH=python/evalvcr/src pytest -p evalvcr.pytest_plugin examples/python-pytest/test_support_agent.py -v
```

**Windows (PowerShell):**

```powershell
$env:PYTHONPATH = "python/evalvcr/src"
python examples/python-pytest/test_support_agent.py
pytest -p evalvcr.pytest_plugin examples/python-pytest/test_support_agent.py -v
```

*(When installed via `pip install "evalvcr[pytest]"` or `pip install -e "./python/evalvcr[pytest]"`, pytest auto-loads the `evalvcr` plugin without `-p evalvcr.pytest_plugin`.)*

## 3. Ollama local REST replay

`examples/ollama-local-rest` records one Ollama `/api/chat` tool-calling turn and replays it with no Ollama process and no GPU:

```bash
pnpm build
node packages/core/dist/cli.js run examples/ollama-local-rest --mode strict --cassette-dir examples/ollama-local-rest/cassettes --no-persist
```

## 4. OpenAI-compatible local server replay

`examples/openai-compatible-local` records one `POST /chat/completions` tool-calling turn against a local OpenAI-compatible server (vLLM, llama.cpp, or LM Studio) and replays it with no server and no GPU:

```bash
pnpm build
node packages/core/dist/cli.js run examples/openai-compatible-local --mode strict --cassette-dir examples/openai-compatible-local/cassettes --no-persist
```

## 5. Azure OpenAI replay

`examples/azure-openai` records one Azure OpenAI `chat/completions` tool-calling turn (deployment in the URL path, `api-version` query parameter, `api-key` header) and replays it with no Azure credentials and no network:

```bash
pnpm build
node packages/core/dist/cli.js run examples/azure-openai --mode strict --cassette-dir examples/azure-openai/cassettes --no-persist
```

## 6. AWS Bedrock Converse replay

`examples/aws-bedrock` records one AWS Bedrock Converse `toolUse` turn (model ID in the URL path, Bedrock API key or SigV4 signed with `node:crypto`, no `@aws-sdk/*`) and replays it with no AWS credentials and no network:

```bash
pnpm build
node packages/core/dist/cli.js run examples/aws-bedrock --mode strict --cassette-dir examples/aws-bedrock/cassettes --no-persist
```
