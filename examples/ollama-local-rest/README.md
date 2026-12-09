# Ollama local REST example

Record a local Ollama `/api/chat` tool-calling turn, then replay it in CI without a GPU or a running Ollama process.

From the repository root, after `pnpm install` and `pnpm build`:

```bash
node packages/core/dist/cli.js run examples/ollama-local-rest --mode strict --cassette-dir examples/ollama-local-rest/cassettes --no-persist
```

The checked-in cassette was generated using a synthetic Ollama response, not a live model. Strict replay does not contact `127.0.0.1:11434`.

The suite sets `scoreThreshold: 1`, so a missing or incorrect `get_weather` tool call fails even when the security checks pass.

To record against a running Ollama server with `llama3.2` installed, write the live recording to a separate local directory:

```bash
node packages/core/dist/cli.js run examples/ollama-local-rest --mode record --cassette-dir .evalvcr/ollama-local
```

`OLLAMA_BASE_URL` defaults to `http://127.0.0.1:11434`. `OLLAMA_TEMPERATURE` defaults to `0`. To replay your own recording, use `--mode strict --cassette-dir .evalvcr/ollama-local --no-persist` with the same settings. Changing the prompt or temperature after recording makes strict replay fail.
