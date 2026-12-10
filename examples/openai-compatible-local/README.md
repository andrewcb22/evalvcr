# OpenAI-compatible local server example

Record one `POST /chat/completions` tool-calling turn against a local
OpenAI-compatible server (vLLM, llama.cpp, or LM Studio), then replay it in CI
without a GPU or a running server.

From the repository root, after `pnpm install` and `pnpm build`:

```bash
node packages/core/dist/cli.js run examples/openai-compatible-local --mode strict --cassette-dir examples/openai-compatible-local/cassettes --no-persist
```

The checked-in cassette was generated using a synthetic OpenAI-compatible
response, not a live model. Strict replay does not contact `127.0.0.1:8000`.

The suite sets `scoreThreshold: 1`, so a missing or incorrect `get_weather`
tool call fails even when the security checks pass.

To record against a running local server, write the live recording to a
separate local directory:

```bash
node packages/core/dist/cli.js run examples/openai-compatible-local --mode record --cassette-dir .evalvcr/openai-compatible-local
```

`OPENAI_BASE_URL` defaults to `http://127.0.0.1:8000/v1`.
`OPENAI_MODEL` defaults to `qwen2.5-7b-instruct` — set it to whatever model
name your server exposes (vLLM serves the model name passed to
`--served-model-name`, llama.cpp serves the loaded model file's name, LM
Studio serves the model identifier shown in its UI). `OPENAI_TEMPERATURE`
defaults to `0`. To replay your own recording, use
`--mode strict --cassette-dir .evalvcr/openai-compatible-local --no-persist`
with the same settings. Changing the prompt, model, or temperature after
recording makes strict replay fail.

The example sends no `Authorization` header: vLLM, llama.cpp, and LM Studio all
accept unauthenticated local requests by default. If your server enforces an API
key, add a valid `Authorization: Bearer ...` header during `--mode record`
(`evalvcr` scrubs it before writing the cassette); strict replay never sends
network requests.
