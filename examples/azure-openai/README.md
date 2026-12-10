# Azure OpenAI example

Record one Azure OpenAI `POST /openai/deployments/{deployment}/chat/completions`
tool-calling turn, then replay it in CI with no Azure credentials, no network,
and no running service.

From the repository root, after `pnpm install` and `pnpm build`:

```bash
node packages/core/dist/cli.js run examples/azure-openai --mode strict --cassette-dir examples/azure-openai/cassettes --no-persist
```

The checked-in cassette was generated using a synthetic Azure OpenAI response,
not a live deployment. Strict replay does not contact
`my-resource.openai.azure.com`.

The suite sets `scoreThreshold: 1`, so a missing or incorrect `get_weather`
tool call fails even when the security checks pass.

To record against your own deployment, write the live recording to a separate
local directory:

```bash
AZURE_OPENAI_ENDPOINT=https://YOUR-RESOURCE.openai.azure.com \
AZURE_OPENAI_DEPLOYMENT=YOUR-DEPLOYMENT \
AZURE_OPENAI_API_KEY=YOUR-KEY \
node packages/core/dist/cli.js run examples/azure-openai --mode record --cassette-dir .evalvcr/azure-openai
```

| Variable | Default | Notes |
| --- | --- | --- |
| `AZURE_OPENAI_ENDPOINT` | `https://my-resource.openai.azure.com` | Your resource endpoint. A trailing `/` is ignored. |
| `AZURE_OPENAI_DEPLOYMENT` | `gpt-4o-mini` | The deployment name, which is part of the URL path. |
| `AZURE_OPENAI_API_VERSION` | `2024-10-21` | Sent as the `api-version` query parameter. |
| `AZURE_OPENAI_API_KEY` | empty | Sent as the `api-key` header. Only needed for `--mode record`. |
| `AZURE_OPENAI_TEMPERATURE` | `0` | Sent in the request body. |

To replay your own recording, use
`--mode strict --cassette-dir .evalvcr/azure-openai --no-persist` with the same
settings. Changing the endpoint, deployment, API version, prompt, or temperature
after recording makes strict replay fail, because the request fingerprint
includes the URL and body.

Azure authenticates with an `api-key` header instead of `Authorization: Bearer`.
`evalvcr` scrubs `api-key` before writing the cassette, so the key never lands
in the file, and strict replay never sends network requests.
