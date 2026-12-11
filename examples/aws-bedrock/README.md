# AWS Bedrock Converse example

Record one AWS Bedrock `POST /model/{modelId}/converse` tool-use turn, then
replay it in CI with no AWS credentials, no network, and no `@aws-sdk/*`
dependency.

From the repository root, after `pnpm install` and `pnpm build`:

```bash
node packages/core/dist/cli.js run examples/aws-bedrock --mode strict --cassette-dir examples/aws-bedrock/cassettes --no-persist
```

The checked-in cassette was generated using a synthetic Bedrock Converse
response (`toolUse` content block, `stopReason: "tool_use"`), not a live model
call. Strict replay does not contact `bedrock-runtime.*.amazonaws.com`.

The suite sets `scoreThreshold: 1`, so a missing or incorrect `get_weather`
tool call fails even when the security checks pass.

## Recording against your own account

A live recording needs model access for `BEDROCK_MODEL_ID` in `AWS_REGION` and
one of these credential sets:

- a Bedrock API key in `AWS_BEARER_TOKEN_BEDROCK` (sent as `Authorization: Bearer ...`), or
- `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, plus `AWS_SESSION_TOKEN` for
  temporary credentials. The example signs the request with Signature Version 4
  using `node:crypto`.

Write the live recording to a separate local directory:

```bash
AWS_REGION=us-east-1 \
AWS_BEARER_TOKEN_BEDROCK=YOUR-API-KEY \
BEDROCK_MODEL_ID=us.anthropic.claude-3-5-haiku-20241022-v1:0 \
node packages/core/dist/cli.js run examples/aws-bedrock --mode record --cassette-dir .evalvcr/aws-bedrock
```

| Variable | Default | Notes |
| --- | --- | --- |
| `AWS_REGION` | `us-east-1` | Part of the `bedrock-runtime.{region}.amazonaws.com` host. |
| `BEDROCK_MODEL_ID` | `anthropic.claude-3-5-haiku-20241022-v1:0` | URL-encoded into the path (`:` becomes `%3A`). A live recording in `us-east-1` needs the `us.` inference profile ID, as in the command above. Replay keeps the default, which matches the committed cassette. |
| `BEDROCK_TEMPERATURE` | `0` | Sent as `inferenceConfig.temperature`. |
| `AWS_BEARER_TOKEN_BEDROCK` | empty | Bedrock API key. Used instead of SigV4 when set. Only needed for `--mode record`. |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` | empty | SigV4 credentials. Only needed for `--mode record`. |

To replay your own recording, use
`--mode strict --cassette-dir .evalvcr/aws-bedrock --no-persist` with the same
settings. Changing the region, model ID, prompt, tool config, or temperature
after recording makes strict replay fail, because the request fingerprint
includes the URL and body.

`evalvcr` scrubs `Authorization` and `X-Amz-Security-Token` before writing the
cassette (the checked-in file shows them as `[REDACTED:SECRET]`), and headers
are not part of the fingerprint, so rotated keys or session tokens still
replay. `X-Amz-Date` stays in the file. It is not secret.
