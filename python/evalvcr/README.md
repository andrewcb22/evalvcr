# `evalvcr` (Python Companion)

Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite — pure Python (`>= 3.10`, zero required external runtime dependencies) with an optional `pytest11` plugin.

Shares exact byte-level `evalvcr.cassette.v1` and `evalvcr.report.v1` camelCase + JCS canonical JSON + SHA-256 parity with the TypeScript `evalvcr` packages so cassettes recorded in TypeScript replay strictly in Python and vice versa.

## Installation

```bash
pip install evalvcr
# With optional pytest plugin support:
pip install "evalvcr[pytest]"
```

## Quick Start (`pytest`)

Leave `mode` unset on the marker so `--evalvcr-mode=auto` records locally and `--evalvcr-mode=strict` enforces CI:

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

```bash
pytest --evalvcr-mode=auto --evalvcr-cassette-dir=.evalvcr/cassettes
pytest --evalvcr-mode=strict --evalvcr-cassette-dir=.evalvcr/cassettes
```

## CLI

```bash
evalvcr --version
python -m evalvcr --help
python -m evalvcr run ./evals --mode strict
python -m evalvcr inspect .evalvcr/cassettes/demo.evalvcr.json
python -m evalvcr scrub .evalvcr/cassettes/demo.evalvcr.json --check
python -m evalvcr scrub .evalvcr/cassettes/demo.evalvcr.json --write
python -m evalvcr init ./my-eval --ci
python -m evalvcr diff baseline.evalvcr.json actual.evalvcr.json --format pretty
```

The package exports 22 scorers (12 quality/tool/budget, 9 security/integrity guards including `ssrf_url_guard`, and cached `llm_judge`) plus sync/async interceptors (`wrap_client`, `wrap_google_genai`, `wrap_http_call`, `wrap_async_http_client` for `httpx.AsyncClient` streaming, `wrap_mcp_stdio`, and `wrap_mcp_http`). `--check` exits `1` when secrets or stale fingerprints remain.

## Links

- [Python & pytest Documentation](https://evalvcr.mintlify.site/python)
- [Interactive Playground](https://evalvcr.vercel.app)
- [TypeScript npm Package](https://www.npmjs.com/package/evalvcr)
- [Docker Hub Image](https://hub.docker.com/r/evalvcr/evalvcr)
- [GitHub Repository](https://github.com/evalvcr/evalvcr)

## License

MIT — see [LICENSE](https://github.com/evalvcr/evalvcr/blob/main/LICENSE)
