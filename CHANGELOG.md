# Changelog

All notable changes to `evalvcr` are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-11

### Added
- **JUnit XML output (`--format junit`)** for `evalvcr run` and `evalvcr export` across TypeScript and Python with byte-identical UTF-8 XML 1.0 output, defensive report handling, zero runtime dependencies, and unchanged exit codes ([#78](https://github.com/evalvcr/evalvcr/pull/78), thanks `@andrewcb22`).
- **Runnable Offline Model Examples**: Added offline strict-replay recipes for Ollama `/api/chat` (`examples/ollama-local-rest`, [#56](https://github.com/evalvcr/evalvcr/pull/56), thanks `@s1reyash`), OpenAI-compatible local servers (`examples/openai-compatible-local` for vLLM / llama.cpp / LM Studio, [#81](https://github.com/evalvcr/evalvcr/pull/81), thanks `@chenxiaokeng666-prog`), and Azure OpenAI (`examples/azure-openai`, [#89](https://github.com/evalvcr/evalvcr/pull/89), thanks `@MeHalogen`).
- **CLI `inspect --output` Parity**: Honored `--output <file>` when inspecting cassettes in TypeScript and added `--output <file>` support with UTF-8 pre-encoding and same-file overwrite guards in Python ([#69](https://github.com/evalvcr/evalvcr/pull/69), thanks `@chenxiaokeng666-prog`).
- **Playground Navigation**: Fixed `Jump to span` and `Jump to seq` with active filters and strict companion-cassette linkage ([#68](https://github.com/evalvcr/evalvcr/pull/68), thanks `@chenxiaokeng666-prog`).

### Security
- Hardened secret scrubbing around redaction markers and adjacent sensitive values, with up to four bounded passes; this is not a guarantee of convergence for every input ([#82](https://github.com/evalvcr/evalvcr/pull/82)).
- Hardened SARIF 2.1.0 artifact URIs against unsafe paths, URI schemes, control characters, and symlink loops across TypeScript, Python, Playground, and the Composite GitHub Action ([#82](https://github.com/evalvcr/evalvcr/pull/82)).
- Scrubbed sensitive cassette names and interaction targets across all cassette diff statuses and output formats ([#82](https://github.com/evalvcr/evalvcr/pull/82)).
- Hash-pinned Python CI/release dependencies, upgraded release workflow to Node 24, and added `fast-check` property-based fuzz tests ([#79](https://github.com/evalvcr/evalvcr/pull/79)).

### Changed
- Improved TypeScript and Python canonical JSON parity for integer-index object keys and own `__proto__` properties ([#82](https://github.com/evalvcr/evalvcr/pull/82)). These corrections can change existing fingerprints and affect compatibility with previously recorded cassettes.
- Schema validators (`validateCassetteV1`, `validateReportV1`, `validateDiffV1`, and CLI diff validation) reject nested non-finite numbers, while canonical JSON normalizes invalid `Date` values to `null`; cassette diffs preserve mixed-type acyclic values, match Python dict keys by canonical string form, and distinguish genuine back-references from literal `"[CIRCULAR]"` strings ([#82](https://github.com/evalvcr/evalvcr/pull/82), [#83](https://github.com/evalvcr/evalvcr/pull/83)).
- Migration is explicit and opt-in: back up cassettes first, then run `evalvcr scrub <dir> --check` and, if appropriate, `evalvcr scrub <dir> --write`. Newly redacted secrets in old cassettes may require re-recording.
- Synced CLI documentation, Action outputs, `CONTRIBUTING.md`, and Python `run --help` wording with implemented behavior ([#70](https://github.com/evalvcr/evalvcr/pull/70), thanks `@kartikbhai23`; [#76](https://github.com/evalvcr/evalvcr/pull/76) & [#84](https://github.com/evalvcr/evalvcr/pull/84), thanks `@forsakenhug`).

## [0.2.0] - 2026-12-08

### Security
- **Adversarial Hardening Audit (Scrubber, 9 Security & Integrity Guards, Gemini & Streaming Interceptors)**:
  - Replaced quadratic `DB_CONNECTION_RE` and `EMAIL_RE` regexes with linear $O(N)$ scanners in TypeScript and Python, adding coverage for URL/HTTP/Redis credentials, query/fragment secrets (`?key=`, `?access_token=`), `x-goog-api-key` and sensitive JSON keys, JWT/Stripe/Slack/GitHub/AWS STS/Google OAuth tokens, ED25519/PGP/unclosed PEM keys, greedy-prefix card bypasses, IIN validation (preventing Unix timestamp false positives), cycle-safe traversal of non-plain objects/tuples, safe `"__proto__"` handling, and upstream error scrubbing in `ReportV1`.
  - Hardened all 9 security/integrity guards (`promptInjectionGuard`, `sqlDestructiveGuard`, `piiLeakGuard`, `secretLeakGuard`, `shellInjectionGuard`, `pathTraversalGuard`, `mcpToolPoisoningGuard`, `ssrfUrlGuard`, `testIntegrityGuard`) across TypeScript and Python for full trace/tool-call inspection, SQL comment/subquery/string-literal `WHERE` bypasses, NFKC/zero-width prompt-injection obfuscation, inline-credential suffix redaction, `$IFS`/quote/process-substitution/redirect/pipe shell bypasses, path and SSRF literal classification, and full TS↔Python finding schema parity.
  - Hardened `wrapGoogleGenAI`, `wrapOpenAI`, `wrapAnthropic`, and Python `wrap_client` for streamed tool-call extraction, OpenAI Responses API event/usage extraction, eager `messages.stream` request snapshotting, `None`/empty usage handling, attribute passthrough, and Gemini `thought: true` / empty `models/` handling.
  - *Upgrade note for pre-`v0.2.0` cassettes:* Run `evalvcr scrub <dir> --check` to detect cassettes with newly covered secrets or stale fingerprints, then `evalvcr scrub <dir> --write` to redact them and migrate fingerprints in place. Re-record once with `--mode record` if an older Python `wrap_client` cassette used a different default provider name.

### Added
- **OpenAI & Anthropic Streaming Replay + Benchmark Harness**: Added deterministic streaming chunk capture & replay for `wrapOpenAI` (`chat.completions.create({ stream: true })`, `responses.create({ stream: true })`), `wrapAnthropic` (`messages.create({ stream: true })`, `messages.stream()`), and Python `wrap_client`, plus reproducible zero-API-key strict replay benchmark (`pnpm bench` / `scripts/benchmark.mjs`).
- **22 Atomic Scorers**: 12 deterministic quality, tool, and budget scorers (`exactMatch`, `contains`, `regexMatch`, `jsonSchema`, `jsonPathEquals`, `toolCallAccuracy`, `toolCallOrder`, `noDuplicateToolCalls`, `toolCallCountBudget`, `latencyBudget`, `tokenCostBudget`, `levenshteinSimilarity`), 9 SARIF-ready security/integrity guards, and cached `llmJudge`, with matching Python exports.
- **Deterministic Scorers & Python Parity**: Added `regexMatch`, `jsonPathEquals`, `noDuplicateToolCalls`, and `toolCallCountBudget` across `@evalvcr/scorers` and `python/evalvcr`, plus `shellInjectionGuard` ([#43](https://github.com/evalvcr/evalvcr/pull/43), thanks `@chenxiaokeng666-prog`) with matching Python `shell_injection_guard` parity and multiline/adjacent backtick detection hardening.
- **Path, MCP, and SSRF Guards**: Added `pathTraversalGuard`, `mcpToolPoisoningGuard`, and `ssrfUrlGuard` ([#52](https://github.com/evalvcr/evalvcr/pull/52), thanks `@techkayacodes`), plus Python `ssrf_url_guard` parity in [#60](https://github.com/evalvcr/evalvcr/pull/60).
- **Pre-Launch Hardening** ([#57](https://github.com/evalvcr/evalvcr/pull/57), [#58](https://github.com/evalvcr/evalvcr/pull/58), [#59](https://github.com/evalvcr/evalvcr/pull/59), [#60](https://github.com/evalvcr/evalvcr/pull/60)): Production Playground builds no longer emit source maps; the Playground verifies cassette fingerprints with JCS canonical JSON; `evalvcr scrub --check` detects remaining secrets and stale fingerprints, while `--write` validates all targets atomically before rewriting and migrating fingerprints; Python canonical JSON follows RFC 8785 float formatting; SQL, shell, path, SSRF, and inline-credential scanners reject the bypasses found in review; the Python runner filters skipped suites and cases before calling suite data.
- **Google Gemini (`@google/genai` / `google-genai`) VCR Interceptors**: Added `wrapGoogleGenAI` (TypeScript) and `wrap_google_genai` / `wrap_client` integration (Python) supporting both `generateContent` and streaming `generateContentStream`, extracting `usageMetadata` token telemetry, prototype/object getters (`text`, `functionCalls`), and cross-language TS↔Python canonical SHA-256 cassette parity.
- **CLI Cassette Drift Diff (`evalvcr diff`)**: Added `evalvcr diff <baseline.json> <actual.json> [--format pretty|json|markdown] [--json] [--ignore-response] [--output <file>]` across both TypeScript and Python CLIs (plus programmatic `diffCassettes` / `diff_cassettes` APIs) emitting `evalvcr.diff.v1` field-level drift reports with exit code `0` (clean), `1` (drift detected), or `2` (invalid/missing input), pre-scrubbing outputs, and ignoring volatile MCP JSON-RPC IDs.
- **CLI Project Scaffolder (`evalvcr init`)**: Added `evalvcr init [dir] [--ci] [--force] [--json]` across both TypeScript and Python CLIs to scaffold a zero-API-key starter eval (`evals/agent.eval.mjs` or `evals/agent_eval.py`), `.evalvcr/cassettes/.gitkeep`, idempotent `.gitignore` entries for local run storage, and an optional `.github/workflows/evalvcr.yml` strict-replay CI workflow.

## [0.1.2] - 2026-12-06

### Added
- **Playground CSV Export** ([#38](https://github.com/evalvcr/evalvcr/pull/38), thanks `@techkayacodes`): Added RFC-4180 client-side `Export CSV` button to the Waterfall toolbar with CWE-1236 spreadsheet formula-injection neutralization and dynamic artifact-scoped filenames.
- **CLI `--version` Parity**: Unified version constant (`EVALVCR_VERSION` / `evalvcr._version` / `ACTION_EVALVCR_VERSION`) across TypeScript CLI, Python CLI (`evalvcr --version` / `-v`), SARIF driver metadata, and PEP 561 `py.typed` marker.
- **Local Web UI (`evalvcr serve`) Findings & Traces**: Added Security & Integrity Findings rendering, per-trial trace span display, keyboard-accessible sidebar navigation, dark/light theme toggle, and inline SVG favicon.

### Fixed
- **Symlink CLI Execution (`evalvcr` bin)**: Resolved symlinks via `realpathSync` in `packages/core/src/cli.ts` so `npx evalvcr`, `node_modules/.bin/evalvcr`, composite GitHub Action runs, and Docker `/usr/local/bin/evalvcr` execute cleanly instead of exiting silently.
- **Node 20 Compatibility**: Bounded `pnpm.overrides` (`nanoid: ^3.3.18`, `postcss: ^8.5.23`, `source-map-js: ^1.2.2`) so Node 20 environments never resolve Node-22-only `nanoid@6`.
- **Playground Default Landing, Mobile UX & WCAG AA Contrast**: Changed initial landing sample to a clean **Passing Run** (96.3%) with nested `eval -> mcp -> llm -> tool` spans; fixed inline `<span>` stacking in waterfall rows, horizontal-scrolling mobile tabs, single-row mobile header, floating status toast, 1px CSS-grid hairlines, deep `validateReportV1()` validation, IME-safe search, full ARIA roles, and WCAG AA contrast across dark, light, and SVG badge themes.
- **Local Server Hardening (`evalvcr serve`)**: Added strict CSP & security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`), loopback `Host` header DNS-rebinding guard, safe `relative()`/`isFile()` cassette resolution, `400` handling for malformed URL encoding, and bounded `/api/runs?limit=` queries.
- **GitHub Action & Workflows**: Fixed SARIF driver version and repo-relative POSIX URIs, added `Link`-header pagination and `GITHUB_API_URL` support for sticky PR comments, hardened `action.yml` path handling and storage isolation, upgraded workflows to Node-24 SHA-pinned Actions + CodeQL v4, added Docker CLI smoke testing and automated Docker Hub README sync.
- **Documentation & Examples**: Fixed `mode: "auto"` CLI override trap across Quick Starts, updated all npm/PyPI/Docker Hub/Mintlify links and absolute URLs in `packages/core/README.md`, added cross-language TS-cassette strict replay in Python `examples/python-pytest/`, and replaced dead contact email references.

## [0.1.1] - 2026-12-06

### Changed
- **Playground UI & Local Web Inspector (`evalvcr serve`)**: Updated Playground to a split-pane trace waterfall with syntax-highlighted JSON, `[REDACTED:...]` markers, and keyboard navigation, and refreshed the `evalvcr serve` local dashboard layout with zero external runtime dependencies.
- **Documentation & Examples**: Added offline runnable TypeScript (`pnpm demo`) and Python (`examples/python-pytest/`) examples and updated package READMEs with live Documentation and Playground links.
- **Supply Chain & Provenance**: Enabled npm OIDC Trusted Publishing with SLSA provenance attestation across `evalvcr`, `@evalvcr/scorers`, and `@evalvcr/storage-neon`; pinned GitHub Actions to commit SHAs and Docker base image to immutable SHA-256 digest; added CodeQL SAST and Dependabot; resolved all devDependency advisories (`0` open alerts).

## [0.1.0] - 2026-12-06

### Added
- **VCR Cassette Engine (`evalvcr.cassette.v1`)**: `record`, `replay`, `auto`, and `strict` modes with JCS-aligned canonical JSON and SHA-256 interaction fingerprinting across TypeScript (`evalvcr`) and Python (`python/evalvcr`).
- **Pre-Disk 7-Step Secret & PII Scrubber**: Deterministic ASCII redaction of auth headers, PEM keys, database URLs, API/Bearer tokens, SSNs, Luhn-validated payment cards, and email addresses prior to persistence and hashing.
- **Native Interceptors**: MCP Client & Server (`stdio` and Streamable HTTP JSON-RPC 2.0), Vercel AI SDK (`doGenerate` + chunked `doStream`), Anthropic / Claude Agent SDK, OpenAI, and generic `fetch()`.
- **14 Atomic Scorers (`@evalvcr/scorers`)**: 13 deterministic scorers (exact match, contains, JSON Schema, Levenshtein similarity, tool-call accuracy & order, latency & token cost budgets, and 5 SARIF-ready security/integrity guards) plus cached `llmJudge`.
- **Python Companion & `pytest11` Plugin**: Pure-Python (`>= 3.10`) stdlib package sharing byte-level Cassette v1 and Report v1 parity with TypeScript.
- **Local Storage, CLI & Web UI (`evalvcr serve`)**: Zero-dependency `node:sqlite` (Node 22.5+) with JSON fallback (Node 20), plus optional `@evalvcr/storage-neon` PR-branch adapter.
- **Evalite Migration Toolkit**: `evalvcr/evalite-compat` compatibility layer and `evalvcr migrate-evalite` (`--dry-run` / `--write`) codemod.
- **Interactive Browser Playground (`apps/playground`)**: Client-side (`connect-src 'none'`) split-pane trace waterfall, syntax-highlighted JSON & redaction inspector, wire-level drift diff viewer, security findings filter, Markdown PR summary generator, and SVG badge studio.
- **Composite GitHub Action (`action.yml`) & Multi-Arch Docker Image**: Job Summaries, SARIF 2.1.0 upload output, opt-in sticky PR comments, and `linux/amd64` + `linux/arm64` non-root CLI container image.
- **Supply-Chain Hardening**: SHA-pinned GitHub Actions, digest-pinned Docker base image, CodeQL SAST (`javascript-typescript` + `python`), Dependabot updates, OpenSSF Scorecard, and OIDC Trusted Publishing for npm and PyPI.
