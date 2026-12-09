# Contributing to `evalvcr`

Thank you for contributing to `evalvcr`! We welcome bug fixes, deterministic
scorers, SDK/MCP interceptors, Python parity improvements, Playground UI
enhancements, and documentation updates.

## Development Setup

```bash
git clone https://github.com/evalvcr/evalvcr.git
cd evalvcr
pnpm install
pnpm run ci
pnpm demo
```

For Python (`>= 3.10`, zero required runtime dependencies):

```bash
PYTHONPATH=python/evalvcr/src python -m unittest discover -s python/evalvcr/tests -t python/evalvcr/tests -v
PYTHONPATH=python/evalvcr/src pytest -p evalvcr.pytest_plugin python/evalvcr/tests examples/python-pytest/test_support_agent.py -v
```

For the GitHub Action helper scripts:

```bash
node --test action/test/action.test.mjs
```

---

## Guide: Contribute a New Atomic Scorer

Scorers in `@evalvcr/scorers` are small, focused, single-file modules with zero
external runtime dependencies.

### Step 1: Create `packages/scorers/src/scorers/<your-scorer>.ts`

Import only from `"evalvcr/scorer"`, `"evalvcr/types"`, and `"evalvcr/scrub"`:

```ts
// packages/scorers/src/scorers/regex-match.ts
// language: TypeScript | runtime: Node >= 20 (ESM) | deterministic regular expression scorer

import { createScorer } from "evalvcr/scorer";
import type { Scorer } from "evalvcr/types";

export interface RegexMatchOptions {
  name?: string;
  flags?: string;
  invert?: boolean;
}

function toText(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (value && typeof value === "object") {
    const rec = value as Record<string, unknown>;
    if (typeof rec.text === "string") {
      return rec.text;
    }
    if (typeof rec.content === "string") {
      return rec.content;
    }
  }
  return value === undefined ? "" : JSON.stringify(value);
}

export function regexMatch(
  pattern: RegExp | string,
  options: RegexMatchOptions = {}
): Scorer {
  const name = options.name ?? "regexMatch";
  const invert = options.invert === true;
  const rawFlags =
    options.flags ?? (pattern instanceof RegExp ? pattern.flags : "");
  const cleanFlags = rawFlags.replace(/[gy]/g, "");
  const compiled =
    pattern instanceof RegExp
      ? new RegExp(pattern.source, cleanFlags)
      : new RegExp(pattern, cleanFlags);

  return createScorer({
    name,
    description: "Validates output text against a regular expression",
    scorer(ctx) {
      const text = toText(ctx.output);
      const match = compiled.exec(text);
      const matched = match !== null;
      const passed = invert ? !matched : matched;
      return {
        score: passed ? 1 : 0,
        passed,
        metadata: {
          pattern: compiled.source,
          flags: compiled.flags,
          invert,
          matched,
          ...(match ? { match: match[0].slice(0, 120) } : {}),
        },
      };
    },
  });
}
```

If your scorer detects a security or integrity issue, include a `findings`
array (`SecurityFindingV1`) with `ruleId`, `severity` (`"error" | "warning" | "info"`),
`message`, `remediation`, and scrub `evidence` via `scrubText()`.

### Step 2: Export it in `packages/scorers/src/index.ts`

```ts
export { regexMatch, type RegexMatchOptions } from "./scorers/regex-match.js";
```

### Step 3: Add unit tests in `packages/scorers/test/`

Test passing, failing, and edge-case inputs (`null`, empty string, options)
using Vitest.

### Step 4: Verify & Open a PR

```bash
pnpm --filter @evalvcr/scorers test
pnpm run ci
```

Check out [`.github/ISSUE_TEMPLATE/good_first_issue_scorer.yml`](.github/ISSUE_TEMPLATE/good_first_issue_scorer.yml)
or browse open `good first issue` issues for ideas.

---

## Ground Rules

- Keep all `packages/*`, `apps/playground`, and `python/evalvcr` runtime
  dependencies at **zero** third-party packages.
- Preserve strict TypeScript + Python Cassette v1 and Report v1 schema parity.
- Never commit real API keys, tokens, or unscrubbed PII in cassettes or tests.
- Keep `README.md` and `docs/` strictly accurate to implemented behavior.

## Code of Conduct

All contributors agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
