# @evalvcr/storage-neon

First-party [Neon](https://neon.com) Serverless Postgres PR-branch evaluation run history storage adapter for `evalvcr` — zero third-party runtime dependencies, compatible with Neon's HTTPS SQL endpoint or any injected `SqlExecutor`.

Local `evalvcr` runs require **no** database server (they default to `node:sqlite` on Node `22.5+` with automatic JSON fallback on Node 20, alongside Git-committed JSON cassettes). Add `@evalvcr/storage-neon` when you want self-hosted branch-per-PR run history and score regression tracking in [Neon](https://neon.com) Postgres.

## Install

```bash
npm install -D evalvcr @evalvcr/storage-neon
```

## Usage

```ts
import { NeonStorageAdapter, resolveBranchContext } from "@evalvcr/storage-neon";

// Automatically derives Neon's HTTPS /sql endpoint from DATABASE_URL
// (or pass `executor: createHttpSqlExecutor({ connectionString, endpoint })` / a custom SqlExecutor)
const storage = new NeonStorageAdapter({
  connectionString: process.env.DATABASE_URL!,
  branch: resolveBranchContext().branch,
  scopeToBranch: true,
});

await storage.init();
await storage.saveRun(report);
const recentRuns = await storage.listRuns({ limit: 20 });
```

## Links

- [Neon Postgres Self-Hosting Guide](https://evalvcr.mintlify.site/ci-and-action#optional-neon-pr-branch-storage)
- [Neon Serverless Postgres](https://neon.com)
- [Interactive Playground](https://evalvcr.vercel.app)
- [GitHub Repository](https://github.com/evalvcr/evalvcr)
