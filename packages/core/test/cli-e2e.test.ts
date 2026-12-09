// packages/core/test/cli-e2e.test.ts
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { validateCassetteV1, validateReportV1 } from "../src/schemas.js";
import { EVALVCR_VERSION } from "../src/version.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const cliPath = resolve(here, "../dist/cli.js");
const coreDistUrl = new URL("../dist/index.js", import.meta.url).href;

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "evalvcr-cli-e2e-"));
  tempDirs.push(dir);
  return dir;
}

function runCliProc(args: string[], cwd?: string) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd,
    encoding: "utf8",
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("cli e2e", () => {
  it("prints help and fails cleanly with exit code 2 and zero stack trace on missing path", () => {
    const help = runCliProc(["--help"]);
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("evalvcr run");

    const missingInspect = runCliProc([
      "inspect",
      "./definitely-not-existing-path.json",
    ]);
    expect(missingInspect.status).toBe(2);
    expect(missingInspect.stderr).toContain("evalvcr:");
    expect(missingInspect.stderr).not.toContain("at ");

    const missingRun = runCliProc(["run", "./does-not-exist-dir"]);
    expect(missingRun.status).toBe(2);
    expect(missingRun.stderr).toContain("evalvcr:");
    expect(missingRun.stderr).not.toContain("at ");

    const unknownLongFlag = runCliProc(["run", ".", "--unknown-flag", "val"]);
    expect(unknownLongFlag.status).toBe(2);
    expect(unknownLongFlag.stderr).toContain("evalvcr: Unknown option: --unknown-flag");
    expect(unknownLongFlag.stderr).not.toContain("at ");

    const unknownShortFlag = runCliProc(["inspect", "-x"]);
    expect(unknownShortFlag.status).toBe(2);
    expect(unknownShortFlag.stderr).toContain("evalvcr: Unknown option: -x");
    expect(unknownShortFlag.stderr).not.toContain("at ");

    const crossCommandFlag = runCliProc(["scrub", "foo.json", "--port", "8080"]);
    expect(crossCommandFlag.status).toBe(2);
    expect(crossCommandFlag.stderr).toContain("evalvcr: Unknown option: --port");
    expect(crossCommandFlag.stderr).not.toContain("at ");
  });

  it("runs passing (exit 0) and failing (exit 1) evals, exports sarif/markdown/json, inspects, scrubs, and migrates", () => {
    const dir = makeTempDir();
    const cassetteDir = join(dir, "cassettes");
    const storageDir = join(dir, "storage");

    const passEval = join(dir, "pass.eval.mjs");
    writeFileSync(
      passEval,
      `import { defineEval, createScorer } from ${JSON.stringify(coreDistUrl)};
defineEval("cli-pass", {
  data: [{ input: "hello", expected: "HELLO" }],
  task: async (inp) => inp.toUpperCase(),
  scorers: [createScorer("exact", ({ output, expected }) => (output === expected ? 1 : 0))]
});
`,
      "utf8"
    );

    const reportPath = join(dir, "report.json");
    const passRes = runCliProc([
      "run",
      "--json",
      "--cassette-dir",
      cassetteDir,
      "--storage-dir",
      storageDir,
      "--output",
      reportPath,
      "--",
      passEval,
    ]);
    expect(passRes.status).toBe(0);
    const parsedReport = JSON.parse(passRes.stdout) as unknown;
    expect(validateReportV1(parsedReport).valid).toBe(true);
    expect(existsSync(reportPath)).toBe(true);

    // Inspect report with --json and pretty
    const inspectReport = runCliProc(["inspect", reportPath, "--json"]);
    expect(inspectReport.status).toBe(0);
    expect(JSON.parse(inspectReport.stdout)).toMatchObject({
      schemaVersion: "evalvcr.report.v1",
      status: "passed",
    });

    // Export report to SARIF and Markdown
    const sarifOut = join(dir, "out.sarif.json");
    const exportSarif = runCliProc([
      "export",
      reportPath,
      "--format",
      "sarif",
      "--output",
      sarifOut,
    ]);
    expect(exportSarif.status).toBe(0);
    expect(JSON.parse(readFileSync(sarifOut, "utf8"))).toMatchObject({
      version: "2.1.0",
    });

    const exportMd = runCliProc([
      "export",
      reportPath,
      "--format",
      "markdown",
    ]);
    expect(exportMd.status).toBe(0);
    expect(exportMd.stdout).toContain("evalvcr Report");

    // Failing threshold eval -> exit 1
    const failEval = join(dir, "fail.eval.mjs");
    writeFileSync(
      failEval,
      `import { defineEval, createScorer } from ${JSON.stringify(coreDistUrl)};
defineEval("cli-fail", {
  data: [{ input: "hello", expected: "world" }],
  task: async (inp) => inp,
  scorers: [createScorer("exact", ({ output, expected }) => (output === expected ? 1 : 0))]
});
`,
      "utf8"
    );
    const failRes = runCliProc([
      "run",
      failEval,
      "--threshold",
      "0.9",
      "--cassette-dir",
      cassetteDir,
      "--storage-dir",
      storageDir,
    ]);
    expect(failRes.status).toBe(1);

    // Scrub & inspect a cassette
    const cassetteFile = join(dir, "raw.evalvcr.json");
    writeFileSync(
      cassetteFile,
      JSON.stringify({
        schemaVersion: "evalvcr.cassette.v1",
        id: "cas-1",
        name: "raw-test",
        createdAt: "2026-12-06T00:00:00.000Z",
        updatedAt: "2026-12-06T00:00:00.000Z",
        runtime: { language: "typescript", sdkVersion: "0.1.0" },
        scrubbing: { enabled: true, redactedCount: 0, rulesApplied: [] },
        interactions: [
          {
            seq: 0,
            kind: "http.fetch",
            provider: "api",
            fingerprint: "a".repeat(64),
            timestamp: "2026-12-06T00:00:00.000Z",
            durationMs: 1,
            request: {
              target: "https://api.example.com",
              headers: { authorization: "Bearer secret_token_1234567890" },
            },
            response: {
              status: 200,
              body: { email: "alice@example.com" },
            },
          },
        ],
      }),
      "utf8"
    );

    const scrubRes = runCliProc(["scrub", cassetteFile, "--write"]);
    expect(scrubRes.status).toBe(0);
    const scrubbedDisk = JSON.parse(readFileSync(cassetteFile, "utf8")) as unknown;
    const validCas = validateCassetteV1(scrubbedDisk);
    expect(validCas.valid).toBe(true);
    if (validCas.valid) {
      expect(validCas.data.scrubbing.redactedCount).toBe(2);
    }

    const inspectCas = runCliProc(["inspect", cassetteFile]);
    expect(inspectCas.status).toBe(0);
    expect(inspectCas.stdout).toContain("Cassette: raw-test");

    // migrate-evalite
    const legacyFile = join(dir, "legacy.eval.ts");
    writeFileSync(
      legacyFile,
      `import { evalite } from "evalite";\nevalite("leg", { data: [], task: async () => 1 });\n`,
      "utf8"
    );
    const migRes = runCliProc(["migrate-evalite", dir, "--write"]);
    expect(migRes.status).toBe(0);
    expect(readFileSync(legacyFile, "utf8")).toContain(
      'from "evalvcr/evalite-compat"'
    );
  });

  it("replays examples/ollama-local-rest strictly and fails on missing tool_calls or temperature drift", () => {
    const example = "examples/ollama-local-rest";
    const cassetteName = "ollama-local-rest--weather-tool-turn.evalvcr.json";
    const cassetteDir = `${example}/cassettes`;
    const baseEnv = { ...process.env, OLLAMA_BASE_URL: "http://127.0.0.1:11434", OLLAMA_TEMPERATURE: "0" };
    const run = (dir: string) => spawnSync(process.execPath, [
      cliPath, "run", example, "--mode", "strict", "--cassette-dir", dir, "--no-persist", "--json",
    ], { cwd: repoRoot, encoding: "utf8", env: baseEnv });

    const positive = run(cassetteDir);
    expect(positive.status, positive.stderr).toBe(0);
    expect(JSON.parse(positive.stdout)).toMatchObject({ status: "passed", summary: { averageScore: 1 } });

    const badDir = makeTempDir();
    const cassette = JSON.parse(readFileSync(join(repoRoot, cassetteDir, cassetteName), "utf8"));
    cassette.interactions[0].response.body.message.tool_calls = [];
    writeFileSync(join(badDir, cassetteName), JSON.stringify(cassette), "utf8");
    const negative = run(badDir);
    expect(negative.status, negative.stderr).toBe(1);
    expect(JSON.parse(negative.stdout)).toMatchObject({
      status: "failed", summary: { averageScore: 0.6667 }, suites: [{ threshold: 1 }],
    });

    const drift = spawnSync(process.execPath, [cliPath, "run", example, "--mode", "strict", "--cassette-dir", cassetteDir, "--no-persist"], {
      cwd: repoRoot, encoding: "utf8", env: { ...baseEnv, OLLAMA_TEMPERATURE: "0.7" },
    });
    expect(drift.status).toBe(1);
    expect(`${drift.stdout}\n${drift.stderr}`).toMatch(/CassetteDriftError|drift/i);
  });

  it("prints aligned version directly and via symlinked bin entry", () => {
    const direct = runCliProc(["--version"]);
    expect(direct.status).toBe(0);
    expect(direct.stdout.trim()).toBe(`evalvcr ${EVALVCR_VERSION}`);

    const dir = makeTempDir();
    const linkPath = join(dir, "evalvcr-link.js");
    let symlinkCreated = false;
    try {
      symlinkSync(cliPath, linkPath);
      symlinkCreated = true;
    } catch (err) {
      // Windows hosts without Developer Mode or SeCreateSymbolicLinkPrivilege return EPERM
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "EPERM" && code !== "EACCES") {
        throw err;
      }
    }
    if (symlinkCreated) {
      const viaLink = spawnSync(process.execPath, [linkPath, "--version"], {
        encoding: "utf8",
      });
      expect(viaLink.status).toBe(0);
      expect(viaLink.stdout.trim()).toBe(`evalvcr ${EVALVCR_VERSION}`);
    }
  });

  it("keeps EVALVCR_VERSION synchronized across all workspace packages, Python, and Action", () => {
    const jsonPaths = [
      "package.json",
      "packages/core/package.json",
      "packages/scorers/package.json",
      "packages/storage-neon/package.json",
      "apps/playground/package.json",
    ];
    for (const rel of jsonPaths) {
      const pkg = JSON.parse(readFileSync(join(repoRoot, rel), "utf8")) as {
        version: string;
      };
      expect(pkg.version, rel).toBe(EVALVCR_VERSION);
    }

    const pyproject = readFileSync(
      join(repoRoot, "python/evalvcr/pyproject.toml"),
      "utf8"
    );
    expect(pyproject).toContain(`version = "${EVALVCR_VERSION}"`);

    const pyVer = readFileSync(
      join(repoRoot, "python/evalvcr/src/evalvcr/_version.py"),
      "utf8"
    );
    expect(pyVer).toContain(`__version__ = "${EVALVCR_VERSION}"`);

    const actionLib = readFileSync(join(repoRoot, "action/lib.mjs"), "utf8");
    expect(actionLib).toContain(`ACTION_EVALVCR_VERSION = "${EVALVCR_VERSION}"`);

    const actionYml = readFileSync(join(repoRoot, "action.yml"), "utf8");
    expect(actionYml).toContain(`default: "${EVALVCR_VERSION}"`);
  });
});
