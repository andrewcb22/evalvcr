import { spawnSync } from "node:child_process";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("node:child_process", () => ({ spawnSync: vi.fn() }));

const probe = vi.mocked(spawnSync);

beforeEach(() => {
  vi.resetModules();
  probe.mockReset();
  vi.stubEnv("PYTHON", undefined);
});

afterEach(() => vi.unstubAllEnvs());

function available(...bins: string[]) {
  probe.mockImplementation((bin) => ({
    pid: 0,
    output: [],
    stdout: "",
    stderr: "",
    signal: null,
    status: bins.includes(bin) ? 0 : null,
  }));
}

describe("Python test launcher", () => {
  it.each([
    ["/custom/python", ["/custom/python", "python3", "python"], "/custom/python", ["/custom/python"]],
    [undefined, ["python3"], "python3", ["python3"]],
    [undefined, ["python"], "python", ["python3", "python"]],
    ["/missing/python", ["python3"], "python3", ["/missing/python", "python3"]],
    [undefined, [], null, ["python3", "python"]],
  ] as const)("resolves PYTHON=%s with available launchers %j", async (override, bins, expected, attempts) => {
    vi.stubEnv("PYTHON", override);
    available(...bins);
    const { findPython } = await import("./python-bin.js");
    expect(findPython()).toBe(expected);
    expect(findPython()).toBe(expected);
    expect(probe.mock.calls.map(([cmd]) => cmd)).toEqual(attempts);
  });
});
