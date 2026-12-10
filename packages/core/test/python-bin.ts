import { spawnSync } from "node:child_process";

let cached: string | null | undefined;

export function findPython(): string | null {
  if (cached !== undefined) return cached;

  for (const bin of [process.env.PYTHON, "python3", "python"]) {
    if (bin && spawnSync(bin, ["--version"], { encoding: "utf8" }).status === 0) {
      return (cached = bin);
    }
  }

  return (cached = null);
}
