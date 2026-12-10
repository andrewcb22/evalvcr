# python/evalvcr/src/evalvcr/cli.py
# language: Python >= 3.10 | zero external deps | CLI entrypoint (`evalvcr` / `python -m evalvcr`)

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path
from typing import Any, NoReturn, Sequence

from evalvcr._version import __version__
from evalvcr.diff import diff_cassettes, format_cassette_diff
from evalvcr.init_project import init_project
from evalvcr.cassette import (
    VALID_MODES,
    validate_cassette_v1,
    validate_report_v1,
)
from evalvcr.report import (
    format_pretty,
    to_json_pretty,
    to_junit,
    to_markdown,
    to_sarif,
)
from evalvcr.runner import (
    clear_registered_suites,
    load_eval_files,
    run_evals,
)
from evalvcr.scrub import scrub_cassette


class EvalVCRCLIError(Exception):
    """Expected user/usage/path error mapped cleanly to exit code 2."""


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise EvalVCRCLIError(message)


def _resolve_cli_path(path_str: str) -> Path:
    if not path_str or not path_str.strip() or "\x00" in path_str:
        raise EvalVCRCLIError(f"Invalid file path: {path_str!r}")
    try:
        return Path(path_str).resolve()
    except (OSError, RuntimeError) as exc:
        raise EvalVCRCLIError(f"Invalid file path {path_str!r}: {exc}") from exc


def _is_same_file_path(a: Path, b: Path) -> bool:
    if a == b or os.path.normcase(str(a)) == os.path.normcase(str(b)):
        return True
    try:
        if a.exists() and b.exists():
            return a.samefile(b)
    except OSError:
        return False
    return False


def _read_json_file(path_str: str) -> tuple[Path, dict[str, Any]]:
    path = _resolve_cli_path(path_str)
    if not path.exists():
        raise EvalVCRCLIError(f"File not found: {path_str}")
    if path.is_dir():
        raise EvalVCRCLIError(f"Expected a file but got directory: {path_str}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise EvalVCRCLIError(f"Unable to read file {path_str}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise EvalVCRCLIError(f"Invalid JSON in {path_str}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise EvalVCRCLIError(f"Expected JSON object in {path_str}")
    return path, parsed


def _write_or_print(
    text: str,
    output_path: str | None,
    *,
    forbid_paths: Sequence[Path] = (),
) -> None:
    if output_path is not None:
        out = _resolve_cli_path(output_path)
        for src in forbid_paths:
            if _is_same_file_path(out, src):
                raise EvalVCRCLIError(
                    f"Refusing to overwrite input file {src} with --output {output_path!r}"
                )
        try:
            payload = text.replace("\r\n", "\n").encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EvalVCRCLIError(
                f"Unable to encode output as UTF-8 for {output_path}: {exc}"
            ) from exc
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(payload)
        except OSError as exc:
            raise EvalVCRCLIError(f"Unable to write output file {output_path}: {exc}") from exc
    else:
        sys.stdout.write(text)


def _parse_threshold(raw: str | None) -> float | None:
    if raw is None:
        return None
    try:
        val = float(raw)
    except ValueError as exc:
        raise EvalVCRCLIError(f"Invalid threshold value: {raw!r}") from exc
    if not math.isfinite(val) or val < 0.0 or val > 1.0:
        raise EvalVCRCLIError(f"Threshold must be a finite number between 0 and 1, got {raw!r}")
    return val


def _handle_init(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    target = args.dir_opt if args.dir_opt is not None else args.dir
    try:
        result = init_project(target, ci=bool(args.ci), force=bool(args.force))
    except (ValueError, OSError) as exc:
        raise EvalVCRCLIError(str(exc)) from exc

    if fmt == "json":
        sys.stdout.write(to_json_pretty(result))
        return 0

    lines = [f"Initialized evalvcr in {result['rootDir']}"]
    for item in result["created"]:
        lines.append(f"  created  {item}")
    for item in result["updated"]:
        lines.append(f"  updated  {item}")
    for item in result["skipped"]:
        lines.append(f"  skipped  {item} (already exists)")
    lines.extend(["", "Next steps:"])
    for step in result["nextSteps"]:
        lines.append(f"  {step}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _handle_run(args: argparse.Namespace, argv: Sequence[str]) -> int:
    fmt = "json" if args.json else args.format
    threshold = _parse_threshold(args.threshold)
    clear_registered_suites()
    try:
        files = load_eval_files(args.paths)
    except FileNotFoundError as exc:
        raise EvalVCRCLIError(str(exc)) from exc
    except Exception as exc:
        raise EvalVCRCLIError(f"Failed to load eval file: {exc}") from exc

    if not files:
        raise EvalVCRCLIError(
            "No eval files found matching *_eval.py / eval_*.py / *.eval.py"
        )

    report = run_evals(
        mode=args.mode,
        threshold=threshold,
        fail_on=args.fail_on,
        cassette_dir=args.cassette_dir,
        mode_explicit=any(arg == "--mode" or arg.startswith("--mode=") for arg in argv),
        cassette_dir_explicit=any(
            arg == "--cassette-dir" or arg.startswith("--cassette-dir=") for arg in argv
        ),
        filter_pattern=args.filter,
    )

    if fmt == "json":
        rendered = to_json_pretty(report)
    elif fmt == "sarif":
        rendered = to_json_pretty(to_sarif(report))
    elif fmt == "markdown":
        rendered = to_markdown(report)
    elif fmt == "junit":
        rendered = to_junit(report)
    else:
        rendered = format_pretty(report)

    _write_or_print(rendered, args.output)
    return int(report["exitCode"])


def _handle_inspect(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    input_path, data = _read_json_file(args.file)
    schema_version = data.get("schemaVersion")
    if schema_version == "evalvcr.cassette.v1":
        res = validate_cassette_v1(data)
        if not res.valid:
            raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res.errors)}")
    elif schema_version == "evalvcr.report.v1":
        res = validate_report_v1(data)
        if not res.valid:
            raise EvalVCRCLIError(f"Invalid Report v1: {'; '.join(res.errors)}")
    else:
        raise EvalVCRCLIError(
            f"Unsupported or missing schemaVersion: {schema_version!r}"
        )

    rendered = to_json_pretty(data) if fmt == "json" else format_pretty(data)
    _write_or_print(rendered, args.output, forbid_paths=(input_path,))
    return 0


def _handle_diff(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    _, baseline_data = _read_json_file(args.baseline)
    base_res = validate_cassette_v1(baseline_data)
    if not base_res.valid:
        raise EvalVCRCLIError(
            f"Invalid baseline Cassette v1 {args.baseline}: {'; '.join(base_res.errors)}"
        )

    _, actual_data = _read_json_file(args.actual)
    act_res = validate_cassette_v1(actual_data)
    if not act_res.valid:
        raise EvalVCRCLIError(
            f"Invalid actual Cassette v1 {args.actual}: {'; '.join(act_res.errors)}"
        )

    report = diff_cassettes(
        baseline_data,
        actual_data,
        ignore_response=bool(args.ignore_response),
    )
    rendered = format_cassette_diff(report, fmt)
    _write_or_print(rendered, args.output)
    return 1 if report["hasDrift"] else 0


def _cassette_has_redactions(data: dict[str, Any]) -> bool:
    scrubbing = data.get("scrubbing")
    if isinstance(scrubbing, dict):
        count = scrubbing.get("redactedCount")
        if isinstance(count, (int, float)) and not isinstance(count, bool) and count > 0:
            return True
    blob = json.dumps(data, ensure_ascii=False)
    return "[REDACTED:" in blob


def _iter_scrub_targets(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise EvalVCRCLIError(f"File not found: {path}")
    return sorted(p for p in path.rglob("*.evalvcr.json") if p.is_file())


def _cassette_is_dirty(parsed: dict[str, Any], scrubbed: dict[str, Any]) -> bool:
    scrubbing = parsed.get("scrubbing")
    if isinstance(scrubbing, dict) and scrubbing.get("enabled") is False:
        return True
    before = int((parsed.get("scrubbing") or {}).get("redactedCount", 0) or 0)
    after = int(scrubbed.get("scrubbing", {}).get("redactedCount", 0) or 0)
    if after > before:
        return True
    for original, updated in zip(parsed.get("interactions") or [], scrubbed.get("interactions") or []):
        if isinstance(original, dict) and isinstance(updated, dict) and original.get("fingerprint") != updated.get("fingerprint"):
            return True
    return False


def _handle_scrub(args: argparse.Namespace) -> int:
    if args.check and args.write:
        raise EvalVCRCLIError("Cannot combine --check with --write.")
    fmt = "json" if args.json else args.format
    raw_paths = list(args.files or [])
    if getattr(args, "file", None):
        raw_paths.append(args.file)
    if not raw_paths:
        raise EvalVCRCLIError("scrub requires at least one cassette path")

    if args.check:
        dirty: list[str] = []
        for raw in raw_paths:
            root = _resolve_cli_path(raw)
            if not root.exists():
                raise EvalVCRCLIError(f"File not found: {raw}")
            for path in _iter_scrub_targets(root):
                try:
                    parsed = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise EvalVCRCLIError(f"Invalid JSON in {path}: {exc}") from exc
                if not isinstance(parsed, dict):
                    raise EvalVCRCLIError(f"Expected JSON object in {path}")
                res = validate_cassette_v1(parsed)
                if not res.valid:
                    raise EvalVCRCLIError(
                        f"Invalid Cassette v1 {path}: {'; '.join(res.errors)}"
                    )
                scrubbed = scrub_cassette(parsed)
                if _cassette_is_dirty(parsed, scrubbed):
                    dirty.append(str(path))
        if dirty:
            payload = {"changed": dirty}
            if fmt == "json":
                sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            else:
                sys.stderr.write("evalvcr: remaining redactions in:\n")
                for item in dirty:
                    sys.stderr.write(f"  {item}\n")
            return 1
        if fmt == "json":
            sys.stdout.write(json.dumps({"changed": []}, indent=2) + "\n")
        else:
            sys.stdout.write("evalvcr: scrub check clean\n")
        return 0

    pending: list[tuple[Path, str]] = []
    rendered_parts: list[str] = []
    for raw in raw_paths:
        root = _resolve_cli_path(raw)
        if not root.exists():
            raise EvalVCRCLIError(f"File not found: {raw}")
        for path in _iter_scrub_targets(root):
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise EvalVCRCLIError(f"Invalid JSON in {path}: {exc}") from exc
            if not isinstance(parsed, dict):
                raise EvalVCRCLIError(f"Expected JSON object in {path}")
            res = validate_cassette_v1(parsed)
            if not res.valid:
                raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res.errors)}")
            scrubbed = scrub_cassette(parsed)
            rendered = to_json_pretty(scrubbed) if fmt == "json" else format_pretty(scrubbed)
            rendered_parts.append(rendered)
            if args.write:
                pending.append((path, to_json_pretty(scrubbed)))
    for path, serialized in pending:
        path.write_text(serialized, encoding="utf-8", newline="\n")
    if fmt == "json" and len(rendered_parts) > 1:
        payloads = [json.loads(part) for part in rendered_parts]
        sys.stdout.write(json.dumps(payloads, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write("".join(rendered_parts))
    return 0


def _handle_export(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    _, data = _read_json_file(args.file)
    res = validate_report_v1(data)
    if not res.valid:
        raise EvalVCRCLIError(f"Invalid Report v1: {'; '.join(res.errors)}")

    if fmt == "sarif":
        rendered = to_json_pretty(to_sarif(data))
    elif fmt == "markdown":
        rendered = to_markdown(data)
    elif fmt == "junit":
        rendered = to_junit(data)
    else:
        rendered = to_json_pretty(data)

    _write_or_print(rendered, args.output)
    return 0


def build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="evalvcr",
        description="Local-first AI-agent & MCP evaluation and deterministic VCR cassette CLI",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"evalvcr {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    init_p = sub.add_parser("init", help="Scaffold starter evals, cassettes directory, and optional CI workflow")
    init_p.add_argument("dir", nargs="?", default=".", help="Target directory (default: .)")
    init_p.add_argument("--dir", dest="dir_opt", default=None, help="Target directory override")
    init_p.add_argument("--ci", action="store_true", help="Also generate .github/workflows/evalvcr.yml")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing scaffolded files")
    init_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    init_p.add_argument("--json", action="store_true", help="Alias for --format json")

    run_p = sub.add_parser("run", help="Run Python eval suites")
    run_p.add_argument("paths", nargs="*", help="Eval file or directory paths")
    run_p.add_argument(
        "--format",
        choices=("pretty", "json", "sarif", "markdown", "junit"),
        default="pretty",
    )
    run_p.add_argument("--json", action="store_true", help="Alias for --format json")
    run_p.add_argument("--mode", choices=sorted(VALID_MODES), default="replay")
    run_p.add_argument("--threshold", default=None)
    run_p.add_argument(
        "--fail-on",
        choices=("error", "warning", "off"),
        default="error",
    )
    run_p.add_argument("--cassette-dir", default=".evalvcr/cassettes")
    run_p.add_argument(
        "--filter",
        default=None,
        help="Match a suite name, file path, or case name by substring or glob (case-insensitive).",
    )
    run_p.add_argument("--output", default=None)

    inspect_p = sub.add_parser("inspect", help="Inspect a Cassette v1 or Report v1 JSON file")
    inspect_p.add_argument("file", help="Path to cassette or report JSON file")
    inspect_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    inspect_p.add_argument("--json", action="store_true", help="Alias for --format json")
    inspect_p.add_argument("--output", default=None, help="Write formatted output to file")

    diff_p = sub.add_parser("diff", help="Diff two Cassette v1 JSON files and report field-level drift")
    diff_p.add_argument("baseline", help="Path to baseline Cassette v1 JSON file")
    diff_p.add_argument("actual", help="Path to actual Cassette v1 JSON file")
    diff_p.add_argument(
        "--format",
        choices=("pretty", "json", "markdown"),
        default="pretty",
    )
    diff_p.add_argument("--json", action="store_true", help="Alias for --format json")
    diff_p.add_argument(
        "--ignore-response",
        action="store_true",
        help="Compare request envelopes and fingerprints only",
    )
    diff_p.add_argument("--output", default=None, help="Write formatted diff to file")

    scrub_p = sub.add_parser("scrub", help="Scrub secrets and PII from a Cassette v1 file")
    scrub_p.add_argument("files", nargs="*", help="Cassette JSON files or directories")
    scrub_p.add_argument("file", nargs="?", default=None, help=argparse.SUPPRESS)
    scrub_p.add_argument("--write", action="store_true", help="Overwrite file in place")
    scrub_p.add_argument(
        "--check",
        action="store_true",
        help="Recursively scan *.evalvcr.json and exit 1 if secrets remain",
    )
    scrub_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    scrub_p.add_argument("--json", action="store_true", help="Alias for --format json")

    export_p = sub.add_parser("export", help="Export a Report v1 JSON file to SARIF/Markdown/JSON/JUnit")
    export_p.add_argument("file", help="Path to report JSON file")
    export_p.add_argument(
        "--format",
        choices=("sarif", "markdown", "json", "junit"),
        default="sarif",
    )
    export_p.add_argument("--json", action="store_true", help="Alias for --format json")
    export_p.add_argument("--output", default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    try:
        parsed = list(argv) if argv is not None else sys.argv[1:]
        args = parser.parse_args(parsed)
        if args.command is None:
            parser.print_help()
            return 0
        if args.command == "init":
            return _handle_init(args)
        if args.command == "run":
            return _handle_run(args, parsed)
        if args.command == "inspect":
            return _handle_inspect(args)
        if args.command == "diff":
            return _handle_diff(args)
        if args.command == "scrub":
            return _handle_scrub(args)
        if args.command == "export":
            return _handle_export(args)
        raise EvalVCRCLIError(f"Unknown command: {args.command}")
    except EvalVCRCLIError as exc:
        sys.stderr.write(f"evalvcr: {exc}\n")
        return 2
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code


if __name__ == "__main__":
    sys.exit(main())
