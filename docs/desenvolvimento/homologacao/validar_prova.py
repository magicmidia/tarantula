"""Validate proof report structure and keep artifact paths in an approved runtime."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence


_STATUSES = {"PASS", "FAIL", "BLOCKED", "NOT_RUN"}
_KINDS = {"windows-native", "wsl2-linux", "container-linux", "vm-target"}


def validate_report(report: dict[str, object]) -> list[str]:
    """Return schema and evidence errors without executing report commands."""
    errors: list[str] = []

    if not isinstance(report, dict):
        return ["Report must be a JSON object."]

    for field in ("id", "status"):
        if not isinstance(report.get(field), str) or not report[field].strip():
            errors.append(f"{field} must be a non-empty string.")

    status = report.get("status")
    if isinstance(status, str) and status not in _STATUSES:
        errors.append("status must be PASS, FAIL, BLOCKED, or NOT_RUN.")

    product_validated = report.get("product_platform_validated", False)
    if not isinstance(product_validated, bool):
        errors.append("product_platform_validated must be a boolean when present.")
    elif product_validated:
        errors.append("product_platform_validated cannot be true for an OND-00 proof.")

    environment = report.get("environment")
    if not isinstance(environment, dict):
        errors.append("environment must be an object.")
    else:
        for field in ("os", "architecture", "kind"):
            if not isinstance(environment.get(field), str) or not environment[field].strip():
                errors.append(f"environment.{field} must be a non-empty string.")

        kind = environment.get("kind")
        if isinstance(kind, str) and kind not in _KINDS:
            errors.append("environment.kind is not a supported environment kind.")

        os_name = environment.get("os")
        is_linux = isinstance(kind, str) and kind in {"wsl2-linux", "container-linux"}
        if isinstance(os_name, str):
            normalized_os = os_name.casefold()
            is_linux = is_linux or "linux" in normalized_os or "ubuntu" in normalized_os
        if is_linux and (
            not isinstance(environment.get("distro_version"), str)
            or not environment["distro_version"].strip()
        ):
            errors.append("environment.distro_version is required for Linux.")

    commands = report.get("commands")
    if not isinstance(commands, list):
        errors.append("commands must be a list.")
        commands = []
    elif status == "PASS" and not commands:
        errors.append("PASS requires at least one command.")

    for index, command in enumerate(commands):
        if not isinstance(command, dict):
            errors.append(f"commands[{index}] must be an object.")
            continue
        arguments = command.get("args")
        if (
            not isinstance(arguments, list)
            or not arguments
            or any(not isinstance(argument, str) for argument in arguments)
        ):
            errors.append(f"commands[{index}].args must be a non-empty list of strings.")
        exit_code = command.get("exit_code")
        if not isinstance(exit_code, int) or isinstance(exit_code, bool):
            errors.append(f"commands[{index}].exit_code must be an integer.")
        elif status == "PASS" and exit_code != 0:
            errors.append(f"commands[{index}] has a non-zero exit code in a PASS report.")

    assertions = report.get("assertions")
    if not isinstance(assertions, list):
        errors.append("assertions must be a list.")
        assertions = []
    elif status == "PASS" and not assertions:
        errors.append("PASS requires at least one assertion with a result.")

    for index, assertion in enumerate(assertions):
        if not isinstance(assertion, dict):
            errors.append(f"assertions[{index}] must be an object.")
            continue
        name = assertion.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"assertions[{index}].name must be a non-empty string.")
        result = assertion.get("result")
        if not isinstance(result, bool):
            errors.append(f"assertions[{index}].result must be a boolean.")
        elif status == "PASS" and not result:
            errors.append(f"assertions[{index}] failed in a PASS report.")

    artifacts = report.get("artifacts")
    if not isinstance(artifacts, list):
        errors.append("artifacts must be a list.")
    else:
        for index, artifact in enumerate(artifacts):
            if not isinstance(artifact, dict):
                errors.append(f"artifacts[{index}] must be an object.")
                continue
            if not isinstance(artifact.get("path"), str) or not artifact["path"].strip():
                errors.append(f"artifacts[{index}].path must be a non-empty string.")
            digest = artifact.get("sha256", artifact.get("hash"))
            if not isinstance(digest, str) or not digest.strip():
                errors.append(f"artifacts[{index}] must include a non-empty hash.")

    limitations = report.get("limitations")
    if not isinstance(limitations, list) or any(
        not isinstance(limitation, str) or not limitation.strip()
        for limitation in limitations
    ):
        errors.append("limitations must be a list of non-empty strings.")
    elif status == "BLOCKED" and not limitations:
        errors.append("BLOCKED requires a reason in limitations.")

    return errors


def validate_paths(
    repo_root: Path, runtime_root: Path, outputs: list[Path]
) -> list[str]:
    """Reject outputs that resolve outside the supplied runtime root."""
    errors: list[str] = []
    repository = Path(repo_root).expanduser().resolve()
    runtime = Path(runtime_root).expanduser()
    if not runtime.is_absolute():
        runtime = repository / runtime
    runtime = runtime.resolve()

    for index, output in enumerate(outputs):
        candidate = Path(output).expanduser()
        if not candidate.is_absolute():
            candidate = runtime / candidate
        try:
            resolved = candidate.resolve()
            resolved.relative_to(runtime)
        except (OSError, RuntimeError, ValueError):
            errors.append(f"outputs[{index}] resolves outside the approved runtime root.")

    return errors


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a proof report and keep artifact paths in its runtime root."
    )
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--runtime-root", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report_data = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        print("Report could not be read as UTF-8 JSON.", file=sys.stderr)
        return 2

    if not isinstance(report_data, dict):
        print("Report must be a JSON object.", file=sys.stderr)
        return 2

    errors = validate_report(report_data)
    artifacts = report_data.get("artifacts")
    outputs: list[Path] = []
    if isinstance(artifacts, list):
        outputs = [
            Path(artifact["path"])
            for artifact in artifacts
            if isinstance(artifact, dict) and isinstance(artifact.get("path"), str)
        ]
    errors.extend(validate_paths(args.repo_root, args.runtime_root, outputs))

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
