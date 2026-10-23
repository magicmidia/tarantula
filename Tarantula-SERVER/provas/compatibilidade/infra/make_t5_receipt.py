"""Create a T2-compatible receipt from an already executed T5 test log."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


T5_CASES = (
    "rls_missing_context_denies",
    "rls_reused_connection_does_not_leak",
    "cross_org_fk_is_rejected",
    "outbox_survives_publish_failure",
    "lost_ack_has_one_logical_effect",
    "partial_object_is_not_confirmed",
    "organization_symlink_to_another_org_is_rejected",
    "organization_symlink_outside_root_is_rejected",
    "sqlite_committed_record_survives_process_kill",
    "disk_full_preserves_pending_record",
    "jetstream_limit_refuses_new_without_dropping_pending",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--exit-code-file", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--kind", required=True, choices=("windows-native", "wsl2-linux"))
    args = parser.parse_args()
    runtime = args.runtime_root.resolve()
    log = args.log.resolve()
    exit_code_file = args.exit_code_file.resolve()
    output = args.output.resolve()
    for path in (log, exit_code_file, output):
        if not path.is_relative_to(runtime):
            parser.error("log, exit code and receipt must remain under the private runtime root")

    try:
        exit_code = int(exit_code_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError) as error:
        parser.error(f"executor exit code is missing or invalid: {error}")
    if not 0 <= exit_code <= 255:
        parser.error("executor exit code must be between 0 and 255")

    raw = log.read_bytes()
    content = raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "utf-8")
    assertions = [
        {"name": name, "result": f"test {name} ... ok" in content}
        for name in T5_CASES
    ]
    assertions.extend(
        (
            {"name": "T5 14/14", "result": "test result: ok. 14 passed; 0 failed" in content},
            {"name": "T4 9/9", "result": "test result: ok. 9 passed; 0 failed" in content},
            {"name": "stream policy unit 1/1", "result": "test result: ok. 1 passed; 0 failed" in content},
        )
    )
    passed = exit_code == 0 and all(assertion["result"] for assertion in assertions)
    environment: dict[str, str] = {
        "os": "Windows 11 Pro" if args.kind == "windows-native" else "Ubuntu",
        "architecture": "x86_64",
        "kind": args.kind,
    }
    if args.kind == "wsl2-linux":
        environment["distro_version"] = "26.04 LTS (WSL2)"
    receipt = {
        "id": f"OND-00-T5-{args.kind}",
        "status": "PASS" if passed else "FAIL",
        "product_platform_validated": False,
        "environment": environment,
        "commands": [
            {
                "args": [
                    "cargo",
                    "test",
                    "--manifest-path",
                    "Tarantula-SERVER/provas/compatibilidade/Cargo.toml",
                    "--",
                    "--test-threads=1",
                ],
                "exit_code": exit_code,
            }
        ],
        "assertions": assertions,
        "artifacts": [
            {
                "path": str(log),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        ],
        "limitations": [
            "Disposable OND-00 proof, not product or target-server validation.",
            "No power-loss, full-machine reboot, long offline interval, load or HA test.",
            "Stream, RLS and SQLite values are laboratory parameters, not product defaults.",
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"T5 receipt {receipt['status']}: {sum(a['result'] for a in assertions)}/{len(assertions)} assertions")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
