import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from validar_prova import main, validate_paths, validate_report


def valid_report() -> dict[str, object]:
    return {
        "id": "T4-transport-smoke",
        "status": "PASS",
        "environment": {
            "os": "Linux",
            "architecture": "x86_64",
            "kind": "wsl2-linux",
            "distro_version": "Ubuntu 26.04 LTS",
        },
        "commands": [{"args": ["python3", "--version"], "exit_code": 0}],
        "assertions": [{"name": "command-succeeded", "result": True}],
        "artifacts": [],
        "limitations": ["WSL does not validate Ubuntu Server."],
    }


class ValidateReportTests(unittest.TestCase):
    def test_pass_without_commands_is_rejected(self) -> None:
        report = valid_report()
        report["commands"] = []

        errors = validate_report(report)

        self.assertTrue(any("command" in error.lower() for error in errors), errors)

    def test_wsl_is_not_product_platform_validation(self) -> None:
        report = valid_report()
        report["product_platform_validated"] = True

        errors = validate_report(report)

        self.assertTrue(any("product_platform_validated" in error for error in errors), errors)

    def test_blocked_has_reason(self) -> None:
        report = valid_report()
        report["status"] = "BLOCKED"
        report["commands"] = []
        report["assertions"] = []
        report["limitations"] = []

        errors_without_reason = validate_report(report)
        report["limitations"] = ["The Linux runtime is unavailable."]
        errors_with_reason = validate_report(report)

        self.assertTrue(
            any("reason" in error.lower() or "limitation" in error.lower() for error in errors_without_reason),
            errors_without_reason,
        )
        self.assertEqual([], errors_with_reason)

    def test_pass_requires_assertion_result(self) -> None:
        self.assertEqual([], validate_report(valid_report()))

        report = valid_report()
        invalid_assertions = ([], [{"name": "command-succeeded"}])

        for assertions in invalid_assertions:
            with self.subTest(assertions=assertions):
                report["assertions"] = assertions
                errors = validate_report(report)

                self.assertTrue(any("assertion" in error.lower() for error in errors), errors)

    def test_ubuntu_vm_target_requires_distro_version(self) -> None:
        report = valid_report()
        report["environment"] = {
            "os": "Ubuntu 26.04 LTS",
            "architecture": "x86_64",
            "kind": "vm-target",
        }

        errors = validate_report(report)

        self.assertTrue(any("distro_version" in error for error in errors), errors)


class MainTests(unittest.TestCase):
    def test_invalid_report_returns_exit_code_2(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as temporary_directory:
            base = Path(temporary_directory)
            report_path = base / "invalid-report.json"
            report_path.write_text('{"id": "incomplete"}', encoding="utf-8")
            repo_root = base / "repo"
            runtime_root = base / "runtime"
            repo_root.mkdir()
            runtime_root.mkdir()

            with redirect_stderr(StringIO()):
                result = main([
                    "--report", str(report_path),
                    "--repo-root", str(repo_root),
                    "--runtime-root", str(runtime_root),
                ])

        self.assertEqual(2, result)


class ValidatePathsTests(unittest.TestCase):
    def test_output_in_other_platform_runtime_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as temporary_directory:
            base = Path(temporary_directory)
            repo_root = base / "repo"
            windows_root = base / "windows-runtime"
            linux_root = base / "linux-runtime"
            repo_root.mkdir()
            windows_root.mkdir()
            linux_root.mkdir()

            windows_errors = validate_paths(repo_root, windows_root, [linux_root / "target"])
            linux_errors = validate_paths(repo_root, linux_root, [windows_root / "target"])

        self.assertTrue(windows_errors)
        self.assertTrue(linux_errors)

    def test_output_outside_runtime_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as temporary_directory:
            base = Path(temporary_directory)
            repo_root = base / "repo"
            runtime_root = base / "runtime"
            outside_root = base / "outside"
            repo_root.mkdir()
            runtime_root.mkdir()
            outside_root.mkdir()

            errors = validate_paths(repo_root, runtime_root, [outside_root / "artifact.bin"])

        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
