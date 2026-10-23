"""Path safety checks; these tests never create keys or invoke OpenSSL."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import generate_test_certs as certs  # noqa: E402


class OutputPathTests(unittest.TestCase):
    def test_rejects_homologacao_backup_inside_component(self) -> None:
        unsafe = Path(__file__).resolve().parents[2] / ".local" / "homologacao-backup"
        with self.assertRaises(ValueError):
            certs.validate_output_path(unsafe)
        self.assertFalse(unsafe.exists())

    def test_cli_rejects_unsafe_output_before_any_write(self) -> None:
        unsafe = Path(__file__).resolve().parents[2] / ".local" / "homologacao-backup"
        arguments = ["generate_test_certs.py", "--openssl", "unused-openssl", "--output", str(unsafe)]
        with mock.patch.object(sys, "argv", arguments), mock.patch.object(
            Path, "mkdir", side_effect=AssertionError("write attempted before validation")
        ) as mkdir, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                certs.main()
            mkdir.assert_not_called()
        self.assertFalse(unsafe.exists())

    def test_accepts_real_windows_runtime_root(self) -> None:
        repo_root = Path(__file__).resolve().parents[5]
        output = repo_root / ".local" / "homologacao" / "windows" / "t4-certs"
        self.assertEqual(certs.validate_output_path(output), output.resolve())

    @unittest.skipUnless(os.name == "posix", "Linux runtime exists only in WSL")
    def test_accepts_real_wsl_runtime_root(self) -> None:
        output = Path.home() / ".local" / "share" / "tarantula-homologacao" / "t4-certs"
        self.assertEqual(certs.validate_output_path(output), output.resolve())

    def test_rejects_prefix_collision_and_escape(self) -> None:
        repository = Path(__file__).resolve().parents[5]
        runtime = repository / ".local" / "homologacao" / "windows"
        with tempfile.TemporaryDirectory(dir=runtime) as temporary:
            root = Path(temporary) / "runtime"
            good = root / "certs"
            bad = Path(temporary) / "runtime-backup" / "certs"
            self.assertEqual(certs.validate_output_path(good, (root,)), good.resolve())
            with self.assertRaises(ValueError):
                certs.validate_output_path(bad, (root,))

    @unittest.skipUnless(os.name == "posix", "symlink proof runs in the private WSL runtime")
    def test_rejects_symlink_that_escapes_runtime(self) -> None:
        runtime = Path.home() / ".local" / "share" / "tarantula-homologacao"
        with tempfile.TemporaryDirectory(dir=runtime) as temporary:
            root = Path(temporary) / "approved"
            outside = Path(temporary) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "escape").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                certs.validate_output_path(root / "escape" / "certs", (root,))


if __name__ == "__main__":
    unittest.main()
