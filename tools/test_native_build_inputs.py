"""Reject stale native binaries and dependency drift before packaging an APK."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import native_build_inputs as inputs


class NativeBuildInputsTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        dependency = self.root / "upstream/sing-tun"
        dependency.mkdir(parents=True)
        (self.root / "patches").mkdir()
        (dependency / "stack_gvisor_lazy.go").write_bytes(b"reviewed close implementation\n")
        (dependency / "netode_lazy_close_regression_test.go").write_bytes(b"regression\n")
        (dependency / "LICENSE").write_bytes(b"retained license\n")
        (self.root / "patches/sing-tun-close-regression_test.go.txt").write_bytes(b"regression\n")
        (self.root / "go.mod").write_text(inputs.REPLACEMENT + "\n", encoding="utf-8")
        (self.root / "go.sum").write_bytes(b"module sums\n")
        lock_patch = patch.dict(inputs.LOCK, {"patched_source_sha256_lf": {
            "mutex-and-half-close": inputs.sha256(dependency / "stack_gvisor_lazy.go")}})
        lock_patch.start()
        self.addCleanup(lock_patch.stop)
        inputs.write_manifest(self.root, "mutex-and-half-close")
        libs = self.root / "android/libs"
        libs.mkdir(parents=True)
        self.aar = libs / "netcore.aar"
        self.aar.write_bytes(b"tested native artifact")
        self.receipt = self.root / inputs.RECEIPT
        self.receipt.write_text("format=1\ndependency.patch-set=mutex-and-half-close\n"
            + "aar.sha256=" + inputs.sha256(self.aar) + "\ninputs.sha256=" + inputs.input_digest(self.root) + "\n",
            encoding="utf-8")

    def test_matching_inputs_are_accepted(self):
        inputs.verify_aar(self.root, "mutex-and-half-close")

    def test_extra_or_modified_dependency_file_is_rejected(self):
        dependency = self.root / "upstream/sing-tun"
        for filename in ("extra.go", "LICENSE", "stack_gvisor_lazy.go"):
            target = dependency / filename
            original = target.read_bytes() if target.exists() else None
            with self.subTest(filename=filename):
                target.write_bytes(b"unreviewed")
                with self.assertRaises(ValueError):
                    inputs.verify_aar(self.root)
            if original is None:
                target.unlink()
            else:
                target.write_bytes(original)

    def test_native_source_addition_invalidates_old_aar(self):
        (self.root / "bind").mkdir()
        (self.root / "bind/new.go").write_bytes(b"package bind\n")
        with self.assertRaises(ValueError):
            inputs.verify_aar(self.root)

    def test_changed_aar_or_missing_receipt_is_rejected(self):
        self.aar.write_bytes(b"another native artifact")
        with self.assertRaises(ValueError):
            inputs.verify_aar(self.root)
        self.receipt.unlink()
        with self.assertRaises(FileNotFoundError):
            inputs.verify_aar(self.root)

    def test_escaping_to_upstream_module_is_rejected(self):
        (self.root / "go.mod").write_bytes(b"module example\n")
        with self.assertRaises(ValueError):
            inputs.verify_aar(self.root)


if __name__ == "__main__":
    unittest.main()
