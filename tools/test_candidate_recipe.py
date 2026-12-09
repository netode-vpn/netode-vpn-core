"""Offline safety checks for the isolated build recipe; no SDK or phone is used."""
import argparse
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_close_candidate
import sing_tun_candidate


class CandidateRecipeTest(unittest.TestCase):
    def test_existing_project_nested_and_parent_outputs_are_refused_before_tools(self):
        project = sing_tun_candidate.ROOT.parent.resolve()
        with tempfile.TemporaryDirectory() as directory:
            for output in (Path(directory), project, project / "forbidden-candidate-output", project.parent):
                args = argparse.Namespace(directory=output, patch_set="mutex", prepare_only=True)
                with self.subTest(output=output), patch("subprocess.check_output") as command:
                    with self.assertRaises(ValueError):
                        build_close_candidate.build(args)
                    command.assert_not_called()

    def test_non_ascii_output_is_refused_before_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "кандидат"
            args = argparse.Namespace(directory=output, patch_set="mutex", prepare_only=True)
            with patch("subprocess.check_output") as command:
                with self.assertRaises(ValueError):
                    build_close_candidate.build(args)
                command.assert_not_called()
            self.assertFalse(output.exists())

    def test_unreviewed_dependency_is_rejected_without_touching_its_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "cache"
            source.mkdir()
            lazy = source / "stack_gvisor_lazy.go"
            lazy.write_bytes(b"unreviewed dependency")
            output = Path(directory) / "candidate"
            info = json.dumps({"Dir": str(source), "Version": "v0.8.10"}).encode()
            with patch("subprocess.check_output", return_value=info), patch("subprocess.run") as command:
                with self.assertRaises(ValueError):
                    sing_tun_candidate.prepare(output)
                command.assert_not_called()
            self.assertEqual(b"unreviewed dependency", lazy.read_bytes())
            self.assertFalse(output.exists())

    def test_snapshot_does_not_copy_environment_git_or_generated_build_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            for name in (".git", "build", ".gradle"):
                (source / name).mkdir()
                (source / name / "private.txt").write_text("private", encoding="utf-8")
            for name in (".env", ".env.production", "local.properties"):
                (source / name).write_text("private", encoding="utf-8")
            (source / "main.go").write_text("package main\n", encoding="utf-8")
            destination = root / "snapshot"
            build_close_candidate.copy_tree(source, destination)
            self.assertEqual(["main.go"], sorted(path.name for path in destination.iterdir()))
            self.assertTrue((source / ".env.production").is_file())


if __name__ == "__main__":
    unittest.main()
