import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import snapshot_pqc_file


class SnapshotFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.destination = self.root / "destination"
        self.source.write_bytes(b"snapshot data")

    def test_regular_source_is_copied(self):
        snapshot_pqc_file.snapshot_file(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o600)

    def test_source_swap_to_symlink_before_open_is_rejected(self):
        actual_open = os.open
        other = self.root / "other"
        other.write_bytes(b"unexpected")

        def swap_before_open(path, flags, *args, **kwargs):
            if path == self.source:
                self.source.unlink()
                self.source.symlink_to(other)
            return actual_open(path, flags, *args, **kwargs)

        with mock.patch.object(snapshot_pqc_file.os, "open", side_effect=swap_before_open):
            with self.assertRaisesRegex(ValueError, "source is not a regular"):
                snapshot_pqc_file.snapshot_file(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_fifo_source_is_rejected_without_blocking(self):
        self.source.unlink()
        os.mkfifo(self.source)
        with self.assertRaisesRegex(ValueError, "source is not a regular"):
            snapshot_pqc_file.snapshot_file(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_existing_destination_or_symlink_is_not_changed(self):
        for kind in ("file", "symlink", "dangling symlink"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    self.destination.symlink_to(self.source)
                elif kind == "dangling symlink":
                    self.destination.symlink_to(self.root / "missing")
                else:
                    self.destination.write_bytes(b"existing")
                with self.assertRaisesRegex(ValueError, "destination already exists"):
                    snapshot_pqc_file.snapshot_file(self.source, self.destination)
                if kind == "dangling symlink":
                    self.assertTrue(self.destination.is_symlink())
                else:
                    self.assertEqual(
                        self.destination.read_bytes(),
                        b"snapshot data" if kind == "symlink" else b"existing",
                    )
                self.destination.unlink()

    def test_copy_failure_removes_partial_file(self):
        def fail_after_write(source, destination):
            destination.write(b"partial")
            raise OSError("copy failed")

        with mock.patch.object(snapshot_pqc_file.shutil, "copyfileobj", fail_after_write):
            with self.assertRaisesRegex(ValueError, "partial destination removed"):
                snapshot_pqc_file.snapshot_file(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_cleanup_failure_is_reported(self):
        with mock.patch.object(snapshot_pqc_file.shutil, "copyfileobj", side_effect=OSError):
            with mock.patch.object(snapshot_pqc_file.os, "unlink", side_effect=OSError):
                with self.assertRaisesRegex(ValueError, "partial destination cleanup failed"):
                    snapshot_pqc_file.snapshot_file(self.source, self.destination)
        self.assertTrue(self.destination.exists())

    def test_replaced_partial_destination_is_not_removed(self):
        replacement = self.root / "replacement"
        replacement.write_bytes(b"replacement")

        def replace_then_fail(source, destination):
            os.replace(replacement, self.destination)
            raise OSError("copy failed")

        with mock.patch.object(snapshot_pqc_file.shutil, "copyfileobj", replace_then_fail):
            with self.assertRaisesRegex(ValueError, "partial destination cleanup failed"):
                snapshot_pqc_file.snapshot_file(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), b"replacement")


if __name__ == "__main__":
    unittest.main()
