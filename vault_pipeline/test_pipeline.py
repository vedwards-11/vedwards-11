import csv
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pipeline


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.inventory = self.root / "source.csv"
        self.output = self.root / "packets"

    def write_inventory(self, sources, hashes=None):
        with self.inventory.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["Full_Path", "SHA256", "Category"])
            writer.writeheader()
            writer.writerows(
                {"Full_Path": str(source), "SHA256": (hashes or {}).get(source, ""),
                 "Category": "Existing classification"}
                for source in sources
            )

    def make_file(self, name, data=b"evidence"):
        source = self.root / name
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(data)
        return source

    def test_dry_run_rehashes_all_deduplicates_and_preserves_sources(self):
        sources = [self.make_file("a bad.txt"), self.make_file("copy.txt"),
                   self.make_file("empty.txt", b"")]
        self.write_inventory(sources)
        packet = pipeline.run(self.inventory, self.output)
        pipeline.verify_checksums(packet)
        pipeline.verify_manifest(packet / "inventory.rfc8785.json")
        data = json.loads((packet / "inventory.rfc8785.json").read_bytes())
        self.assertEqual(data["artifact_count_verified_sha256"], 3)
        self.assertEqual(data["artifact_count_exact_duplicates"], 1)
        self.assertTrue(all(source.exists() for source in sources))
        self.assertFalse((self.root / "a_bad.txt").exists())
        self.assertTrue(all(
            record["inventory"]["Category"] == "Existing classification" for record in data["records"]
        ))
        self.assertEqual(os.stat(packet).st_mode & 0o777, 0o700)

    def test_apply_avoids_existing_and_planned_collisions(self):
        first = self.make_file("a bad.txt", b"one")
        second = self.make_file("a#bad.txt", b"two")
        existing = self.make_file("a_bad.txt", b"untouched")
        self.write_inventory([first, second])
        packet = pipeline.run(self.inventory, self.output, apply=True)
        pipeline.verify_manifest(packet / "inventory.rfc8785.json")
        self.assertEqual(existing.read_bytes(), b"untouched")
        self.assertEqual((self.root / "a_bad_dup1.txt").read_bytes(), b"one")
        self.assertEqual((self.root / "a_bad_dup2.txt").read_bytes(), b"two")
        self.assertFalse(first.exists())
        events = [json.loads(line) for line in (packet / "rename_audit.jsonl").read_text().splitlines()]
        self.assertEqual([event["status"] for event in events],
                         ["RENAME_INTENT", "RENAMED_VERIFIED"] * 2)

    def test_sealed_files_not_read_or_exported_and_can_be_explicitly_included(self):
        source = self.make_file("public.txt")
        sealed = self.root / "77xyz9_latest" / "secret.txt"  # Deliberately absent.
        self.write_inventory([source, sealed])
        packet = pipeline.run(self.inventory, self.output)
        for artifact in packet.iterdir():
            self.assertNotIn(b"secret.txt", artifact.read_bytes())
        self.assertEqual(json.loads((packet / "inventory.rfc8785.json").read_bytes())["excluded_sealed_count"], 1)
        with self.assertRaisesRegex(ValueError, "Incomplete reports"):
            pipeline.run(self.inventory, self.output, include_sealed=True)

    def test_explicit_sealed_root_and_symlink_are_excluded(self):
        source = self.make_file("public.txt")
        sealed = self.make_file("private/evidence.txt")
        alias = self.root / "alias.txt"
        alias.symlink_to(sealed)
        self.write_inventory([source, alias])
        packet = pipeline.run(self.inventory, self.output, sealed_roots=[sealed.parent])
        data = json.loads((packet / "inventory.rfc8785.json").read_bytes())
        self.assertEqual(data["artifact_count_total"], 1)

    def test_existing_digest_mismatch_fails_before_renames(self):
        source = self.make_file("bad name.txt")
        self.write_inventory([source], {source: "0" * 64})
        with self.assertRaisesRegex(ValueError, "Inventory digest mismatch"):
            pipeline.run(self.inventory, self.output, apply=True)
        self.assertTrue(source.exists())
        self.assertFalse(list(self.output.glob("run-*")))
        self.assertTrue(list(self.output.glob(".incomplete-*/FAILED.txt")))

    def test_verifier_detects_changed_sources_and_packet_tampering(self):
        source = self.make_file("source.txt")
        self.write_inventory([source])
        packet = pipeline.run(self.inventory, self.output)
        source.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Source no longer matches"):
            pipeline.verify_manifest(packet / "inventory.rfc8785.json")
        with (packet / "inventory.csv").open("a") as stream:
            stream.write("tampered\n")
        with self.assertRaisesRegex(ValueError, "Packet checksum mismatch"):
            pipeline.verify_checksums(packet)

    def test_rename_does_not_overwrite_racing_destination(self):
        source = self.make_file("bad name.txt")
        target = self.make_file("bad_name.txt", b"new unrelated file")
        with self.assertRaises(FileExistsError):
            pipeline.rename_verified(source, target, hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertEqual(target.read_bytes(), b"new unrelated file")
        self.assertTrue(source.exists())

    def test_jcs_number_and_unicode_vectors_and_custom_tree(self):
        self.assertEqual(pipeline.rfc8785.dumps({"n": 1e-6, "z": -0.0}),
                         b'{"n":0.000001,"z":0}')
        self.assertEqual(pipeline.rfc8785.dumps({"\ue000": 1, "\U0001f600": 2}),
                         '{"\U0001f600":2,"\ue000":1}'.encode())
        leaves = [hashlib.sha256(value).hexdigest() for value in (b"a", b"b", b"c")]
        a, b, c = [bytes.fromhex(value) for value in sorted(leaves)]
        expected = hashlib.sha256(hashlib.sha256(a + b).digest() +
                                  hashlib.sha256(c + c).digest()).hexdigest()
        self.assertEqual(pipeline.merkle_root(leaves), expected)
        self.assertEqual(pipeline.merkle_root(leaves[::-1]), expected)

    def test_duplicate_rows_and_symlink_sources_rejected(self):
        source = self.make_file("source.txt")
        self.write_inventory([source, source])
        with self.assertRaisesRegex(ValueError, "Repeated source path"):
            pipeline.run(self.inventory, self.output)
        alias = self.root / "alias.txt"
        alias.symlink_to(source)
        self.write_inventory([alias])
        with self.assertRaisesRegex(ValueError, "Symlink"):
            pipeline.run(self.inventory, self.output)

    def test_public_output_directory_rejected_without_changing_permissions(self):
        source = self.make_file("source.txt")
        self.write_inventory([source])
        self.output.mkdir()
        self.output.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "must be private"):
            pipeline.run(self.inventory, self.output)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o755)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_incomplete_checksum_list_and_invalid_csv_fail(self):
        source = self.make_file("source.txt")
        self.write_inventory([source])
        packet = pipeline.run(self.inventory, self.output)
        sidecar = packet / "SHA256SUMS"
        sidecar.write_text(sidecar.read_text().splitlines()[0] + "\n")
        with self.assertRaisesRegex(ValueError, "Incomplete packet"):
            pipeline.verify_checksums(packet)
        self.inventory.write_text("Full_Path,SHA256\nrelative.txt,\n")
        with self.assertRaisesRegex(ValueError, "must be absolute"):
            pipeline.run(self.inventory, self.output)


if __name__ == "__main__":
    unittest.main()
