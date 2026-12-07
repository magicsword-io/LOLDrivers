"""Protect raw YAML compatibility and explicit shared observation ownership."""

import copy
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bin"))

from indicator_safety import SafetyError, load_yaml
from sample_associations import MANIFEST, validate_sample_associations
from validate import validate_schema


OWNER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
MIRROR = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
UNRELATED = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
HASHES = [
    hashlib.sha256(text.encode()).hexdigest()
    for text in ("synthetic first", "synthetic second", "synthetic third")
]


def record(record_id, samples):
    return {
        "Id": record_id,
        "Category": "vulnerable driver",
        "Tags": ["AcmeDriver.sys"],
        "Verified": "TRUE",
        "Author": "Association tests",
        "Created": "2026-01-01",
        "MitreID": "T1068",
        "Resources": [],
        "KnownVulnerableSamples": samples,
    }


class SampleAssociationTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.manifest = self.root / MANIFEST.name
        self.data = {"Associations": {MIRROR: {"Owner": OWNER, "SHA256": [HASHES[1], HASHES[0]]}}}
        samples = [
            {"SHA256": value, "LoadsDespiteHVCI": "FALSE", "Filename": "AcmeDriver.sys"}
            for value in HASHES
        ]
        self.records = {
            OWNER: record(OWNER, samples),
            MIRROR: record(MIRROR, [copy.deepcopy(samples[1]), copy.deepcopy(samples[0])]),
            UNRELATED: record(UNRELATED, [{**samples[1], "Filename": "AnotherDriver.sys"}]),
        }

    def check(self):
        self.manifest.write_text(yaml.safe_dump(self.data), encoding="utf-8")
        validate_sample_associations(self.records, self.manifest)

    def test_owner_can_have_other_samples_and_differing_order(self):
        self.records[MIRROR]["Resources"] = ["mirror-specific context"]
        self.records[MIRROR]["Tags"] = ["AcmeDRIVER.sys"]
        self.records[MIRROR]["KnownVulnerableSamples"][0] = dict(
            reversed(list(self.records[MIRROR]["KnownVulnerableSamples"][0].items()))
        )
        before = copy.deepcopy(self.records)
        self.check()
        self.assertEqual(self.records, before)

    def test_missing_owner_and_self_or_chained_owner_fail(self):
        with self.assertRaisesRegex(SafetyError, "another mirror"):
            self.data["Associations"][MIRROR]["Owner"] = MIRROR
            self.check()
        self.data["Associations"][MIRROR]["Owner"] = OWNER
        self.data["Associations"][OWNER] = {"Owner": UNRELATED, "SHA256": [HASHES[0]]}
        with self.assertRaisesRegex(SafetyError, "another mirror"):
            self.check()
        del self.data["Associations"][OWNER]
        del self.records[OWNER]
        with self.assertRaisesRegex(SafetyError, "existing catalog record"):
            self.check()

    def test_missing_mirror_or_owner_digest_fails(self):
        mirror = self.records.pop(MIRROR)
        with self.assertRaisesRegex(SafetyError, "existing catalog record"):
            self.check()
        self.records[MIRROR] = mirror
        sample = self.records[OWNER]["KnownVulnerableSamples"][1]
        sample["Authentihash"] = {"SHA256": sample.pop("SHA256")}
        with self.assertRaisesRegex(SafetyError, "exactly one sample"):
            self.check()

    def test_ambiguous_owner_digest_fails_even_if_one_sample_is_exact(self):
        owned = self.records[OWNER]["KnownVulnerableSamples"]
        owned.append({**owned[1], "Filename": "AcmeDriverRenamed.sys"})
        with self.assertRaisesRegex(SafetyError, "exactly one sample"):
            self.check()

    def test_mirror_missing_sample_or_wrong_order_fails(self):
        samples = self.records[MIRROR]["KnownVulnerableSamples"]
        samples.reverse()
        with self.assertRaisesRegex(SafetyError, "reviewed order"):
            self.check()
        samples.pop()
        with self.assertRaisesRegex(SafetyError, "sample count"):
            self.check()

    def test_record_category_and_effective_scope_must_match(self):
        self.records[MIRROR]["DetectionScope"] = "active"
        self.check()
        self.records[MIRROR]["Category"] = "malicious"
        with self.assertRaisesRegex(SafetyError, "same Category"):
            self.check()
        self.records[MIRROR]["Category"] = self.records[OWNER]["Category"]
        self.records[MIRROR]["DetectionScope"] = "context-only"
        with self.assertRaisesRegex(SafetyError, "same DetectionScope"):
            self.check()

    def test_rejects_value_type_provenance_or_sample_scope_changes(self):
        owner = self.records[OWNER]["KnownVulnerableSamples"][1]
        mirror = self.records[MIRROR]["KnownVulnerableSamples"][0]
        for key, owner_value, mirror_value in (
            ("ObservedValue", True, 1),
            ("ObservedValue", 0.0, -0.0),
            ("Publisher", "Original Publisher", "Other Publisher"),
            ("DetectionScope", "active", "context-only"),
        ):
            with self.subTest(field=key), self.assertRaisesRegex(SafetyError, "full typed observation"):
                owner[key] = owner_value
                mirror[key] = mirror_value
                try:
                    self.check()
                finally:
                    del owner[key], mirror[key]

    def test_rejects_unknown_fields_or_repeated_and_invalid_digests(self):
        association = self.data["Associations"][MIRROR]
        association["Samples"] = []
        with self.assertRaisesRegex(SafetyError, "Supply Owner"):
            self.check()
        del association["Samples"]
        association["SHA256"] = [HASHES[1], HASHES[1]]
        with self.assertRaisesRegex(SafetyError, "only once"):
            self.check()
        association["SHA256"] = ["not-a-digest"]
        with self.assertRaisesRegex(SafetyError, "actual SHA256"):
            self.check()

    def test_manifest_missing_or_duplicate_key_fails(self):
        with self.assertRaisesRegex(SafetyError, "valid sample association manifest"):
            validate_sample_associations(self.records, self.manifest)
        self.manifest.write_text("Associations: {}\nAssociations: {}\n", encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "duplicate field"):
            validate_sample_associations(self.records, self.manifest)

    def test_validator_pipeline_reports_association_drift(self):
        source = self.root / "yaml"
        source.mkdir()
        self.records[MIRROR]["KnownVulnerableSamples"][0]["Publisher"] = "Another publisher"
        for ident, data in self.records.items():
            (source / f"{ident}.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
        self.manifest.write_text(yaml.safe_dump(self.data), encoding="utf-8")
        schema = ROOT / "bin/spec/drivers.spec.json"
        self.assertEqual(validate_schema(source, schema, False, self.root), (False, []))
        error, findings = validate_schema(source, schema, False, self.root, self.manifest)
        self.assertTrue(error)
        self.assertEqual(len(findings), 1)
        self.assertIn("[sample-association]", findings[0])

    def test_current_catalog_declares_four_reviewed_pairs(self):
        known = {
            "16d8962b-cf96-432f-8a43-d41f06828f56": ("0f59ce3b-20ac-41ba-8010-2abc74827eb8", 45),
            "7a722cd5-69ec-4680-9f20-9387f249a891": ("855ade1f-8a9e-4c9d-ab8e-d7e409609852", 10),
            "90afa27c-0f67-46a6-b4a9-809f55157c71": ("351ff5ca-f07b-4eb6-9300-d5d31514defb", 6),
            "da7314dc-6cf1-4d74-a0d1-796fc08944f8": ("9c3c6e89-3916-498f-81e5-da057ab3ed42", 17),
        }
        associations = load_yaml(MANIFEST.read_text(encoding="utf-8"))["Associations"]
        ids = set()
        for mirror, (owner, count) in known.items():
            self.assertEqual(associations[mirror]["Owner"], owner)
            self.assertEqual(len(associations[mirror]["SHA256"]), count)
            ids.update((mirror, owner))
        # The fixture's four reviewed pairs stay independently parseable. Other
        # declared pairs can be added without expanding this regression fixture.
        ids.update(associations)
        ids.update(association["Owner"] for association in associations.values())
        records = {
            ident: yaml.safe_load((ROOT / "yaml" / f"{ident}.yaml").read_text(encoding="utf-8"))
            for ident in ids
        }
        validate_sample_associations(records)


if __name__ == "__main__":
    unittest.main()
