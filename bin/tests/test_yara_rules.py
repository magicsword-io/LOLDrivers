"""VersionInfo and exact-hash YARA rules: libyara atom prediction, rule forms, native matches."""

import contextlib
from dataclasses import replace
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yara
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bin"))
from detection_generation import YARA_PATHS, yara_text
from generated_safety import OutputValidator
from indicator_safety import SafetyError
import yara_rules

TARGETED = ROOT / "drivers/3a00cd7cb37b2b4bfaa9e7715fdd13d5.bin"
UNRELATED = ROOT / "drivers/8ff0f73158ec15de8e548b00608c5822.bin"
HYDRATED = TARGETED.exists() and not TARGETED.read_bytes().startswith(yara_rules.LFS_POINTER)


def catalog_record(record_id):
    return yaml.safe_load((ROOT / "yaml" / (record_id + ".yaml")).read_text())


def signer_subjects(data):
    """Signer subjects as libyara's pe module reports them."""
    found = []
    yara.compile(source='import "pe" rule r { condition: true }').match(
        data=data, which_callbacks=yara.CALLBACK_NON_MATCHES,
        modules_callback=lambda module: found.append(module) or yara.CALLBACK_CONTINUE)
    return [s["subject"].decode() if isinstance(s["subject"], bytes) else s["subject"]
            for s in found[0].get("signatures") or []]


def without_signature(data):
    """The same PE file with an empty security directory entry."""
    data = bytearray(data)
    optional = struct.unpack_from("<I", data, 0x3C)[0] + 24
    directories = optional + (112 if struct.unpack_from("<H", data, optional)[0] == 0x20B else 96)
    struct.pack_into("<II", data, directories + 4 * 8, 0, 0)
    return bytes(data)


class LibyaraAtomTests(unittest.TestCase):
    def test_wide_atoms_match_libyara_4_5(self):
        # expected values taken from the Aho-Corasick automaton of libyara 4.5.4
        cases = {
            b"ATSZIO.sys": b"ZI",
            b"Truesight": b"Tr",
            b"1.0.0.5": b"1.",
            b"Copyright (C) 2012": b"20",
            b"Kq": b"Kq",
            b"Adlice Software": b"Ad",
        }
        for text, atom in cases.items():
            self.assertEqual(yara_rules.libyara_wide_atom(text), atom, text)


class AnchorTests(unittest.TestCase):
    """The string of a rule must name the driver, not only have a rare atom."""

    BIGRAMS = {b"C)": 1.0, b"Z,": 1.0, b"ma": 9000.0, b"rt": 79000.0, b"Re": 500.0}

    def anchor(self, **values):
        anchor = yara_rules.choose_anchor(list(values.items()), self.BIGRAMS)
        return anchor and anchor[:2]

    def test_complete_file_name_wins_over_a_fragment_with_a_rarer_atom(self):
        # asmmap64.sys had the string "C)" from its copyright line
        self.assertEqual(self.anchor(
            FileVersion="1.1.7.123 built by: WinDDK", ProductVersion="1.1.7.123", InternalName="asmmap.sys",
            OriginalFilename="asmmap.sys", LegalCopyright="Copyright (C)"), ("OriginalFilename", "asmmap.sys"))
        self.assertEqual(self.anchor(FileDescription="ZAM", CompanyName="Zemana Ltd.", ProductName="ZAM"),
                         ("CompanyName", "Zemana Ltd."))

    def test_product_name_replaces_a_file_name_with_a_common_atom(self):
        values = {"OriginalFilename": "rtport.sys", "ProductName": "Realtek Port Tool"}
        with mock.patch.object(yara_rules, "libyara_wide_atom", lambda text: text[:2]):
            self.assertEqual(self.anchor(**values), ("ProductName", "Realtek Port Tool"))
            with mock.patch.object(yara_rules, "COMMON_ATOM_RATE", 80000):
                self.assertEqual(self.anchor(**values), ("OriginalFilename", "rtport.sys"))

    def test_values_that_do_not_name_the_driver_are_no_anchor(self):
        for values in (
                {"FileVersion": "2.1.1.0", "ProductVersion": "2.1.1.0", "LegalCopyright": "Copyright (c) 2007 - 2017 "},
                {"FileVersion": "NVFLASH 5.1", "ProductVersion": "5.1", "LegalCopyright": "\u7248\u6743 (C) 2010-2026"},
                {"CompanyName": "Microsoft Corporation", "ProductName": "Windows (R) Win 7 DDK driver", "InternalName": "driver.sys"},
                {"CompanyName": "AB Inc.", "ProductName": "ZAM", "FileDescription": "Kernel Mode Driver"}):
            self.assertIsNone(self.anchor(**values), values)
            row = tuple(values.get(key, "") for key in yara_rules.VERSION_INFO_KEYS)
            self.assertIsNone(yara_rules.rule_values(row), values)

    def test_blank_values_do_not_count_but_stay_as_checks(self):
        row = dict.fromkeys(yara_rules.VERSION_INFO_KEYS, " ")
        row.update(OriginalFilename="ZYArKit", InternalName="ZYArKit")
        self.assertIsNone(yara_rules.rule_values(tuple(row.values())))
        row["FileVersion"] = "2.0.13.5"
        self.assertEqual(yara_rules.rule_values(tuple(row.values())), tuple(row.values()))

    def test_blank_product_name_tells_a_driver_from_the_regular_build(self):
        """Process Explorer 15.00: two builds that differ only in the blank values."""
        values = {"FileDescription": " " * 16, "CompanyName": "Sysinternals - www.sysinternals.com", "FileVersion": "15.00",
                  "InternalName": "procexp.sys", "ProductName": " " * 16, "OriginalFilename": "procexp.Sys"}
        pairs = [(key, values[key]) for key in yara_rules.VERSION_INFO_KEYS if key in values]
        strings, condition = yara_rules.strict_detection(pairs, "", [], yara_rules.load_bigram_table())
        self.assertEqual(len(strings), 1)
        self.assertIn('"procexp.', strings[0])
        for key in ("FileDescription", "ProductName"):
            self.assertIn('and for any vi in pe.version_info_list : (vi.key == "%s" and vi.value startswith "%s")'
                          " /* blank in this driver */" % (key, " " * 16), condition)
        self.assertEqual(sum("blank" in line for line in condition), 2)
        strings, _condition = yara_rules.loose_detection(pairs)
        self.assertEqual(len(strings), len(pairs))

    def test_every_sample_in_the_table_gets_a_complete_value_or_no_rule(self):
        table, bigrams = yara_rules.read_sample_table(ROOT / "drivers"), yara_rules.load_bigram_table()
        checked = 0
        for sha256, row in table.items():
            values = yara_rules.rule_values(row["version_info"])
            if values is None:
                continue
            key, anchor, _rate = yara_rules.choose_anchor(zip(yara_rules.VERSION_INFO_KEYS, values), bigrams)
            self.assertNotIn(key, ("FileVersion", "ProductVersion"), sha256)
            self.assertEqual(anchor, dict(zip(yara_rules.VERSION_INFO_KEYS, values))[key].strip(), sha256)
            self.assertGreaterEqual(len(anchor), 6, sha256)
            checked += 1
        self.assertGreater(checked, 1000)


class RuleFormTests(unittest.TestCase):
    def test_latin1_values_are_compared_in_both_engine_forms(self):
        check = yara_rules.version_info_check("LegalCopyright", "© Acme")
        self.assertIn('vi.key == "LegalCopyright"', check)
        self.assertIn('vi.value startswith "\\xa9 Acme"', check)
        self.assertIn('vi.value startswith "\\xc2\\xa9 Acme"', check)

    def test_quotes_and_backslashes_are_escaped(self):
        self.assertEqual(yara_rules.yara_escape(b'a"b\\c'), 'a\\"b\\\\c')

    def test_non_latin1_values_stay_hex_strings(self):
        strings, condition = yara_rules.strict_detection(
            [("CompanyName", "安信"), ("FileVersion", "1.0"), ("InternalName", "anxin.sys")], "uint16(0) == 0x5a4d and ", [], {})
        self.assertEqual(len(strings), 2)
        self.assertEqual(strings[0], '$a = "anxin.sys" wide /* InternalName */')
        self.assertTrue(strings[1].startswith("$p1 = { 43006f00"))
        self.assertIn('and for any vi in pe.version_info_list : (vi.key == "FileVersion" and vi.value startswith "1.0")', condition)


    def test_size_limit_is_above_the_file_size(self):
        binary = yara_rules.Binary("a.bin", {}, 100 * 1024, None)
        self.assertEqual(binary.size_limit_kb, 200)  # `filesize < 100KB` would miss it
        self.assertEqual(replace(binary, size=100 * 1024 - 1).size_limit_kb, 100)

    def test_renamed_exclusion_uses_every_known_name(self):
        record = {"Id": "x", "Category": "vulnerable driver", "KnownVulnerableSamples": [{"SHA256": "0" * 64}],
                  "Tags": ["iqvw64e.sys", "NalDrv.sys", "IMFForceDelete", "Some product *"]}
        info = tuple("iQVW64.SYS" if key == "OriginalFilename" else "" for key in yara_rules.VERSION_INFO_KEYS)
        names = yara_rules.known_filenames([record], info)
        self.assertEqual(names, ["imfforcedelete.sys", "iqvw64.sys", "iqvw64e.sys", "naldrv.sys"])
        rules = yara.compile(source="rule r { condition: true %s }" % yara_rules.renamed_exclusion(names),
                             externals={"filename": ""})
        for name, renamed in (("naldrv.sys", False), ("IQVW64.sys", False), (r"C:\Windows\iqvw64e.sys", False),
                              ("/mnt/c/NalDrv.sys", False), ("xNalDrv.sys", True), ("update.sys", True)):
            self.assertEqual(bool(rules.match(data=b"x", externals={"filename": name})), renamed, name)


def native_validator():
    path = ROOT / "bin/yara-generator/validate-malicious-rules.py"
    spec = importlib.util.spec_from_file_location("native_validator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def active_record(**hashes):
    return {"Id": "x", "Category": "vulnerable driver", "Tags": ["x.sys"], "KnownVulnerableSamples": [hashes]}


class SampleTableTests(unittest.TestCase):
    def test_missing_sample_directory_does_not_empty_the_rules(self):
        with tempfile.TemporaryDirectory() as folder:
            drivers = self.checkout(folder, [], [])
            shutil.rmtree(drivers)
            with self.assertRaisesRegex(SafetyError, "sample directory is missing"):
                yara_rules.load_binaries([], drivers)
            run = subprocess.run([sys.executable, str(ROOT / "bin/yara-generator/yara-generator.py"), "-d", str(drivers),
                                  "-o", folder + "/out"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertFalse(Path(folder, "out").exists())

    def test_table_with_other_keys_is_rebuilt_from_bytes(self):
        data = b"not a PE file"
        hashes = {a: yara_rules.hashlib.new(a.lower(), data).hexdigest() for a in ("MD5", "SHA1", "SHA256")}
        with tempfile.TemporaryDirectory() as folder:
            drivers = self.checkout(folder, [], [("1" * 32 + ".bin", "3" * 64, 10)])
            table = Path(folder) / yara_rules.SAMPLE_TABLE
            table.write_text(table.read_text().replace('"FileDescription", ', ""))
            (drivers / "a.bin").write_bytes(data)
            self.assertEqual(len(yara_rules.load_binaries([active_record(**hashes)], drivers)), 1)
            with self.assertRaisesRegex(SafetyError, "unhydrated-lfs"):
                yara_rules.load_binaries([active_record(SHA256="3" * 64)], drivers)

    """Most CI jobs see Git LFS pointers; the rules must not depend on that."""

    def checkout(self, folder, binaries, pointers):
        drivers = Path(folder) / "drivers"
        drivers.mkdir()
        table = Path(folder) / yara_rules.SAMPLE_TABLE
        table.parent.mkdir(parents=True)
        table.write_text(yara_rules.sample_table_text(binaries))
        for name, sha256, size in pointers:
            (drivers / name).write_text("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n" % (sha256, size))
        return drivers

    def test_pointers_resolve_through_the_table(self):
        info = ("© 安信",) + ("",) * (len(yara_rules.VERSION_INFO_KEYS) - 1)
        binaries = [yara_rules.Binary("a.bin", {"MD5": "1" * 32, "SHA1": "2" * 40, "SHA256": "3" * 64}, 10, info),
                    yara_rules.Binary("b.bin", {"MD5": "4" * 32, "SHA1": "5" * 40, "SHA256": "6" * 64}, 20, None)]
        with tempfile.TemporaryDirectory() as folder:
            drivers = self.checkout(folder, binaries, [("a.bin", "3" * 64, 10), ("b.bin", "6" * 64, 20)])
            records = [active_record(SHA256="3" * 64), active_record(SHA1="5" * 40)]
            self.assertEqual(yara_rules.load_binaries(records, drivers), binaries)
            OutputValidator(records).validate(Path(folder) / yara_rules.SAMPLE_TABLE)
            # a sample that is not in an active record never reaches the table or a rule
            self.assertEqual(yara_rules.load_binaries(records[:1], drivers), binaries[:1])
            with self.assertRaisesRegex(SafetyError, "unknown-or-excluded-hash"):
                OutputValidator(records[:1]).validate(Path(folder) / yara_rules.SAMPLE_TABLE)

    def test_pointer_without_a_table_row_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            drivers = self.checkout(folder, [], [("1" * 32 + ".bin", "3" * 64, 10)])
            for record in (active_record(SHA256="3" * 64), active_record(MD5="1" * 32)):
                with self.assertRaisesRegex(SafetyError, "unhydrated-lfs.*git lfs pull"):
                    yara_rules.load_binaries([record], drivers)
            self.assertEqual(yara_rules.load_binaries([active_record(SHA256="9" * 64)], drivers), [])

    def test_bytes_win_over_the_table(self):
        data = b"not a PE file"
        hashes = {a: yara_rules.hashlib.new(a.lower(), data).hexdigest() for a in ("MD5", "SHA1", "SHA256")}
        with tempfile.TemporaryDirectory() as folder:
            drivers = self.checkout(folder, [yara_rules.Binary("a.bin", hashes, 1, ("x",) * 8)], [])
            (drivers / "a.bin").write_bytes(data)
            self.assertEqual(yara_rules.load_binaries([active_record(**hashes)], drivers), [yara_rules.Binary("a.bin", hashes, len(data), None)])

    def test_validator_rejects_a_malformed_table(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample-versioninfo.json"
            table = json.loads(yara_rules.sample_table_text([]))
            table["samples"]["3" * 64] = {"md5": "1" * 32, "sha1": "2" * 40, "size": 10, "version_info": ["too short"]}
            path.write_text(json.dumps(table))
            with self.assertRaisesRegex(SafetyError, "sample-table"):
                OutputValidator([]).validate(path)


@unittest.skipUnless(HYDRATED, "needs the LFS sample objects (git lfs pull)")
class RealSampleTests(unittest.TestCase):
    """The same records as the shared-signer test in test_indicator_safety.py."""

    @classmethod
    def setUpClass(cls):
        cls.first = catalog_record("08adabb3-7336-43de-a980-e23a55081f19")
        cls.second = catalog_record("0f59ce3b-20ac-41ba-8010-2abc74827eb8")
        cls.binaries = [yara_rules.load_binary(path, {}, yara_rules.active_hashes([cls.first, cls.second])) for path in (TARGETED, UNRELATED)]

    def text(self, kind, renamed=False):
        return yara_text([self.first], self.first["Category"], kind, renamed, self.binaries)

    def test_strict_rules_match_the_sample_not_an_unrelated_driver_of_the_same_signer(self):
        text = self.text("strict")
        self.assertNotIn("hash.", text)
        rules = yara.compile(source=text)
        self.assertTrue(rules.match(filepath=str(TARGETED)))
        self.assertFalse(rules.match(filepath=str(UNRELATED)))

    def test_strict_rules_need_a_whole_pe_file_loose_rules_find_embedded_drivers(self):
        embedded = b"\x00" * 512 + TARGETED.read_bytes()
        self.assertFalse(yara.compile(source=self.text("strict")).match(data=embedded))
        self.assertTrue(yara.compile(source=self.text("loose")).match(data=embedded))

    def test_renamed_rules_exclude_the_known_filename(self):
        rules = yara.compile(source=self.text("strict", renamed=True), externals={"filename": ""})
        data = TARGETED.read_bytes()
        self.assertFalse(rules.match(data=data, externals={"filename": "WDTKernel.sys"}))
        self.assertTrue(rules.match(data=data, externals={"filename": "renamed.sys"}))

    def test_meta_is_kept(self):
        text = self.text("strict")
        for field in ("description", "author", "reference", "source", "category", "hash", "date", "score"):
            self.assertIn("        %s = " % field, text)

    def native_scan(self, change=lambda root: None):
        """Status and summary of the native scan of a checkout with only the first sample."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("yaml", "drivers", "detections/yara"):
                (root / name).mkdir(parents=True)
            shutil.copy(ROOT / "yaml" / (self.first["Id"] + ".yaml"), root / "yaml")
            shutil.copy(TARGETED, root / "drivers")
            (root / yara_rules.SAMPLE_TABLE).write_text(yara_rules.sample_table_text(self.binaries[:1]))
            for name, (category, kind, renamed) in YARA_PATHS.items():
                path = root / "detections/yara" / name
                path.parent.mkdir(exist_ok=True)
                path.write_text(yara_text([self.first], category, kind, renamed, self.binaries[:1]))
            change(root)
            argv = ["x", "--repo-root", folder, "--skip-generate", "--all-categories", "--output-dir", folder + "/out"]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                status = native_validator().main()
            return status, json.loads((root / "out/summary.json").read_text())

    def test_native_scan_requires_versioninfo_rules_and_a_correct_table(self):
        self.assertEqual(self.native_scan()[0], 0)

        def drop_rules(root):
            path = root / "detections/yara/yara-rules_vuln_drivers_strict.yar"
            path.write_text(yara_text([], "vulnerable driver", "strict"))
        status, summary = self.native_scan(drop_rules)
        self.assertEqual((status, [m["rules"] for m in summary["missing"]]), (1, ["yara-rules_vuln_drivers_strict.yar"]))

        def shorten_value(root):
            path = root / yara_rules.SAMPLE_TABLE
            text = path.read_text()
            path.write_text(text.replace('"WDTKernel.sys"', '"WDT"'))
            self.assertNotEqual(path.read_text(), text)
        for change in (shorten_value, lambda root: (root / yara_rules.SAMPLE_TABLE).unlink()):
            status, summary = self.native_scan(change)
            self.assertEqual((status, len(summary["stale_table_rows"])), (1, 1))

    def test_table_matches_the_sample_bytes(self):
        table = yara_rules.read_sample_table(ROOT / "drivers")
        for binary in self.binaries:
            row = table[binary.hashes["SHA256"]]
            self.assertEqual((row["md5"], row["sha1"], row["size"], tuple(row["version_info"])),
                             (binary.hashes["MD5"], binary.hashes["SHA1"], binary.size, binary.version_info))

    def test_copied_versioninfo_excludes_the_genuine_signer(self):
        """The sample stands in for a malicious copy: with a foreign vendor name the rule
        matches, signed by the vendor (or unsigned) it behaves as described."""
        values = dict(zip(yara_rules.VERSION_INFO_KEYS, self.binaries[0].version_info))
        identity = (values["CompanyName"], values["OriginalFilename"])
        data = TARGETED.read_bytes()
        subjects = signer_subjects(data)
        self.assertIn(yara_rules.MICROSOFT_DRIVER_SIGNER, " ".join(subjects))
        original = dict(yara_rules.COPIED_VERSION_INFO), yara_rules.MICROSOFT_DRIVER_SIGNER
        try:
            yara_rules.COPIED_VERSION_INFO[identity] = "Vendor that did not sign"
            by_microsoft = self.text("strict")
            yara_rules.MICROSOFT_DRIVER_SIGNER = "Nobody"
            by_nobody = self.text("strict")
            yara_rules.COPIED_VERSION_INFO[identity] = "Microsoft Windows Hardware"
            by_vendor = self.text("strict")
            loose = self.text("loose")
            renamed = self.text("strict", renamed=True)
        finally:
            yara_rules.COPIED_VERSION_INFO.clear()
            yara_rules.COPIED_VERSION_INFO.update(original[0])
            yara_rules.MICROSOFT_DRIVER_SIGNER = original[1]
        unsigned = without_signature(data)
        self.assertEqual(signer_subjects(unsigned), [])
        for text, signed_match in ((by_microsoft, False), (by_nobody, True), (by_vendor, False)):
            rules = yara.compile(source=text)
            self.assertEqual(bool(rules.match(data=data)), signed_match, text)
            self.assertTrue(rules.match(data=unsigned), "an unsigned copy must match")
            self.assertNotIn("filesize", text)
            self.assertTrue(rules.match(data=unsigned + b"\0" * (3 << 20)), "appended data must not hide a copy")
        self.assertNotIn("rule ", loose)  # no signature in embedded or memory data
        with tempfile.TemporaryDirectory() as folder:
            for text in (by_microsoft, renamed):
                path = Path(folder) / "rules.yar"
                path.write_text(text)
                OutputValidator([self.first]).validate(path)
                for broken in (re.sub(r"and not for any sig", "or for any sig", text),
                               re.sub(r"(?m)^ +and not for any sig.*\n", "", text)):  # no size limit either
                    self.assertNotEqual(broken, text)
                    path.write_text(broken)
                    with self.assertRaises(SafetyError):
                        OutputValidator([self.first]).validate(path)

    def test_validator_accepts_generated_rules_and_rejects_broader_ones(self):
        validator = OutputValidator([self.first, self.second])
        text = self.text("strict")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.yar"
            path.write_text(text)
            validator.validate(path)
            for broken in (re.sub(r"filesize < \d+KB and ", "", text),
                           text.replace("and all of them", "and any of them"),
                           text.replace("and all of them", "and all of them or true"),
                           text.replace('" wide /*', '" ascii wide nocase /*')):
                self.assertNotEqual(broken, text)
                path.write_text(broken)
                with self.assertRaises(SafetyError):
                    validator.validate(path)
            for weak in ("TKernel", "WDTKernel.sy", "1.4.1.0", "Copyright", "C)"):
                broken = text.replace('$a = "WDTKernel.sys"', '$a = "%s"' % weak)
                self.assertNotEqual(broken, text)
                path.write_text(broken)
                with self.assertRaisesRegex(SafetyError, "yara-weak-strings"):
                    validator.validate(path)
            loose = self.text("loose")
            path.write_text(loose)
            validator.validate(path)
            path.write_text(re.sub(r"(?m)^ +\$ = .*/\* (?!FileVersion|ProductVersion).*\n", "", loose))
            with self.assertRaisesRegex(SafetyError, "yara-weak-strings"):
                validator.validate(path)
            path.write_text(yara_text([self.second], self.second["Category"], "strict", False, self.binaries))
            OutputValidator([self.second]).validate(path)
            with self.assertRaisesRegex(SafetyError, "unknown-or-excluded-hash"):
                OutputValidator([self.first]).validate(path)


if __name__ == "__main__":
    unittest.main()
