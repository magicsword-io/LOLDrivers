"""YARA rules for the LOLDrivers catalog.

Two kinds of rules:

- VersionInfo rules (the five established rule files). They use the PE VersionInfo
  values of the known samples, read statically from the sample bytes in drivers/.
  Strict sets check whole PE files: one anchor string, the complete name of the driver, plus
  pe.version_info_list checks. Non-strict sets search the UTF-16 key/value pairs
  anywhere in the data, which also finds embedded drivers and drivers in memory images.
  No VersionInfo rule hashes the scanned file. A sample whose values do not name the driver
  (only version numbers, a bare copyright line, generic words) gets no VersionInfo rule.
- Exact-hash rules (separate files under hash-only/). hash.<alg>(0, filesize) for every
  sample. The hash module hashes every scanned file in full, so these files are expensive
  in a general-purpose YARA scan; hash scanners should use detections/hashes/ instead.

Most CI jobs keep the samples as Git LFS pointers. The generated sample table
(SAMPLE_TABLE) holds the hashes, size and VersionInfo values of the active samples, so the rules
can be regenerated without the sample bytes. Bytes always win over the table.
"""

from __future__ import annotations

import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from indicator_safety import RAW, detection_names, detection_record, fail

REPO = Path(__file__).resolve().parents[1]
BIGRAM_TABLE = REPO / "bin/yara-generator/utf16-bigram-frequencies.tsv"
REFERENCE = "https://github.com/magicsword-io/LOLDrivers"
AUTHOR = "Florian Roth"
LFS_POINTER = b"version https://git-lfs.github.com/spec/v1"
LFS_POINTER_FILE = re.compile(rb"\Aversion https://git-lfs\.github\.com/spec/v1\r?\n"
                              rb"oid sha256:([0-9a-f]{64})\r?\nsize ([1-9][0-9]*)\r?\n\Z")
# Generated with the rules; read from the checkout that holds drivers/
SAMPLE_TABLE = "detections/yara/sample-versioninfo.json"

# VersionInfo values used in the rules, in the order they appear in the rules
VERSION_INFO_KEYS = (
    "FileDescription", "CompanyName", "FileVersion", "ProductVersion",
    "InternalName", "ProductName", "OriginalFilename", "LegalCopyright",
)
# A rule needs at least this many VersionInfo values that are not empty or blank
MIN_VALUES = 3
# Samples without a VersionInfo rule (see the generator README)
SKIP_SAMPLES = {
    "3748096bd604a91bc26b2aa1c6883fce.bin",  # driver_290bc782.sys
}
# Malicious drivers that carry the complete VersionInfo of a genuine product, so the values
# alone also describe the genuine file: (CompanyName, OriginalFilename) -> name in the
# signer subject of the genuine file. Strict rules exclude files with that signer or with
# Microsoft's driver signature; non-strict rules, which also see data without a signature
# (embedded files, memory), are not generated. Copies that changed one of the values, e.g.
# the file name (windbg.sys, SRVNET2.SYS), cannot match the genuine file and need no entry.
# As no non-strict rule backs them up, the strict rules have no file size limit.
COPIED_VERSION_INFO = {
    ("CrowdStrike, Inc.", "CSAgent.sys"): "CrowdStrike",
    ("Palo Alto Networks, Inc.", "cyvrlpc.sys"): "Palo Alto Networks",
    ("Palo Alto Networks, Inc.", "tdevflt.sys"): "Palo Alto Networks",
    ("Tonec Inc.", "idmtdi.sys"): "Tonec",
}
# Signs the drivers that vendors submit to Microsoft, with or without the vendor's signature
MICROSOFT_DRIVER_SIGNER = "Microsoft Windows Hardware Compatibility Publisher"
# Values that can be the anchor string of a rule, in order of preference: (keys, minimum length,
# minimum number of characters in words that are not generic). Versions are never an anchor.
ANCHOR_TIERS = (
    (("OriginalFilename", "InternalName"), 8, 4),
    (("ProductName", "FileDescription"), 8, 4),
    (("OriginalFilename", "InternalName", "ProductName", "FileDescription"), 6, 3),  # "hax.sys", "DBUtil"
    (("CompanyName", "LegalCopyright"), 8, 4),
)
# A file name whose atom occurs more often than this (per GB of PE files) gives way to a
# product name or description with a rarer atom
COMMON_ATOM_RATE = 30000
# Words that say nothing about which driver it is: legal forms, platforms, driver terms and
# words that several unrelated vendors use in their VersionInfo values
GENERIC_WORDS = frozenset("""
    a access adapter advanced agent all amd64 an and anti antivirus any api app application audio auto
    based binary bios bit build built bus by c center check class client co code codename com common
    communication company component components config configuration console control controller copyright
    core corp corporation cpu custom data ddk debug debugger default description desktop dev development
    device devices diagnostic diagnostics direct disk display dll driver drivers drv dynamic edition
    endpoint engine event exe executable explorer extension file files filter firewall flash for framework
    free from function general generic gmbh graphics guest handler hardware helper hook host http i i386
    ia64 image in inc incorporated inf information input install installer integration interface internal
    internet io is kernel key keyboard kit kits kmdf layer library limited link llc llp loader local log
    longhorn ltd machine malware management manager map mapping media memory message microsoft mode module
    monitor monitoring mouse n name native net network networking nt o object of on open operating or org
    os output package patch pc pci performance physical platform plugin pnp port portable ports power
    private process processor product products program project protection protocol provider proxy public r
    raw read reader realtime registry release remote reserved resource resources right rights rootkit
    runtime s safe sample script sdk secure security sensor serial server service services session set
    setup shared shell simple socket software source standard storage stream suite support sys system
    systems tdi technologies technology temperature test text the to todo tm tool toolkit tools tracing
    transport type unicode uninstall universal update updater usb used user util utilities utility version
    video view viewer virtual visual wan wdf wdk wdm web wfp win win10 win2k win32 win64 win7 win8 winddk
    window windows with wpp write www x64 x86 xp year your
""".split())
# The old strings had no terminator, so they also matched longer values ("1.0" in
# "1.0.5", "NTIOLib" in "NTIOLib for MSIFrequency_CC"); `startswith` keeps that meaning.
VALUE_OPERATOR = "startswith"

SCORES = {
    # (category, strict, renamed): score
    ("vulnerable driver", False, False): 40,
    ("vulnerable driver", True, False): 40,
    ("vulnerable driver", True, True): 70,
    ("malicious", False, False): 70,
    ("malicious", True, False): 85,
}
HASH_SCORES = {"vulnerable driver": 40, "malicious": 85}


# --- sample bytes ------------------------------------------------------------------

@dataclass(frozen=True)
class Binary:
    name: str
    hashes: dict
    size: int
    version_info: tuple | None

    @property
    def size_limit_kb(self):
        """The next multiple of 100 KB above the file size (`filesize < NKB` must hold)."""
        return (self.size // (100 * 1024) + 1) * 100


def read_version_info(data):
    """VersionInfo strings of a PE file as a tuple in VERSION_INFO_KEYS order, or None."""
    import pefile
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return None
    values = {}
    try:
        pe.parse_data_directories(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"])
        for fileinfo in pe.FileInfo[0]:
            if fileinfo.Key.decode() == "StringFileInfo":
                for table in fileinfo.StringTable:
                    for key, value in table.entries.items():
                        values[key.decode()] = value.decode()
    except Exception:
        return None
    # no pe.close(): there is no file to close, and it forces a full garbage collection
    return tuple(values.get(key, "") for key in VERSION_INFO_KEYS)


def read_sample_table(drivers_path):
    """SHA256 -> table row of the checkout that holds drivers_path; {} without a usable table."""
    path = Path(drivers_path).parent / SAMPLE_TABLE
    if not path.is_file():
        return {}
    table = json.loads(path.read_text(encoding="ascii"))
    if table["version_info_keys"] != list(VERSION_INFO_KEYS):
        # Written for other keys: no row is usable. Sample bytes rebuild the table, and
        # load_binary() reports the pointers that have to be pulled for that.
        return {}
    return table["samples"]


def table_row(binary):
    """The row of a sample in the sample table."""
    return {"md5": binary.hashes["MD5"], "sha1": binary.hashes["SHA1"], "size": binary.size,
            "version_info": None if binary.version_info is None else list(binary.version_info)}


def sample_table_text(binaries):
    """The sample table: one line per sample, sorted by SHA256."""
    rows = {binary.hashes["SHA256"]: table_row(binary) for binary in binaries}
    lines = ['    "%s": %s' % (sha256, json.dumps(rows[sha256])) for sha256 in sorted(rows)]
    return ('{\n  "description": "VersionInfo values of the cataloged samples in drivers/, generated by bin/gen-files.py",\n'
            '  "version_info_keys": %s,\n  "samples": {\n%s\n  }\n}\n'
            % (json.dumps(list(VERSION_INFO_KEYS)), ",\n".join(lines)))


def active_hashes(records):
    """(algorithm, hash) of every sample that may appear in a detection."""
    return {(a, sample[a].lower()) for record in records
            for sample in detection_record(record)["KnownVulnerableSamples"] for a in RAW if a in sample}


def load_binary(path, table, active):
    """The sample file as a Binary, or None if no active catalog sample refers to it."""
    data = path.read_bytes()
    if not data.startswith(LFS_POINTER):
        hashes = {a: hashlib.new(a.lower(), data).hexdigest() for a in RAW}
        if active.isdisjoint(hashes.items()):
            return None
        return Binary(path.name, hashes, len(data), read_version_info(data))
    pointer = LFS_POINTER_FILE.match(data)
    if pointer is None:
        fail(path, "$", path.name, "lfs-pointer", "Restore the Git LFS pointer of this sample.")
    sha256 = pointer[1].decode()
    row = table.get(sha256)
    if row is None or row["size"] != int(pointer[2]):
        # sample files are named after their MD5 (bin/validate.py)
        if active.isdisjoint({("SHA256", sha256), ("MD5", path.stem.lower())}):
            return None
        fail(path, "$", path.name, "unhydrated-lfs", "The sample table has no entry for this sample. Run `git lfs pull "
             "--include=drivers/%s` and `python bin/gen-files.py`, and commit the regenerated files." % path.name)
    hashes = {"MD5": row["md5"], "SHA1": row["sha1"], "SHA256": sha256}
    if active.isdisjoint(hashes.items()):
        return None
    version_info = row["version_info"]
    return Binary(path.name, hashes, row["size"], None if version_info is None else tuple(version_info))


def load_binaries(records, drivers_path):
    """The files of all active catalog samples, read from their bytes or, for Git LFS
    pointers, from the sample table. Context-only and uncataloged files are left out."""
    drivers_path = Path(drivers_path)
    if not drivers_path.is_dir():
        if (drivers_path.parent / SAMPLE_TABLE).is_file():
            fail(drivers_path, "$", str(drivers_path), "samples", "The sample directory is missing. Restore drivers/; without it all VersionInfo rules would be removed.")
        return []
    table = read_sample_table(drivers_path)
    active = active_hashes(records)
    # Every sample file, also those stored without the .bin extension
    paths = sorted(p for p in drivers_path.rglob("*") if p.is_file() and not p.name.startswith("."))
    return [binary for binary in (load_binary(path, table, active) for path in paths) if binary]


def preferred_hash(sample):
    """The catalog hash that identifies a sample in rule names and meta (SHA256 first)."""
    for algorithm in reversed(RAW):
        if algorithm in sample:
            return algorithm, sample[algorithm].lower()
    return None


# --- libyara atoms and anchors ---------------------------------------------------

@lru_cache(maxsize=4)
def load_bigram_table(path=BIGRAM_TABLE):
    """UTF-16 bigram frequencies: b'XY' -> occurrences of 'X\\0Y\\0' per GB of PE files."""
    table = {}
    for line in Path(path).read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        pair, rate = line.split("\t")
        table[bytes.fromhex(pair)] = float(rate)
    return table


def bigram_rate(bigram, bigrams):
    """Expected atom hits per GB for the wide atom of `bigram` (2 bytes, Latin-1)."""
    if bigram in bigrams:
        return bigrams[bigram]
    if all(0x20 <= b < 0x7f for b in bigram):
        return 0.0  # printable ASCII pair not seen in the reference set
    # pairs with Latin-1 or control characters are not in the table: assume they are common
    return max(bigrams.values()) if bigrams else 0.0


def libyara_atom_quality(atom):
    """yr_atoms_heuristic_quality() of libyara 4.x (atoms.c), without its constant offset."""
    quality = 0
    for b in atom:
        if b in (0x00, 0x20, 0xCC, 0xFF):
            quality += 12
        elif 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A:
            quality += 18
        else:
            quality += 20
    unique = set(atom)
    if len(unique) == 1 and atom[0] in (0x00, 0x20, 0x90, 0xCC, 0xFF):
        quality -= 10 * len(atom)
    else:
        quality += 2 * len(unique)
    return quality


def libyara_wide_atom(text):
    """The atom libyara 4.x uses for `"<text>" wide`: the best 4-byte window of the narrow
    text (the first one wins a tie), widened and cut to 4 bytes, i.e. its first 2 characters
    (yr_atoms_extract_from_string, _yr_atoms_wide)."""
    start = 0
    best = libyara_atom_quality(text[:4])
    for i in range(4, len(text)):
        quality = libyara_atom_quality(text[i - 3:i + 1])
        if quality > best:
            best, start = quality, i - 3
    return text[start:start + 2]


def is_latin1(value):
    return all(ord(c) < 0x100 for c in value)


def specific_characters(value):
    """Characters of `value` in words that are neither generic nor a number or version."""
    return sum(len(word) for word in re.findall(r"[a-z0-9]+", value.lower())
               if word not in GENERIC_WORDS and not re.fullmatch(r"v?[0-9]+[a-z]?|[0-9]+bit", word))


def names_driver(value, min_length=ANCHOR_TIERS[2][1], min_specific=ANCHOR_TIERS[2][2]):
    """Whether a complete VersionInfo value is a usable string: printable ASCII, long enough
    and with a specific word. The defaults are the lowest limits of ANCHOR_TIERS."""
    return (len(value) >= min_length and all(" " <= c <= "~" for c in value)
            and specific_characters(value) >= min_specific)


def choose_anchor(pairs, bigrams):
    """The complete VersionInfo value (without surrounding blanks) that serves as the string of
    a rule: the file name of the driver, else its product name or description, else the
    company. Within a tier, and instead of a file name with a very common atom, the value with
    the rarest libyara atom wins. Values are never cut: a fragment such as "C)" or "Z, s" has a
    rare atom but means nothing.

    Returns (key, value, expected hits/GB), or None if no value names the driver; such a
    sample gets no VersionInfo rule."""
    values = {key: value.strip() for key, value in pairs}
    best = None
    for tier, (keys, min_length, min_specific) in enumerate(ANCHOR_TIERS):
        if best and (tier > 1 or best[0] <= COMMON_ATOM_RATE):
            break
        for rank, key in enumerate(keys):
            value = values.get(key, "")
            if names_driver(value, min_length, min_specific):
                candidate = (bigram_rate(libyara_wide_atom(value.encode("ascii")), bigrams), tier, rank, key, value)
                best = min(best or candidate, candidate)
    return best and (best[3], best[4], best[0])


# --- rule text ---------------------------------------------------------------------

def yara_escape(raw):
    """Escape bytes for a YARA text string."""
    out = []
    for b in raw:
        if b == 0x22:
            out.append('\\"')
        elif b == 0x5c:
            out.append("\\\\")
        elif 0x20 <= b < 0x7f:
            out.append(chr(b))
        else:
            out.append("\\x%02x" % b)
    return "".join(out)


def meta_text(value):
    """Printable ASCII text for a meta value."""
    text = "".join(c if 0x20 <= ord(c) < 0x7f else "?" for c in str(value))
    return text.replace("\\", "\\\\").replace('"', '\\"')


def comment_text(value):
    """Printable ASCII version of a value for a /* */ comment ('?' for other characters,
    empty if the value has no ASCII letters or digits at all)."""
    if not any(c.isascii() and c.isalnum() for c in value):
        return ""
    text = "".join(c if 0x20 <= ord(c) < 0x7f else "?" for c in value)
    return text.replace("*/", "* /")


def version_info_check(key, value):
    """VersionInfo check that works in libyara 4.x and YARA-X.

    - pe.version_info_list holds the entries of all VERSIONINFO resources; the
      pe.version_info dictionary keeps only the last value per key, and some drivers carry
      several resources with different values (e.g. Logitech and Logicool)
    - libyara copies the low byte of each UTF-16 character, YARA-X converts to UTF-8, so
      values with Latin-1 characters (e.g. the copyright sign) are compared in both forms"""
    latin1 = value.encode("latin-1")
    check = 'vi.value %s "%s"' % (VALUE_OPERATOR, yara_escape(latin1))
    if any(b >= 0x80 for b in latin1):
        check = '(%s or vi.value %s "%s")' % (check, VALUE_OPERATOR, yara_escape(value.encode("utf-8")))
    line = 'for any vi in pe.version_info_list : (vi.key == "%s" and %s)' % (yara_escape(key.encode("latin-1")), check)
    # Without it, a driver with a blank product name would share its rule with every other
    # build of the product (Process Explorer 15.00). Blank values are never strings of strict rules.
    return line if value.strip() else line + " /* blank in this driver */"


def pair_hex_string(key, value):
    """UTF-16LE key, 1-8 bytes (padding, length fields), UTF-16LE value."""
    return "{ %s[1-8]%s }" % (
        binascii.hexlify(key.encode("utf-16-le")).decode(),
        binascii.hexlify(value.encode("utf-16-le")).decode())


def strict_detection(pairs, condition_prefix, condition_suffixes, bigrams):
    """Strings and condition lines of a strict VersionInfo rule.

    - one anchor string, the complete value that names the driver (see choose_anchor)
    - values with characters < 0x100: pe.version_info_list checks
    - values with characters >= 0x100 (CJK etc.): UTF-16 key/value hex strings; libyara's
      pe module only keeps the low byte of each character"""
    key, value, _rate = choose_anchor(pairs, bigrams)
    strings = ['$a = "%s" wide /* %s */' % (yara_escape(value.encode("ascii")), key)]
    checks = []
    for key, value in pairs:
        if is_latin1(value) and is_latin1(key):
            checks.append(version_info_check(key, value))
        else:
            strings.append("$p%d = %s /* %s %s */" % (
                len(strings), pair_hex_string(key, value), comment_text(key), comment_text(value)))
    condition = ["%sall of them" % condition_prefix]
    condition += ["and %s" % check for check in checks]
    condition += condition_suffixes
    return strings, condition


def loose_detection(pairs):
    """Strings and condition lines of a non-strict VersionInfo rule (any data)."""
    strings = ["$ = %s /* %s %s */" % (pair_hex_string(key, value), comment_text(key), comment_text(value))
               for key, value in pairs]
    return strings, ["all of them"]


def known_filenames(records, version_info):
    """Every name under which a driver is not "renamed": all tags of its catalog records
    (detection_names() keeps only the first one), reviewed names and its OriginalFilename."""
    names = {name for record in records for name in detection_names(record)}
    names.update(tag for record in records for tag in record.get("Tags", []))
    names.add(dict(zip(VERSION_INFO_KEYS, version_info))["OriginalFilename"])
    known = set()
    for name in names:
        name = name.strip().lower()  # matched case-insensitively
        # printable ASCII file names only: other tags are product labels
        if not re.fullmatch(r"[a-z0-9][a-z0-9 ._()+&@#~!$%=,\[\]{}'-]*", name):
            continue
        if not re.search(r"\.[a-z0-9]{2,4}$", name):
            name += ".sys"
        known.add(name)
    return sorted(known)


def renamed_exclusion(names):
    # anchored, so that "xrtcore64.sys" counts as renamed; works for file names and full paths
    exclusions = [r"filename matches /(^|[\\\/])" + re.escape(n) + "$/i" for n in names]
    if not exclusions:
        return ""
    return "and not (" + " or ".join(exclusions) + ")"


def copied_vendor(version_info):
    """Signer name of the genuine product whose VersionInfo a malicious driver copied, or None."""
    values = dict(zip(VERSION_INFO_KEYS, version_info))
    return COPIED_VERSION_INFO.get((values["CompanyName"], values["OriginalFilename"]))


def genuine_exclusion(signer):
    """Condition line that excludes the genuine files of a copied VersionInfo."""
    return ('and not for any sig in pe.signatures : (sig.subject contains "%s" or sig.subject contains "%s")'
            % (signer, MICROSOFT_DRIVER_SIGNER))


def description(kind, category, file_names, renamed, copied=None):
    type_desc = "malicious" if category == "malicious" else "vulnerable"
    names = ", ".join(file_names)
    if kind == "hash":
        return ("Detects %s driver mentioned in LOLDrivers project by its exact file hash - %s. "
                "The rule hashes every scanned file; hash-based scanners should use the hash lists "
                "in detections/hashes/ instead." % (type_desc, names))
    if copied:
        return ("Detects %smalicious driver mentioned in LOLDrivers project that carries the VersionInfo values of a "
                "genuine %s driver - %s. Files signed by %s or by Microsoft's driver signing are excluded."
                % ("renamed " if renamed else "", copied, names, copied))
    if renamed:
        return ("Detects renamed %s driver mentioned in LOLDrivers project using VersionInfo values from the PE header - %s. "
                "A match indicates an unexpected filename and should be treated as more suspicious, "
                "especially outside expected vendor or system driver paths." % (type_desc, names))
    return ("Detects %s driver mentioned in LOLDrivers project using VersionInfo values from the PE header - %s. "
            "Investigate matches in context: expected filenames or standard vendor/system driver locations "
            "can be lower priority, while unexpected filenames or paths are more suspicious." % (type_desc, names))


def rule_text(name, meta, strings, condition):
    lines = ["rule %s {" % name, "    meta:"]
    for key, value in meta:
        if isinstance(value, int):
            lines.append("        %s = %d" % (key, value))
        else:
            lines.append('        %s = "%s"' % (key, meta_text(value)))
    if strings:
        lines.append("    strings:")
        lines += ["        " + s for s in strings]
    lines.append("    condition:")
    lines += ["        " + c for c in condition]
    lines.append("}")
    return "\n".join(lines)


def identifier(value):
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


# --- rule sets ---------------------------------------------------------------------

def rule_values(version_info):
    """The VersionInfo values of a sample as used in rules, or None if they cannot make a rule:
    too few values that are not blank, or none that names the driver. Blank values do not count,
    but they stay in the result: they tell a driver from other builds of the same product."""
    if version_info is None:
        return None
    values = tuple(version_info)
    if sum(1 for value in values if value.strip()) < MIN_VALUES or not choose_anchor(zip(VERSION_INFO_KEYS, values), {}):
        return None
    return values


def versioninfo_rules(records, category, binaries, *, strict, renamed=False, bigrams=None):
    """VersionInfo rules for all active samples of a category with a file in drivers/
    (`binaries`, see load_binaries). Samples with identical VersionInfo values share one rule."""
    if renamed and not strict:
        raise ValueError("renamed rules are strict rules")
    index = {(algorithm, value): binary for binary in binaries for algorithm, value in binary.hashes.items()}
    groups = {}
    for record in sorted(records, key=lambda r: r["Id"]):
        if record["Category"] != category:
            continue
        for sample in detection_record(record)["KnownVulnerableSamples"]:
            binary = next((index[(a, sample[a].lower())] for a in RAW if a in sample and (a, sample[a].lower()) in index), None)
            values = rule_values(binary.version_info) if binary and binary.name not in SKIP_SAMPLES else None
            if values is None:
                continue
            members = groups.setdefault(values, {})
            members.setdefault(binary.hashes["SHA256"], (record, sample, binary))
    if strict and groups and bigrams is None:
        bigrams = load_bigram_table()
    rules = {}
    for version_info, members in groups.items():
        members = [members[key] for key in sorted(members)]
        record, sample, _binary = members[0]
        _algorithm, value = preferred_hash(sample)
        # libyara accepts identifiers up to 128 characters
        name = "LOLDrivers_%s_%s_%s" % (identifier(record["Id"]), "Renamed" if renamed else "VersionInfo", value)
        member_records = list({m[0]["Id"]: m[0] for m in members}.values())
        file_names = list(dict.fromkeys(tag for r in member_records for tag in r.get("Tags", [])))
        pairs = [(key, v) for key, v in zip(VERSION_INFO_KEYS, version_info) if v]
        copied = copied_vendor(version_info)
        if copied and not strict:
            continue  # see COPIED_VERSION_INFO
        prefix = ""
        if strict:
            prefix = "uint16(0) == 0x5a4d and "
            if not copied:
                # No other rule finds a copied identity, so a few MB of appended data must not hide it
                prefix += "filesize < %dKB and " % max(m[2].size_limit_kb for m in members)
        suffixes = [genuine_exclusion(copied)] if copied else []
        if renamed:
            exclusion = renamed_exclusion(known_filenames(member_records, version_info))
            if not exclusion:
                continue  # without a known filename there is nothing to call renamed
            suffixes.append(exclusion)
        if strict:
            detection = strict_detection(pairs, prefix, suffixes, bigrams)
        else:
            detection = loose_detection(pairs)
        meta = [("description", description("versioninfo", category, file_names, renamed, copied)),
                ("author", AUTHOR), ("reference", REFERENCE)]
        meta += [("source", "yaml/%s.yaml" % r["Id"]) for r in member_records]
        meta.append(("category", category))
        meta += [("hash", preferred_hash(m[1])[1]) for m in members]
        meta.append(("date", min(str(r.get("Created", "")) for r in member_records)))
        meta.append(("score", SCORES[(category, strict, renamed)]))
        rules[name] = rule_text(name, meta, *detection)
    return [rules[name] for name in sorted(rules)]


def hash_rules(records, category):
    """Exact-hash rules: one rule per sample with a raw file hash."""
    rules = []
    for record in records:
        if record["Category"] != category:
            continue
        for sample in detection_record(record)["KnownVulnerableSamples"]:
            preferred = preferred_hash(sample)
            if preferred is None:
                continue  # Authenticode-only records belong to WDAC/auth feeds.
            algorithm, value = preferred
            name = "LOLDrivers_" + identifier(record["Id"]) + "_" + algorithm + "_" + value
            meta = [("description", description("hash", category, record.get("Tags", []), False)),
                    ("author", "LOLDrivers"), ("reference", REFERENCE),
                    ("source", "yaml/%s.yaml" % record["Id"]), ("category", category),
                    ("digest_type", "raw-file-" + algorithm), ("hash", value),
                    ("date", str(record.get("Created", ""))), ("score", HASH_SCORES[category])]
            rules.append(rule_text(name, meta, [], ['hash.%s(0, filesize) == "%s"' % (algorithm.lower(), value)]))
    # Duplicate sample entries must not cause duplicate rule identifiers.
    return list(dict.fromkeys(rules))
