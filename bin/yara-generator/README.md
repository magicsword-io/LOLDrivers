# LOLDrivers YARA generation and validation

## Rule files

| File | Rules | Use |
| --- | --- | --- |
| `yara-rules_vuln_drivers_strict.yar` | VersionInfo, whole PE files | File systems, sample collections |
| `other/yara-rules_vuln_drivers_strict_renamed.yar` | VersionInfo, whole PE files, not under a known filename | Renamed vulnerable drivers |
| `other/yara-rules_mal_drivers_strict.yar` | VersionInfo, whole PE files | Malicious drivers on disk |
| `other/yara-rules_vuln_drivers.yar` | VersionInfo, any data | Embedded drivers, memory images |
| `yara-rules_mal_drivers.yar` | VersionInfo, any data | Embedded malicious drivers, memory images |
| `hash-only/yara-rules_vuln_drivers_hashes.yar` | Exact file hash | See below |
| `hash-only/yara-rules_mal_drivers_hashes.yar` | Exact file hash | See below |

**VersionInfo rules** use the PE VersionInfo values (FileDescription, CompanyName,
FileVersion, ProductVersion, InternalName, ProductName, OriginalFilename,
LegalCopyright) of the cataloged samples. The values are read from the sample bytes in
`drivers/` (statically; nothing is executed). Samples with identical values share one
rule; its `hash` meta fields list all of them, its `source` fields their catalog records.
The renamed set skips files that carry a known name: a tag of one of these records, a
reviewed `DetectionNames` entry or the OriginalFilename. A sample needs at least three values
that are not blank, and one of them must name the driver (see below). Blank values do not
count, but they are checked like the others: a blank product name can be all that tells a
driver from the regular build of the same product. Samples without a
VersionInfo resource, or with nothing but version numbers, a bare copyright line and generic
words, get no VersionInfo rule and are covered by the exact-hash files only.

**Exact-hash rules** compare `hash.sha256(0, filesize)` (or SHA1/MD5) with one
cataloged sample. The hash module hashes every scanned file in full, which makes these
rules expensive in a general-purpose YARA scan, and they only find the exact files. They
are kept in separate files so that scanners can leave them out. Hash-based scanners
should use the plain hash lists in `detections/hashes/`, the ClamAV database or the
Sysmon/WDAC policies instead.

Rule names: `LOLDrivers_<record id>_VersionInfo_<hash>`, `LOLDrivers_<record id>_Renamed_<hash>`
(renamed set) and `LOLDrivers_<record id>_<SHA256|SHA1|MD5>_<hash>` (exact-hash files),
where `<hash>` identifies the first sample of the rule. Strict and non-strict files use the
same name for the same rule, so load only one of them.

## Copied VersionInfo values

Some malicious drivers carry the complete VersionInfo of a genuine product; ABYSSWORKER,
for example, uses the values of a CrowdStrike Falcon sensor driver (`CSAgent.sys`). These
values also describe the genuine file. `COPIED_VERSION_INFO` in `bin/yara_rules.py` lists
such identities (CompanyName and OriginalFilename) with the genuine vendor's signer name:

- strict rules for them exclude files signed by that vendor or by Microsoft's driver
  signing (`Microsoft Windows Hardware Compatibility Publisher`), which signs the drivers
  that vendors submit:
  `and not for any sig in pe.signatures : (sig.subject contains "CrowdStrike" or ...)`.
  libyara reads the signer from the file without verifying the signature, so a forged
  signature block with that name also excludes a file; the exact-hash files still cover
  the cataloged samples
- non-strict rules are not generated for them, because embedded files and memory images
  often carry no signature. The strict rules therefore have no file size limit, so that data
  appended to a driver does not hide it. A copy inside another file is not found

Add an entry when a new sample copies the values of a genuine product unchanged. Copies
that changed a value, such as the file name, cannot match the genuine file and need none.

## Strict rules: one anchor string and VersionInfo checks

```yara
import "pe"

rule LOLDrivers_08adabb3_7336_43de_a980_e23a55081f19_VersionInfo_0e27bec347ca0050c455467bd8d774175c503b8aa1af3411e94966f7dc6b28b7 {
    meta:
        description = "Detects vulnerable driver mentioned in LOLDrivers project using VersionInfo values from the PE header - WDTKernel.sys. ..."
        author = "Florian Roth"
        reference = "https://github.com/magicsword-io/LOLDrivers"
        source = "yaml/08adabb3-7336-43de-a980-e23a55081f19.yaml"
        category = "vulnerable driver"
        hash = "0e27bec347ca0050c455467bd8d774175c503b8aa1af3411e94966f7dc6b28b7"
        date = "2026-04-07"
        score = 40
    strings:
        $a = "WDTKernel.sys" wide /* OriginalFilename */
    condition:
        uint16(0) == 0x5a4d and filesize < 100KB and all of them
        and for any vi in pe.version_info_list : (vi.key == "CompanyName" and vi.value startswith "Dell Inc")
        and for any vi in pe.version_info_list : (vi.key == "FileVersion" and vi.value startswith "1.4.1.0")
        and for any vi in pe.version_info_list : (vi.key == "InternalName" and vi.value startswith "WDTKernel.sys")
        ...
}
```

libyara finds strings through 4-byte atoms; for a `wide` string that is two UTF-16
characters. A string like `{ <key> [1-8] <value> }` gets its atom from the key
(`Co`, `Fi`, `Pr`) or from version digits and years (`1.`, `20`), which occur in nearly
every PE file. About 12,000 such strings shared 235 atoms, which made these rule sets
one of the most expensive rule families in a full scan. The strict rules therefore have:

- **one anchor string**: the complete VersionInfo value that names the driver. The first
  choice is the file name (OriginalFilename, InternalName), then the product name or the
  description, then the company or the copyright line. The value must contain a specific
  word: version numbers, bare copyright lines and generic words (`GENERIC_WORDS`, e.g.
  "Windows (R) Win 7 DDK driver" or "driver.sys") are never used. If no value qualifies,
  the sample gets no VersionInfo rule: no rule is better than one that hangs on `"C)"`.
  The validator (`generated_safety.py`) enforces this for every rule
- **a check of the atom**: the generator predicts libyara's atom choice (best 4-byte window,
  the first one on ties) and looks it up in `utf16-bigram-frequencies.tsv`, the UTF-16
  character pair frequencies in 16,000 goodware PE files (`build-bigram-table.py` rebuilds
  it). Between equally good values the one with the rarer atom wins, and a file name with a
  very common atom gives way to a product name. Values are never cut to get a rarer atom
- **VersionInfo checks** that only run after the anchor matched:
  `for any vi in pe.version_info_list : (vi.key == "K" and vi.value startswith "V")`.
  `pe.version_info_list` holds the entries of all VERSIONINFO resources (some drivers
  carry several; the `pe.version_info` dictionary keeps only the last one). `startswith`
  keeps the meaning of the earlier strings, which had no terminator: the rule for
  `NTIOLib` also matches the same driver with `NTIOLib for MSIFrequency_CC`
- values with characters above U+00FF (Chinese etc.) stay UTF-16 hex strings, because
  libyara's pe module keeps only the low byte of each character; their atoms are
  selective anyway. Values with other non-ASCII Latin-1 characters (the copyright sign
  etc.) are compared in the libyara form (one byte) and the YARA-X form (UTF-8)

Measured on 1.5 GB of goodware PE files (2,586 files) inside a large production rule set
(libyara 4.5.4): the strict sets took 6.0% of the scan time with the earlier strings and
0.6% with this form; their atom hits dropped from 80 million to 11 million per GB. Cut-out
fragments with rarer atoms would take 0.2%, but they match too often in logs, registry
hives and page files. On a goodware image (21,476 PE files) the strict rules match nothing,
and every rule matches the samples it was built from.

The non-strict files keep the `{ <key> [1-8] <value> }` strings without the MZ and size
conditions: they are meant for data in which the driver does not start at offset 0.

The rules compile with libyara 4.5 and YARA-X 1.11. libyara versions without
`pe.version_info_list` cannot load the strict files, and neither can libyara builds without
OpenSSL (or with BoringSSL), which lack the `pe.signatures` field that the rules for copied
VersionInfo values use.

## Generation

The VersionInfo values come from the sample bytes. For samples that are Git LFS pointers,
the generator uses `detections/yara/sample-versioninfo.json`, a generated table with the
hashes, size and VersionInfo values of all active catalog samples. Regeneration (also in
CI) therefore needs no LFS download; only the bytes of a **new** sample must be present
once, and `bin/gen-files.py` adds its table row. Commit the table with the other generated
files. Bytes always win over the table, and a pointer of an active sample without a table
row is an error that names the file to pull.

```sh
python -m pip install -r bin/requirements-safety.txt
git lfs pull   # only for the native scan below
python bin/yara-generator/yara-generator.py -o /tmp/loldrivers-yara
python bin/yara-generator/validate-malicious-rules.py --skip-generate \
  --all-categories --output-dir .context/yara-validation
```

`-y` selects input catalog directories, `-d` the sample directory (default `drivers/`; the
sample table is read from the checkout that holds it), `-o` the YARA output folder, `-f` an
optional summary file. This script writes only the rule files, `python bin/gen-files.py`
also the sample table. Existing generator-owned files are reconciled, not merged with
stale rules; separate manual files are preserved. An unowned existing target file is
refused. Full repository regeneration should use `python bin/gen-files.py`, which
maintains the ownership manifest.

## Validation

`validate-malicious-rules.py` scans the sample bytes statically with pinned
yara-python/libyara (no driver is executed) and exits nonzero for:

- a sample that a VersionInfo rule was built from (its `hash` meta), or in which libyara
  finds at least three VersionInfo values, and that the rule file does not match
- a cataloged sample whose bytes disagree with its row in the sample table
- an exact-hash rule file that misses a cataloged sample or matches any other file
- unhydrated LFS objects

Matches of VersionInfo rule files on other repository files (samples of the other
category with the same VersionInfo values, files in `drivers/` that the catalog does not
list) are reported as cross matches for review; matching other builds of the same
driver is what these rules are for. Samples without a VersionInfo rule are counted per
file. By default it checks the malicious sets; `--all-categories` checks all files. JSON
details are written to `summary.json`; `--json-output` also prints them.

`--allow-unhydrated` is for a checkout that hydrated only the drivers under test: pointers
are not a failure, and missing or unexpected matches on hydrated bytes still are.

`generated_safety.py` accepts only the generated rule forms: exact-hash rules with the
hash as the mandatory condition, and VersionInfo rules whose `hash` meta fields are
cataloged samples, whose strings are UTF-16 VersionInfo pairs or one `wide` anchor, and
whose conditions consist of `all of them`, the MZ/size guard, VersionInfo checks, a signer
exclusion and filename exclusions joined with AND.

See [the complete safety contract](../../docs/indicator-safety.md) for source
fields, exclusions, API migration, CI requirements and engine limitations.
