# Indicator and generated-policy safety

Run the complete gate before merging catalog, generator, dependency, workflow or
detection changes. It fails on unsafe active indicators, parser errors, stale
generated files and public copies from a different catalog revision.

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install -r bin/requirements-safety.txt
# Hydrate immutable Git LFS objects before the real-sample engine controls.
git lfs pull
.venv/bin/python bin/validate.py
.venv/bin/python -m unittest discover -s bin/tests -p 'test_*.py'
.venv/bin/python bin/validate-safety.py --report .context/indicator-review.json
.venv/bin/python bin/yara-generator/validate-malicious-rules.py \
  --skip-generate --all-categories --output-dir .context/yara-validation
npm --prefix website ci
PUBLIC_SITE_MODE=preview PUBLIC_ENABLE_ANALYTICS=false npm --prefix website run build
npm --prefix website run verify:build
```

The checks and generators operate offline after dependency installation and
checkout. They read driver bytes statically and never execute a driver, compile
or install a Windows policy, deploy anything, or update branch protection.
`bin/requirements-safety.txt` pins direct and transitive dependencies, including
pySigma, plyara, yara-python, PyYAML, jsonschema and cryptography. No live external
feed, public suffix list download, current date or certificate trust service is
an input to detection generation.

## Source and export contract

The source schema is `bin/spec/drivers.spec.json`; `bin/indicator_safety.py` adds
semantic checks that JSON Schema alone cannot express. No `AGENTS.md` was present
in this workspace or its ancestor directories at implementation time.

| Actual source field | Normalization and output semantics |
| --- | --- |
| `Id`, `Category` | Stable record identity and malicious/vulnerable grouping. Per-driver output paths use the full UUID to avoid collisions and survive display-name changes. |
| `Author`, `Created`, `MitreID`, `CVE`, legacy `CVEs`, `Verified` | Attribution, dates, vulnerability/ATT&CK references and verification annotations; retained as catalog metadata, never standalone match selectors. |
| `Tags[0]` | Historical driver display identity. Only a driver-specific `.sys`, `.dll`, `.exe` or `.dat` basename becomes an `ImageLoaded\|endswith` Sigma **hunting** selector, with a leading directory separator. Generic names such as `driver.sys`, `monitor.sys`, `disk.sys`, `setup.exe`, and ubiquitous Windows components are omitted from name rules. |
| Other `Tags` | Product/display labels; preserved in JSON `ResearchEvidence.Tags`. They are not automatically promoted to selectors. Public `Tags` contains only validated hunting identities. |
| `DetectionNames` | Optional reviewed filename patterns. Require `Reviewed: true`, `Reason`, and nonempty `PositiveExamples`/`NegativeExamples`; every example is checked after Windows basename/case normalization. Only specific stems with at least four literal letters are permitted. Not a publisher/version rule. |
| `KnownVulnerableSamples[].MD5`, `SHA1`, `SHA256` | Exact **raw file** digests, lowercased without trimming or guessing. Feed raw hash lists, Sigma hash rules, Sysmon event filters, YARA, and JSON/CSV. ClamAV uses source-listed SHA256 values plus the actual file/LFS-object size. Lacework uses malicious raw SHA256 equality predicates from this local revision. |
| `Authentihash.{MD5,SHA1,SHA256}` | **Authenticode image** digests; distinct from raw file digests. Feed separately named Authenticode lists, JSON/CSV, and WDAC SHA1/SHA256 denies. WDAC does not support MD5 here. |
| `AuthentihashMD5`, `AuthentihashSHA1`, `AuthentihashSHA256` | Legacy Authenticode aliases, normalized into `Authentihash`. Conflicting aliases fail; they never become raw file digests. |
| `PageHash.{MD5,SHA1,SHA256}`, `PageHashMD5/SHA1/SHA256` | Explicitly typed page evidence, checked if present, retained in research only. No current catalog records supply page hashes. The active WDAC exporter does not guess page-hash semantics or derive them from other digests. |
| `Imphash`, `RichPEHeaderHash.{MD5,SHA1,SHA256}`, legacy `RichPEHeaderMD5/SHA1/SHA256` | Format-checked research evidence. Import/Rich hashes can be shared by unrelated files and are excluded from standalone rules and flat blocking feeds. Legacy generator-owned `.imphash` feeds were removed. |
| `Filename`, `OriginalFilename`, `InternalName`, `FileVersion`, `ProductVersion`, `Company`, `CompanyName`, `Description`, `FileDescription`, `Product`, `ProductName` | PE/sample evidence under each exported sample's `ResearchEvidence`. Never an automatic blocking selector or fallback when a hash is invalid/missing. Human website pages can still show the original catalog evidence. The VersionInfo YARA rules read these values from the sample bytes in `drivers/`, not from these fields (see YARA below). |
| `Publisher`, `Signature`, `Signatures[].Certificates`, `Signatures[].Signer` | Signing evidence only, moved out of active exported sample fields. No signing identity generates a WDAC deny. A signer, including an exact certificate, may cover unrelated products. |
| Certificate `TBS.{MD5,SHA1,SHA256,SHA384,SHA512}`, `Thumbprint`/`Fingerprint` | Distinct TBS and whole-certificate digest namespaces. Scalar thumbprints mean SHA1; mappings name their algorithm explicitly. Validate lengths, hex and placeholders. |
| Certificate `DER`/`Base64`/`PEM`, `Subject`, `Issuer`, `ValidFrom`, `ValidTo` | Embedded certificates, when supplied, are parsed with cryptography. Check canonical subject/issuer, DER fingerprints, TBS digests and validity consistency. YAML binary DER and wrapped base64 are supported. Expired historical certificates are retained. |
| `Commands`, `Resources`, `Detection[].{type,value}`, acknowledgements, dates, imports, exports, PDB paths, sections, machine metadata, other sample fields | Research/documentation. `Detection` entries are descriptions/links, not executable selectors; the public JSON places them in `ResearchEvidence.Detection`. All other sample metadata is nested in sample `ResearchEvidence`. Common imports such as `ntoskrnl.exe` never supply attribution. |
| `LoadsDespiteHVCI` | Selects subsets of the same exact hashes. It cannot replace an absent digest. |

Every declared supported digest must be the exact hexadecimal length for its
algorithm. Empty/null/placeholder, all-zero, repeated-character and common test
digests fail. Omit unavailable optional hashes. An active sample needs a raw
file or Authenticode digest; names, import/page hashes and certificates alone do
not satisfy that requirement. Authenticode-only historical records remain active.

Do not repeat an identical complete sample mapping within one record. Mapping
key order does not make a separate observation. Shared names or digests are
not themselves duplicates, so keep distinct sample evidence and cross-record
observations.

Filename checks examine the basename a consumer would extract, after quote,
slash, case and trailing-dot normalization. `*`, `*.*`, `*.sys`, `*.dll`, `*.exe`,
wildcard-only stems and their directory-qualified variants fail. Variable and
unresolved-template expansion is rejected before directory removal. Specific
reviewed wildcards, for example `AcmeDriver*.sys`, have positive and negative
coverage controls. Exact names remain hunting leads: a fixed release may use the
same driver name. Blocking artifacts use hashes rather than those hunting names.

Legacy `drivers_top_5_products.csv`, `drivers_top_5_publishers.csv` and
`projects.csv` are presentation downloads, not catalog indicator feeds; no rule
generator consumes them. Product/publisher aggregate labels cannot be used as
standalone blocking identities.

There are no service, registry, event-ID-only, port-only or network selectors in
the supported generators. URLs in `Resources` and `Detection` are citations,
not network indicators. Unsupported final selector fields fail closed. Adding a
network backend requires pinned offline PSL handling, shared-infrastructure
review and hostname-boundary controls before that backend is enabled.

## Research exclusions and API migration

Use `DetectionScope: context-only` and a nonempty `ContextReason` on a record or
sample when attribution is insufficient. A record whose samples are all
context-only must itself be context-only. Alternatively put historical material
directly under `ResearchEvidence`, outside detection-bearing fields. A malformed
hash in a recognized digest field still fails; preserve an uninterpretable old
value as research text rather than pretending it is a valid indicator.

Exclusions are applied before **every** generator. They remove raw/Authenti hash
feeds, HVCI subsets, Sigma, Sysmon, YARA, WDAC, Lacework and ClamAV entries. Public
JSON retains excluded samples in `ResearchEvidence.ExcludedSamples` and emits no
active sample/name for a wholly excluded record. Research objects are explicitly
`DetectionScope: context-only`. `Verified` and `Category` retain their source
meaning: a legitimately signed vulnerable driver is still vulnerable, not harmless.

Public JSON `KnownVulnerableSamples` now contains only raw hashes, typed
`Authentihash`, and a nested research section. This is an intentional API
migration: consumers must not recursively flatten `ResearchEvidence` into
indicators. CSV keeps its legacy hash columns, leaves standalone publisher/PE
metadata columns empty, and provides a compact context-only reference to the
JSON evidence. Its `IndicatorSemantics` column explicitly distinguishes hash
blocking from filename hunting. CSV rows do not contain large unscoped certificate blobs.
`bin/export-api.py` and the legacy `bin/site.py` use the same projection.

The website's separate `/data/drivers/<UUID>.json` download is entirely research
evidence: `DetectionScope: context-only`, with the original record under
`ResearchEvidence`. The metadata viewer requires and preserves that scope. The
artifact verifier compares these records directly with source YAML, and compares
production indicator APIs with the validated canonical projection. The required
`indicator-safety` job builds and verifies these actual JSON artifacts too.

## Final rule checks and ownership

`bin/validate-safety.py` runs the real `bin/gen-files.py` in a fresh temporary
directory and regenerates the public API. It parses both these outputs and all
existing detection files, including files absent from the ownership manifest.
Committed generated bytes must agree with the regenerated revision. The legacy
public JSON/CSV/table and any locally generated Astro public API must agree.
Source YAML bytes are fingerprinted before/after and must remain unchanged.

- Sigma uses pySigma's condition parser plus checks for nonempty supported
  selectors, exact hashes, scoped names, and path boundaries. Only the current
  single-selection contract is supported; extending conditions requires extending
  validation first.
- YARA uses plyara and the native libyara compiler. The five established files
  hold VersionInfo rules built from the cataloged samples' bytes (strict: whole PE
  files; non-strict: any data, for embedded drivers and memory images). Each rule
  lists the cataloged samples it was built from in `hash` meta fields; only the
  generated string forms (UTF-16 VersionInfo pairs, one `wide` anchor string) and
  conditions (`all of them`, MZ/size guard, VersionInfo checks, a signer exclusion instead of
  the size limit for VersionInfo values copied from a genuine product, filename exclusions joined with
  **AND**) are accepted. The anchor must be one complete VersionInfo value that names the
  driver; a fragment, a version number, a bare copyright line or generic words fail, and a
  sample without such a value gets no VersionInfo rule. `detections/yara/sample-versioninfo.json` is generator input for
  samples that are Git LFS pointers, not a detection; it lists active samples only. They detect other builds of a driver with the
  same VersionInfo values, which can include fixed versions; the native scans list
  such cross matches on repository files for review. Exact-hash rules (the complete
  raw-file hash as the mandatory condition) are in `detections/yara/hash-only/`:
  YARA's hash module hashes every scanned file, so they are kept apart from the
  general rule sets, and hash scanners should use `detections/hashes/`.
  Authenticode-only samples have no raw-file YARA rule; WDAC and Authenticode feeds
  cover them instead.
- Sysmon XML is parsed and every emitted event filter must contain exact raw
  file hashes. Empty event selectors and import-hash-only selectors fail.
- WDAC XML is parsed with exact digest lengths/namespaces, unique IDs, valid
  file/signer references, and no unresolved selectors. Generated denies are
  **Authenticode SHA1/SHA256 only** and are referenced by the kernel and user-mode
  scenarios. The baseline `Allow FileName="*"` is deliberate deny-list scaffolding,
  not a blocking indicator. A non-hash signer rule in an independently authored
  policy must retain exact publisher **AND** exact file/product **AND** bounded
  four-part versions through `FileAttribRef`. Every referenced alternative is
  checked. Publisher/CA-only, wildcard/empty publisher, missing upper bound,
  reversed ranges, full-future version sentinels, unknown combinations and dangling
  references fail. No validator rewrites a scope or changes an AND to an OR.
  Missing baseline allows fail too: a deny-list must not implicitly deny unrelated
  files through WDAC's default-deny behavior. Version/hash semantics follow
  [Microsoft's rule documentation](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/select-types-of-rules-to-create).
- Hash feeds, ClamAV `SHA256:size:name` and Lacework's exact-equality filter have
  explicit format parsers and active-catalog membership checks. They never fall
  back from a bad hash to a name or publisher.
  ClamAV's hash-length interpretation is described in its
  [official hash-signature format](https://docs.clamav.net/manual/Signatures/HashSignatures.html).

`detections/.generated-files.json` establishes file ownership. Reconciliation
removes only previously owned artifacts that the current generator no longer
emits. Unowned files are preserved and still validated; a generator refuses to
overwrite an existing unowned path. Symlink escapes are rejected. Initial
ownership covers the exact hash/Sigma/Sysmon/ClamAV/Lacework output paths from the
previous scripts and the five documented YARA sets, plus the two exact-hash YARA files and the YARA
sample table. Previously the per-driver
Sigma script deleted the whole output directory, and YARA preserved disappeared
rules indefinitely; neither behavior remains.

The independently contributed legacy WDAC policy and downloaded Microsoft
snapshot are preserved byte-for-byte with context-only extensions under
`evidence/policies/`, retaining authorship. Minimum-only publisher denies were
not assigned invented affected-version upper bounds. The active WDAC artifact is
newly generated from catalog Authenticode evidence. Third-party policy downloads
for optional site metrics now stay under `.context/`, outside public roots.
The summary parsers no longer flatten signer-linked `FileAttrib` constraints
into standalone filename matches; those constrained signer rules are counted
but conservatively left unevaluated.

To refresh owned artifacts and the committed public copy:

```sh
.venv/bin/python bin/gen-files.py
.venv/bin/python bin/export-api.py --output loldrivers.io/content/api
.venv/bin/python bin/validate-safety.py
```

`--output` on `gen-files.py` selects an isolated output root. The standalone
YARA and Lacework entry points also use the shared validated local catalog,
without remote `main` fetches or stale YARA merges.

## Evidence, controls and practical limits

The gate cross-checks every declared raw digest that can be associated with a
hydrated binary. Contradictory sample hashes fail, even when another digest
matches. Git LFS pointers permit SHA256/size checks without inventing SHA1/MD5
values; full engine controls require hydrated objects. CI hydrates the whole
`drivers/` corpus on push to `main`, in the merge queue, and when a pull
request changes YARA rules or the generator. Other pull requests leave the
corpus as pointers and hydrate only changed `drivers/*.bin` files plus the two
real samples the native unit test reads. Binaries without a raw
catalog link are reported for attribution review and cannot supply new generated
raw-hash indicators; independently cataloged Authenticode rules retain their scope.
`--report` writes source/field/value/rule/remediation for those
research findings. Unsafe active findings always exit nonzero.

Controls include corrupt hashes/certificates, placeholders, missing metadata,
wildcard variants, normalization, scope loss, exclusion across every generator,
stale removal, manual ownership, public-copy disagreement, deterministic offline
generation and immutable source formatting. Native YARA positive/negative scans
include synthetic affected/fixed-version/Windows-file controls and real WDTKernel
versus CPUID samples sharing the same Microsoft WHCP leaf signer; a targeted WDT
rule must not expand to CPUID. Both products remain cataloged as vulnerable.

Certificate consistency is **not** chain trust, revocation status, signature
verification against the PE, or proof of sample provenance. Legacy records have
subject/TBS metadata but no embedded DER, so their actual certificates cannot be
reconstructed or verified from that metadata. New metadata extraction retains
canonical subject/issuer, DER and certificate fingerprints without destructively
replacing characters in distinguished names. No historical identities were guessed.

libyara match/compile and pySigma parse checks are exercised. Exact Windows
WDAC/ConfigCI compilation/enforcement, Sysmon installation/event evaluation,
ClamAV database loading and Lacework's hosted query engine are **not** exercised
by this macOS/Linux gate. Their XML/format/reference checks are conservative
offline contracts, not claims of native Windows or hosted-engine certification.
Version-bound checks verify structure, inclusive bounds and references; the
generated WDAC policy uses exact image hashes instead of inferring version ranges.

## Required merge status

Configure branch rules/rulesets on `main` to require the **`indicator-safety`**
status from the **Indicator safety** workflow for the current revision. That job
has no path filter and runs on every PR and merge-queue group, with source checks,
adversarial controls, and isolated regeneration. Native scans of all YARA sets
run on push to `main`, in the merge queue, and on pull requests that change
YARA rules or `bin/yara-generator`. Pull requests that only change driver
binaries scan those hydrated files. YAML-only pull requests do not download the
driver corpus. Existing YAML/website checks may remain required separately. The
older path-filtered malicious-YARA workflow is supplementary, not a replacement.

Workflow files alone do **not** enforce branch protection. Requiring the check
is a separate repository administration operation; verify the live branch rules
after installing or migrating the workflow.


## Git LFS cache and release contract (A3)

The cache is an optimization, never proof of sample integrity. The composite
`.github/actions/git-lfs/action.yml` and tag-only `release.yml` must satisfy:

- **LFS-CACHE-001:** a cold store fetches all requested bytes; a complete restored
  store hydrates the same checkout without requiring remote object downloads.
- **LFS-CACHE-002:** include-only keys remain distinct from complete-store keys.
  A partial restored store must fetch missing bytes before a full scan/archive.
- **LFS-CACHE-003:** missing objects and corrupted restored bytes fail the full
  fetch before an archive is built; `git lfs fsck` remains required on that path.
- **LFS-CACHE-004:** a detached release tag archives the exact hydrated sample
  and metadata bytes. Validation/cache jobs retain `contents: read`; publishing
  continues to use the existing release credential only at the upload step.

Run `python -m unittest discover -s bin/tests -p test_lfs_action.py -v` with Git,
Git LFS, Bash, zip and the pinned safety dependencies installed. These regression
controls extract and execute the actual workflow shell bodies in disposable
repositories with harmless text fixtures and filesystem-only remotes. They
exercise cold fetch, warm hydration with the remote object store removed,
partial-to-full fetch, distinct scope keys, corrupt/missing object rejection,
and detached-tag ZIP contents. Fixtures never execute sample bytes. Archive
assertions permit BSD/GNU `cp` directory nesting differences while checking exact
sample and metadata content.

Local fixtures do not exercise GitHub cache-service authorization, ref-scoped
cache visibility, runner images, or release upload credentials. PR review pairs
these controls with exact-revision CI and independent review; report hosted
cache hit rates and upload behavior as unverified when no authorized release
has exercised them. No tag or release is required just to run these tests.
Observe the cache restore/save and archive results during the next authorized
release. Rollback is to revert this optimization and restore the prior
`checkout` LFS hydration path; never disable integrity or native scan gates to
recover bandwidth.


## Generated publication concurrency

The legacy Generate Site publisher uses one serialized job group and checks out
current `main`, recording the actual source commit before generation and in the
publication commit body as `Generation-Source` (PUB-001). Checkout retains a
depth-one history; the subsequent fetch supplies intervening main commits.
Generation and selector validation must pass before `bin/publish-generated.py`
stages the detection ownership manifest's old/current artifacts, UUID driver
pages, the API JSON/CSV/table and site metrics (PUB-002). Unrelated staged files
are rejected; unchanged outputs succeed without a commit or push.

The helper fetches and pins `main` before publishing. Any upstream tracked change
other than `README.md` makes that generation obsolete: it publishes nothing and
a fresh run must regenerate from current `main` (PUB-003). A queued run is not
guaranteed after skipped CI, cancellation or workflow migration: observe a fresh
run or manually dispatch Generate Site with ref `main`; other refs cannot publish.
README is the independent
counter output and is not read by the site/detection generators or templates.
Only README-only advancement may rebase the generated commit onto the exact
fetched SHA. Pushes are ordinary non-force pushes, with at most three attempts;
only an explicit main-ref non-fast-forward/ref-update rejection in Git porcelain
output, corroborated by upstream advancement, permits retry. Hook, permission and
transport failures remain failures even when upstream also advances (PUB-004). No hard reset or source-conflict resolution is used.

`python -m unittest discover -s bin/tests -p test_generated_publication.py -v`
exercises real local bare repositories and harmless fixture files (PUB-005):
no-op, first publish, shallow file-remote checkout, README advancement including
a push-time race, source and
competing-output advancement, fresh regeneration, staged-file rejection and
remote hook rejection including concurrent source advancement. These tests do not exercise GitHub credentials or hosted
scheduling. Require exact-revision CI and independent review before merging;
observe the subsequent main publisher before claiming publication recovered.
If recovery fails, retain the logs and correct the publisher; reverting this
change restores the known race and is not evidence of successful publication.
