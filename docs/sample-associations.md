# Shared sample ownership

An observation can belong to more than one catalog record. The UUID identifies
the record and its attribution, sources, classifications, and references, not
just the contents of a driver file. Two records named `windbg.sys`, for
example, document different campaigns, even though their sample mappings are
identical and appear in different orders.

The [sample association manifest](../catalog-sample-associations.yml) makes
ownership explicit for four reviewed pairs. The owner is the canonical source
for each listed sample mapping. The mirror stores an expanded copy so a plain
YAML reader can still parse `yaml/<UUID>.yaml` or release archive metadata
without resolving references. Ownership applies to the sample mapping only.
It does not establish a preferred UUID, change a record's classification, or
merge record-level claims.

| Display label | Shared mappings |
| --- | ---: |
| cpuz.sys | 45 |
| ElbyCDIO.sys | 10 |
| nscm.sys | 6 |
| windbg.sys | 17 |

When correcting a shared observation, edit the owner first and update its
expanded mirror in the same change. Keep the existing mirror sample order
since detail-page anchors and API array positions are positional. If a raw
SHA-256 changes, update the corresponding manifest position too. Keep
record-level context in its original record. For a sample that needs different
provenance or detection scope, review the association as a data change rather
than copying the differing evidence. Similar filenames or shared digests alone
do not justify creating an association.

Run `python bin/validate.py` from the repository root. The check verifies each
listed raw SHA-256 selects exactly one owner sample and matches the mirror at
its declared position. It compares the entire mapping, including nested data
types and scope, and requires the two records to agree on classification and
effective detection scope. It reports drift but never rewrites a record.
Consumers still receive the same expanded YAML, per-record indicators, and
catalog identities.
