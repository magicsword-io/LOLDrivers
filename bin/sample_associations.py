"""Check explicitly reviewed sample ownership without changing catalog records."""

import re
from pathlib import Path

import yaml

from indicator_safety import _same_sample_value, digest, fail, load_yaml


MANIFEST = Path(__file__).resolve().parents[1] / "catalog-sample-associations.yml"
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
RULE = "sample-association"


def _error(source, field, value, remediation):
    fail(source, field, value, RULE, remediation)


def _uuid(value, source, field):
    if not isinstance(value, str) or not UUID.fullmatch(value):
        _error(source, field, value, "Use the canonical lowercase catalog UUID.")


def _parse_associations(data, source):
    if not isinstance(data, dict) or set(data) != {"Associations"}:
        _error(source, "$", None, "Use an Associations mapping keyed by mirror UUID.")
    mirrors = data["Associations"]
    if not isinstance(mirrors, dict) or not mirrors:
        _error(source, "Associations", None, "Declare the reviewed mirrors by UUID.")

    for mirror, association in mirrors.items():
        field = f"Associations.{mirror}"
        _uuid(mirror, source, "Associations")
        if not isinstance(association, dict) or set(association) != {"Owner", "SHA256"}:
            _error(source, field, None, "Supply Owner and the complete ordered SHA256 list.")
        owner, hashes = association["Owner"], association["SHA256"]
        _uuid(owner, source, field + ".Owner")
        if owner in mirrors:
            _error(source, field + ".Owner", owner,
                   "The owner must be independent, not the mirror itself or another mirror.")
        if not isinstance(hashes, list) or not hashes:
            _error(source, field + ".SHA256", None, "Declare the nonempty ordered raw SHA256 list.")
        seen = set()
        for index, value in enumerate(hashes):
            hash_field = f"{field}.SHA256[{index}]"
            normalized = digest(value, "SHA256", source, hash_field)
            if value != normalized or normalized in seen:
                _error(source, hash_field, None, "Use a lowercase raw SHA256 only once per mirror.")
            seen.add(normalized)
    return mirrors


def _record_samples(records, record_id, source, field):
    record = records.get(record_id)
    if not isinstance(record, dict) or record.get("Id") != record_id:
        _error(source, field, record_id, "Reference an existing catalog record by its exact UUID.")
    samples = record.get("KnownVulnerableSamples")
    if not isinstance(samples, list) or any(not isinstance(sample, dict) for sample in samples):
        _error(source, field, record_id, "Supply the inline KnownVulnerableSamples array of mappings.")
    return record, samples


def _raw_sha256(sample):
    value = sample.get("SHA256")
    return value.lower() if isinstance(value, str) else None


def validate_sample_associations(records, association_file=MANIFEST):
    """Compare every explicit mirror to its owner by typed mapping equality."""
    source = Path(association_file)
    try:
        associations = load_yaml(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        _error(source, "$", None, f"Read a valid sample association manifest. {exc}")

    for mirror, association in _parse_associations(associations, source).items():
        owner = association["Owner"]
        expected = association["SHA256"]
        field = f"Associations.{mirror}"
        mirror_record, samples = _record_samples(records, mirror, source, field)
        owner_record, owner_samples = _record_samples(records, owner, source, field + ".Owner")

        for key, default in (("Category", None), ("DetectionScope", "active")):
            if mirror_record.get(key, default) != owner_record.get(key, default):
                _error(source, field + f".{key}", owner, f"Mirror and owner must have the same {key}.")

        if len(samples) != len(expected):
            _error(source, field + ".SHA256", mirror,
                   "Expanded mirror sample count must match the reviewed manifest.")

        owner_by_sha = {}
        for index, sample in enumerate(owner_samples):
            owner_by_sha.setdefault(_raw_sha256(sample), []).append((index, sample))

        for index, (mirror_sample, sha) in enumerate(zip(samples, expected)):
            hash_field = f"{field}.SHA256[{index}]"
            if _raw_sha256(mirror_sample) != sha:
                _error(source, hash_field, mirror,
                       f"Keep the reviewed order and raw digest at KnownVulnerableSamples[{index}].")
            matches = owner_by_sha.get(sha, [])
            if len(matches) != 1:
                _error(source, hash_field, owner,
                       "Raw SHA256 must identify exactly one sample in the owner record.")
            owner_index, owner_sample = matches[0]
            # Reuse the exact, type-sensitive comparator behind the same-record guard.
            if not _same_sample_value(mirror_sample, owner_sample, set()):
                _error(source, hash_field, mirror,
                       f"Copy the full typed observation from {owner}.yaml"
                       f" KnownVulnerableSamples[{owner_index}] into the listed mirror position,"
                       " or document why this is no longer a shared observation.")
