#!/usr/bin/env python3
"""Statically scan repository samples with the native YARA engine; never execute them.

- exact-hash rule files must match every known sample of their category
- VersionInfo rule files must match every sample they were built from (listed in their
  `hash` meta fields) and every sample in which libyara itself finds enough VersionInfo
  values for a rule, one of them naming the driver; the other samples are reported as not
  covered (the exact-hash files cover them)
- the row of every scanned catalog sample in the sample table, from which CI regenerates
  the rules, must agree with the sample bytes
- a match of an exact-hash rule file on any other file is unexpected (failure); matches of
  VersionInfo rule files on other repository files (samples of the other category, files in
  drivers/ the catalog does not list) are listed as cross matches for review

By default every drivers/*.bin object must be hydrated. --allow-unhydrated scans
the hydrated samples and does not fail only because other Git LFS pointers were
left in place. Missing and unexpected matches on hydrated bytes still fail.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import plyara
import yara
from detection_generation import REPO, YARA_PATHS, yara_text
from generated_safety import OutputValidator
from indicator_safety import RAW, detection_record, load_catalog
from yara_rules import (LFS_POINTER, SKIP_SAMPLES, VERSION_INFO_KEYS, active_hashes, copied_vendor,
                        load_binaries, load_binary, read_sample_table, rule_values, table_row)

PE_MODULE = yara.compile(source='import "pe" rule pe_module { condition: true }')


def meta_hashes(path):
    rules = plyara.Plyara().parse_string(Path(path).read_text())
    return {str(v).lower() for rule in rules for m in rule.get('metadata', []) for k, v in m.items() if k == 'hash'}


def needs_versioninfo_rule(path, data, version_info, kind):
    """Whether a VersionInfo rule file must cover this sample. libyara reads the values,
    so a parser or generator fault that drops rules cannot hide itself."""
    if path.name in SKIP_SAMPLES or kind == 'loose' and version_info and copied_vendor(version_info):
        return False
    modules = []
    PE_MODULE.match(data=data, modules_callback=lambda module: modules.append(module) or yara.CALLBACK_CONTINUE)
    values = next((m.get('version_info') for m in modules if m.get('module') == 'pe'), None) or {}
    values = [values.get(key, b'') for key in VERSION_INFO_KEYS]
    return rule_values([v.decode('latin-1') if isinstance(v, bytes) else v for v in values]) is not None


def validation_status(summary, malicious_samples_expected, allow_unhydrated):
    """Return ('ok' or 'failed', missing matches).

    Pointers fail closed unless allow_unhydrated is set. That mode still fails
    when a hydrated sample is missing or unexpected. The coverage failure for
    "no malicious bytes at all" is skipped only when pointers were left on
    purpose, because those sample bytes were not downloaded.
    """
    missing = list(summary['missing'])
    pointers_left = bool(summary['unhydrated_lfs'])
    if (
        malicious_samples_expected
        and not summary['expected_matches']
        and not (allow_unhydrated and pointers_left)
    ):
        missing.append({
            'file': '<coverage>',
            'rules': 'No known affected sample bytes were available',
        })
    unhydrated_blocks = pointers_left and not allow_unhydrated
    status = 'failed' if missing or summary['unexpected'] or summary.get('stale_table_rows') or unhydrated_blocks else 'ok'
    return status, missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo-root', type=Path, default=REPO)
    parser.add_argument('--skip-generate', action='store_true')
    parser.add_argument('--all-categories', action='store_true', help='Also validate all vulnerable and renamed rule sets')
    parser.add_argument('--output-dir', type=Path, default=Path('/tmp/yara-malicious-validation'))
    parser.add_argument('--json-output', '--json', action='store_true')
    parser.add_argument(
        '--allow-unhydrated',
        action='store_true',
        help='Scan hydrated samples without failing because other Git LFS pointers remain. '
             'Missing and unexpected matches on hydrated bytes still fail. '
             'Pull requests use this for changed drivers. Push to main keeps the default, '
             'which requires every sample byte.',
    )
    args = parser.parse_args()
    records = load_catalog(args.repo_root / 'yaml')
    expected = {category: {a: set() for a in RAW} for category in ('malicious', 'vulnerable driver')}
    for driver in records:
        for sample in detection_record(driver)['KnownVulnerableSamples']:
            for a in expected[driver['Category']]:
                if a in sample:
                    expected[driver['Category']][a].add(sample[a].lower())
    args.output_dir.mkdir(parents=True, exist_ok=True)
    summary = {'native_engine': yara.__version__, 'scanned': 0, 'expected_matches': 0,
               'unhydrated_lfs': [], 'missing': [], 'unexpected': [], 'cross_matches': [], 'not_covered': {},
               'stale_table_rows': []}
    validator = OutputValidator(records)
    drivers = args.repo_root / 'drivers'
    binaries = [] if args.skip_generate else load_binaries(records, drivers)
    active, table = active_hashes(records), read_sample_table(drivers)
    with tempfile.TemporaryDirectory(prefix='loldrivers-yara-') as temporary:
        sets = []
        for name, (category, kind, renamed) in YARA_PATHS.items():
            if category != 'malicious' and not args.all_categories:
                continue
            if args.skip_generate:
                path = args.repo_root / 'detections/yara' / name
            else:
                path = Path(temporary) / name.replace('/', '_')
                path.write_text(yara_text(records, category, kind, renamed, binaries))
            validator.validate(path)
            covered = None if kind == 'hash' else meta_hashes(path)
            sets.append((name, category, kind, covered, yara.compile(filepath=str(path), externals={'filename': ''})))
        for path in sorted(p for p in drivers.rglob('*') if p.is_file() and not p.name.startswith('.')):
            data = path.read_bytes()
            if data.startswith(LFS_POINTER):
                summary['unhydrated_lfs'].append(path.name)
                continue
            calculated = {a: hashlib.new(a.lower(), data).hexdigest() for a in RAW}
            known = {category: any(value in expected[category][a] for a, value in calculated.items()) for category in expected}
            summary['scanned'] += 1
            if known['malicious'] or args.all_categories and known['vulnerable driver']:
                summary['expected_matches'] += 1
            binary = load_binary(path, {}, active)
            if binary and table.get(binary.hashes['SHA256']) != table_row(binary):
                summary['stale_table_rows'].append({'file': path.name, 'rules': 'sample table'})
            for name, category, kind, covered, rules in sets:
                # Scan under the sample's own name: renamed-driver rules must still match it,
                # as the repository file name is not the driver's original name.
                matches = bool(rules.match(data=data, externals={'filename': path.name}))
                if known[category] and not matches:
                    if (covered is None or covered & set(calculated.values())
                            or needs_versioninfo_rule(path, data, binary and binary.version_info, kind)):
                        summary['missing'].append({'file': path.name, 'rules': name})
                    else:
                        summary['not_covered'].setdefault(name, []).append(path.name)
                if matches and not known[category]:
                    other = 'malicious' if category == 'vulnerable driver' else 'vulnerable driver'
                    item = {'file': path.name, 'rules': name,
                            'catalog': f'sample of category {other}' if known[other] else 'not listed in the catalog'}
                    summary['unexpected' if covered is None else 'cross_matches'].append(item)
    summary['unhydrated_policy'] = 'allowed' if args.allow_unhydrated else 'required'
    summary['validation_status'], summary['missing'] = validation_status(
        summary, any(expected['malicious'].values()), args.allow_unhydrated)
    (args.output_dir / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    if args.json_output:
        print(json.dumps(summary, indent=2))
    else:
        not_covered = ', '.join(f'{name}: {len(files)}' for name, files in summary['not_covered'].items()) or 'none'
        print(f"YARA {summary['native_engine']}: {summary['scanned']} static scans; {summary['expected_matches']} known affected; "
              f"{len(summary['missing'])} missing; {len(summary['unexpected'])} unexpected; "
              f"{len(summary['stale_table_rows'])} stale sample table rows; {len(summary['cross_matches'])} VersionInfo cross matches; "
              f"{len(summary['unhydrated_lfs'])} unhydrated LFS objects; samples without a VersionInfo rule: {not_covered}.")
        for label in ('missing', 'unexpected', 'stale_table_rows', 'cross_matches'):
            for item in summary[label]:
                print(f"  {label}: {item['rules']}: {item['file']} {item.get('catalog', '')}".rstrip())
    return 1 if summary['validation_status'] != 'ok' else 0


if __name__ == '__main__':
    sys.exit(main())
