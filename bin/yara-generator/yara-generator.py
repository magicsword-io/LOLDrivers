#!/usr/bin/env python3
"""Generate the LOLDrivers YARA rule files from the validated catalog and the sample bytes.

VersionInfo rules (the five established files) are built from the samples in drivers/
(read statically, never executed); exact-hash rules go to separate files under hash-only/.
"""
import argparse
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detection_generation import OWNER, REPO, YARA_PATHS, yara_text
from indicator_safety import load_catalog, fail
from yara_rules import load_binaries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-y', nargs='+', type=Path, default=[REPO / 'yaml'], help='Catalog directories')
    parser.add_argument('-d', type=Path, default=REPO / 'drivers', help='Directory with the samples (bytes, or LFS pointers listed in the sample table)')
    parser.add_argument('-o', type=Path, default=REPO / 'detections/yara')
    parser.add_argument('-f', type=Path, help='Optional generation summary log')
    parser.add_argument('--debug', action='store_true')
    args = parser.parse_args()
    if not args.d.is_dir():
        parser.error(f'sample directory not found: {args.d}')
    records = [record for folder in args.y for record in load_catalog(folder)]
    binaries = load_binaries(records, args.d)
    outputs = {name: yara_text(records, category, kind, renamed, binaries)
               for name, (category, kind, renamed) in YARA_PATHS.items()}
    # These files are wholly generator-owned; hand-authored files elsewhere
    # in the output directory are preserved. Never merge stale generated rules.
    for name in outputs:
        path = args.o / name
        if path.exists() and OWNER not in path.read_text()[:300]:
            fail(path, '$', name, 'ownership', 'Establish generator ownership before replacing an existing rule file.')
    lines = []
    for name, text in outputs.items():
        path = args.o / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        lines.append(f'{name}: {text.count(chr(10) + "rule ")} rules')
    summary = f'Generated {len(outputs)} YARA rule files from {len(records)} catalog records\n' + '\n'.join(lines)
    if args.f:
        args.f.write_text(summary + '\n')
    print(summary)


if __name__ == '__main__':
    main()
