#!/usr/bin/env python3
"""Build the UTF-16 bigram frequency table used by yara-generator.py to pick anchor strings.

libyara 4.x matches a `"text" wide` string through a 4-byte atom, i.e. two UTF-16
characters "X\\0Y\\0". This script counts how often each such pair of printable ASCII
characters occurs in a set of goodware PE files and writes the rate per GB. The
generator then picks, for each strict rule, the VersionInfo fragment with the rarest pair.

Usage:
  build-bigram-table.py -l pe-files.txt -o utf16-bigram-frequencies.tsv
  build-bigram-table.py -d /mnt/windows -o utf16-bigram-frequencies.tsv
"""

import argparse
import collections
import os
import re

UTF16_RUN = re.compile(rb'(?:[\x01-\xff]\x00){2,}')
MAX_SIZE = 30 * 1024 * 1024


def pe_files(dirs):
    for d in dirs:
        for dirpath, dirnames, files in os.walk(d):
            dirnames.sort()
            for f in sorted(files):
                path = os.path.join(dirpath, f)
                if not os.path.islink(path):
                    yield path


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('-d', nargs='*', default=[], help='directories with goodware files (only PE files are used)')
    parser.add_argument('-l', help='file with one path per line')
    parser.add_argument('-o', required=True, help='output table')
    args = parser.parse_args()

    paths = list(pe_files(args.d))
    if args.l:
        with open(args.l) as fh:
            paths += [line.rstrip('\n') for line in fh if line.strip()]

    counts = collections.Counter()
    total = 0
    files = 0
    for path in paths:
        try:
            if os.path.getsize(path) > MAX_SIZE:
                continue
            with open(path, 'rb') as fh:
                data = fh.read()
        except OSError:
            continue
        if data[:2] != b'MZ':
            continue
        files += 1
        total += len(data)
        for m in UTF16_RUN.finditer(data):
            chars = m.group(0)[0::2]
            counts.update(zip(chars, chars[1:]))

    gb = total / 1e9
    with open(args.o, 'w') as out:
        out.write('# UTF-16LE bigram frequencies for yara-generator.py (anchor selection)\n')
        out.write('# pair: two printable ASCII characters as hex; rate: occurrences of "X\\0Y\\0" per GB\n')
        out.write('# source: %d PE files, %.2f GB (build-bigram-table.py)\n' % (files, gb))
        for (a, b), n in sorted(counts.items()):
            if 0x20 <= a < 0x7f and 0x20 <= b < 0x7f:
                out.write('%02x%02x\t%.4g\n' % (a, b, n / gb))
    print('%d files, %.2f GB, %d pairs' % (files, gb, len(counts)))


if __name__ == '__main__':
    main()
