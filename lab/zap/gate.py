#!/usr/bin/env python3
"""Odluka za packaged ZAP kodove; operativna greska nikad nije prolaz."""
import json
from pathlib import Path
import sys


def odluka(raw_code, report_exists, coverage=True):
    if raw_code not in [0, 1, 2] or not report_exists or not coverage:
        return 'OPERATIVNA_GRESKA', 3
    if raw_code == 1: return 'FAIL_NALAZ', 1
    if raw_code == 2: return 'PROLAZ_UZ_WARN', 0
    return 'PROLAZ', 0


if __name__ == '__main__':
    source = Path(sys.argv[1]); data = json.loads(source.read_text())
    name, code = odluka(data['raw_code'], data['reports_valid'], data['coverage_ok'])
    print(name)
    raise SystemExit(code)
