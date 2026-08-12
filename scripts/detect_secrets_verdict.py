#!/usr/bin/env python3
"""Turn a detect-secrets JSON report on stdin into an exit code.

``detect-secrets scan`` always exits 0 — findings live in its JSON output. A
security gate whose tool cannot fail is not a gate, so the verdict is computed
here instead.

This lives in a file rather than inline in ``secret_scan.sh`` deliberately: the
inline version was a Python f-string nested inside a single-quoted shell string,
which is one quoting mistake away from a SyntaxError that the shell reports as
"scan failed" — indistinguishable from "secret found", and equally so from
"scanner broken".

Dependency-free: it must run before anything is installed.
"""

from __future__ import annotations

import json
import sys

EXIT_CLEAN = 0
EXIT_FOUND = 1
EXIT_UNUSABLE = 2


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print("[secret-scan] FAILED: detect-secrets produced no output")
        return EXIT_UNUSABLE
    try:
        report = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"[secret-scan] FAILED: detect-secrets output was not JSON ({exc})")
        return EXIT_UNUSABLE

    results = report.get("results") or {}
    if not results:
        print("[secret-scan] clean: no secrets detected")
        return EXIT_CLEAN

    count = sum(len(findings) for findings in results.values())
    print(f"[secret-scan] FAILED: {count} potential secret(s) in {len(results)} file(s)")
    for path, findings in sorted(results.items()):
        for finding in findings:
            line = finding.get("line_number")
            kind = finding.get("type")
            print(f"  {path}:{line}: {kind}")
    return EXIT_FOUND


if __name__ == "__main__":
    raise SystemExit(main())
