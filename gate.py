from __future__ import annotations

import json
import os
import sys
from pathlib import Path

DEFAULT_REPORT = "scan_reports/semgrep.json"

# Target files for Variant 2 (SQL Injection and XSS) audited in Step 3
# and remediated in Step 4.
AUDITED_PATHS = (
    "vulnerabilities/sqli/source/low.php",
    "vulnerabilities/sqli_blind/source/low.php",
    "vulnerabilities/xss_r/source/low.php",
    "vulnerabilities/xss_s/source/low.php",
)

# SAST rules matching Variant 2 profile (CWE-89, CWE-79).
VARIANT_RULES = (
    "dvwa-php-sqli-taint",
    "dvwa-php-xss-taint",
    "tainted-sql-string",
    "echoed-request",
)


def load_json(path: str) -> dict | None:
    """Load a JSON report. Return None if missing or malformed."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def normalize_path(raw_path: str) -> str:
    """Normalize container paths (/src/...) and Windows path separators."""
    cleaned = raw_path.replace("\\", "/")
    if cleaned.startswith("/src/"):
        cleaned = cleaned[5:]
    return cleaned.lstrip("./")


def is_variant_finding(finding: dict) -> bool:
    """Check whether a finding matches audited Variant 2 files and rules."""
    path = normalize_path(finding.get("path", ""))
    check_id = finding.get("check_id", "").split(".")[-1]
    return path in AUDITED_PATHS and check_id in VARIANT_RULES


def main() -> int:
    report_path = os.environ.get("SEMGREP_REPORT", DEFAULT_REPORT)
    report = load_json(report_path)

    # Fail-closed principle: missing or corrupted report blocks the build.
    if report is None or "results" not in report:
        print(
            f"::error::Quality gate: report {report_path} is missing or malformed - "
            "build blocked (fail-closed)"
        )
        return 1

    results = report.get("results", [])
    total_errors = sum(
        1 for r in results if r.get("extra", {}).get("severity") == "ERROR"
    )
    variant_hits = [r for r in results if is_variant_finding(r)]

    print(f"Total Semgrep findings: {len(results)} (ERROR severity: {total_errors})")
    print(f"SQLi/XSS findings in audited target files: {len(variant_hits)}")

    for hit in variant_hits:
        path = normalize_path(hit.get("path", ""))
        line = hit.get("start", {}).get("line", "?")
        rule = hit.get("check_id", "").split(".")[-1]
        print(f"  - [{rule}] {path}:{line}")

    max_allowed = int(os.environ.get("MAX_VARIANT_FINDINGS", "0"))
    if len(variant_hits) > max_allowed:
        print(
            f"::error::Quality gate: detected {len(variant_hits)} SQLi/XSS findings "
            f"in target modules (max allowed: {max_allowed})"
        )
        return 1

    # Optional check for gitleaks report integrity if present.
    gitleaks_path = os.environ.get("GITLEAKS_REPORT", "scan_reports/gitleaks.json")
    if Path(gitleaks_path).exists():
        try:
            with open(gitleaks_path, encoding="utf-8") as fh:
                leaks = json.load(fh)
            print(f"Gitleaks report verified: raw entries = {len(leaks)}")
        except (OSError, json.JSONDecodeError):
            print(f"::error::Quality gate: malformed report {gitleaks_path}")
            return 1

    print("Quality gate: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())