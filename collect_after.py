from __future__ import annotations

import collections
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

BEFORE_SG = Path("scan_reports/before/semgrep.json")
AFTER_SG = Path("scan_reports/after/semgrep.json")
REGR_LOG = Path("scan_reports/after/regression_tests.txt")
SUMMARY_OUT = Path("scan_reports/after/SUMMARY.md")

TARGETS = [
    "vulnerabilities/sqli/source/low.php",
    "vulnerabilities/sqli/source/medium.php",
    "vulnerabilities/sqli/source/high.php",
    "vulnerabilities/sqli_blind/source/low.php",
    "vulnerabilities/sqli_blind/source/medium.php",
    "vulnerabilities/xss_r/source/low.php",
    "vulnerabilities/xss_r/source/medium.php",
    "vulnerabilities/xss_r/source/high.php",
    "vulnerabilities/xss_s/source/low.php",
    "vulnerabilities/xss_d/source/low.php",
]


def norm_path(p: str) -> str:
    p = p.replace("\\", "/")
    for prefix in ("/src/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p


def load_results(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("results", [])


def main() -> int:
    before = load_results(BEFORE_SG)
    after = load_results(AFTER_SG)

    b_by_file = collections.Counter(norm_path(r["path"]) for r in before)
    a_by_file = collections.Counter(norm_path(r["path"]) for r in after)

    b_by_rule_target = collections.Counter(
        r["check_id"].split(".")[-1]
        for r in before
        if norm_path(r["path"]) in TARGETS
    )
    a_by_rule_target = collections.Counter(
        r["check_id"].split(".")[-1]
        for r in after
        if norm_path(r["path"]) in TARGETS
    )

    b_err = sum(1 for r in before if r.get("extra", {}).get("severity") == "ERROR")
    a_err = sum(1 for r in after if r.get("extra", {}).get("severity") == "ERROR")

    b_target_total = sum(b_by_file[t] for t in TARGETS)
    a_target_total = sum(a_by_file[t] for t in TARGETS)

    # Check if any non-target files changed
    all_files = set(b_by_file) | set(a_by_file)
    other_diffs = [
        (f, b_by_file[f], a_by_file[f])
        for f in sorted(all_files)
        if f not in TARGETS and b_by_file[f] != a_by_file[f]
    ]

    # Run gate.py against after report
    env = {**subprocess.os.environ, "SEMGREP_REPORT": str(AFTER_SG)}
    gate_proc = subprocess.run(
        [sys.executable, "gate.py"],
        capture_output=True,
        text=True,
        env=env,
    )
    gate_out = (gate_proc.stdout + gate_proc.stderr).strip()

    regr_text = REGR_LOG.read_text(encoding="utf-8").strip() if REGR_LOG.exists() else "Not found"

    lines = [
        "# DVWA Automated Security Scan Summary (AFTER Remediation)",
        "",
        f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## 1. Semgrep Before vs After",
        f"- Total findings: {len(before)} -> {len(after)} (ERROR: {b_err} -> {a_err})",
        f"- Findings in 10 remediated Variant 2 files: {b_target_total} -> {a_target_total}",
        "",
        "### Per-File Breakdown (10 Remediated Files)",
    ]
    for t in TARGETS:
        lines.append(f"- {t}: {b_by_file[t]} -> {a_by_file[t]}")

    lines.append("")
    lines.append("### Per-Rule Breakdown (10 Remediated Files)")
    for rule in sorted(set(b_by_rule_target) | set(a_by_rule_target)):
        lines.append(f"- {rule}: {b_by_rule_target[rule]} -> {a_by_rule_target[rule]}")

    if other_diffs:
        lines.append("")
        lines.append("### Other Files Changed Between Scans")
        for f, bv, av in other_diffs:
            lines.append(f"- {f}: {bv} -> {av}")

    lines.extend([
        "",
        "## 2. Quality Gate (gate.py)",
        f"- Exit code: {gate_proc.returncode}",
        "```text",
        gate_out,
        "```",
        "",
        "## 3. Regression Tests (test_regression.py)",
        "```text",
        regr_text,
        "```",
        "",
    ])

    SUMMARY_OUT.write_text("\n".join(lines), encoding="utf-8")

    print(f"Total Semgrep: {len(before)} -> {len(after)} (ERROR: {b_err} -> {a_err})")
    print(f"Target 10 files: {b_target_total} -> {a_target_total}")
    for t in TARGETS:
        print(f"  {t}: {b_by_file[t]} -> {a_by_file[t]}")
    print("By rule (target 10 files):")
    for rule in sorted(set(b_by_rule_target) | set(a_by_rule_target)):
        print(f"  {rule}: {b_by_rule_target[rule]} -> {a_by_rule_target[rule]}")
    if other_diffs:
        print("Other diffs:")
        for f, bv, av in other_diffs:
            print(f"  {f}: {bv} -> {av}")
    print(f"\nSaved: {SUMMARY_OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
