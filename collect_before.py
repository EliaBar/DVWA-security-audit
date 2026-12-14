from __future__ import annotations

import collections
import json
import platform
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(".")
REPORTS_DIR = ROOT / "scan_reports"
BEFORE_DIR = REPORTS_DIR / "before"
AFTER_DIR = REPORTS_DIR / "after"

REPORT_FILES = (
    "semgrep.json",
    "trivy-fs.json",
    "trivy-image.json",
    "sbom.json",
    "gitleaks.json",
)


def load_json(path: Path):
    if not path.exists():
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def extract_trivy_version(sbom: dict | None) -> str:
    if not isinstance(sbom, dict):
        return "unknown"
    tools = sbom.get("metadata", {}).get("tools", {})
    if isinstance(tools, dict):
        for comp in tools.get("components", []):
            if comp.get("name", "").lower() == "trivy" and comp.get("version"):
                return str(comp["version"])
    elif isinstance(tools, list):
        for tool in tools:
            if tool.get("name", "").lower() == "trivy" and tool.get("version"):
                return str(tool["version"])
    return "unknown"


def get_gitleaks_version() -> str:
    try:
        proc = subprocess.run(
            ["docker", "run", "--rm", "zricethezav/gitleaks:latest", "version"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = (proc.stdout or proc.stderr).strip()
        return out.splitlines()[-1] if out else "unknown"
    except Exception:
        return "unknown"


def run_quality_gate() -> tuple[int, str]:
    gate_path = ROOT / "gate.py"
    if not gate_path.exists():
        return -1, "gate.py not found in project root"
    proc = subprocess.run(
        [sys.executable, str(gate_path)],
        capture_output=True,
        text=True,
    )
    output = (proc.stdout + proc.stderr).strip()
    return proc.returncode, output


def main() -> int:
    BEFORE_DIR.mkdir(parents=True, exist_ok=True)
    AFTER_DIR.mkdir(parents=True, exist_ok=True)

    copied = []
    for name in REPORT_FILES:
        src = REPORTS_DIR / name
        dst = BEFORE_DIR / name
        if src.exists():
            shutil.copy2(src, dst)
            copied.append(name)

    semgrep = load_json(BEFORE_DIR / "semgrep.json") or {}
    trivy_fs = load_json(BEFORE_DIR / "trivy-fs.json") or {}
    trivy_img = load_json(BEFORE_DIR / "trivy-image.json") or {}
    sbom = load_json(BEFORE_DIR / "sbom.json") or {}
    gitleaks = load_json(BEFORE_DIR / "gitleaks.json") or []

    semgrep_ver = semgrep.get("version", "unknown")
    trivy_ver = extract_trivy_version(sbom)
    gitleaks_ver = get_gitleaks_version()
    python_ver = platform.python_version()

    sg_results = semgrep.get("results", [])
    sg_sev = collections.Counter(
        r.get("extra", {}).get("severity", "UNKNOWN") for r in sg_results
    )
    sg_rules = collections.Counter(
        r.get("check_id", "").split(".")[-1] for r in sg_results
    )

    fs_vulns = [
        v for r in trivy_fs.get("Results", []) for v in r.get("Vulnerabilities", [])
    ]
    img_vulns = [
        v for r in trivy_img.get("Results", []) for v in r.get("Vulnerabilities", [])
    ]
    img_sev = collections.Counter(v.get("Severity", "UNKNOWN") for v in img_vulns)
    img_fixed = sum(1 for v in img_vulns if v.get("FixedVersion"))
    img_pkgs = collections.Counter(v.get("PkgName", "unknown") for v in img_vulns)

    gate_code, gate_out = run_quality_gate()

    lines = [
        "# DVWA Automated Security Scan Summary (BEFORE Remediation)",
        "",
        f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Copied reports: {', '.join(copied) if copied else 'none'}",
        "",
        "## Tool Versions",
        f"- Semgrep: {semgrep_ver}",
        f"- Trivy: {trivy_ver}",
        f"- gitleaks: {gitleaks_ver}",
        f"- Python (Quality Gate): {python_ver}",
        "",
        "## 1. SAST (Semgrep)",
        f"- Total findings: {len(sg_results)}",
        f"- By severity: {dict(sg_sev)}",
        "- Top rules:",
    ]
    for rule, count in sg_rules.most_common(12):
        lines.append(f"  - {rule}: {count}")

    lines.extend([
        "",
        "## 2. SCA and SBOM (Trivy)",
        f"- Filesystem scan (trivy fs): {len(fs_vulns)} vulnerabilities",
        f"- Image scan (ghcr.io/digininja/dvwa:latest): {len(img_vulns)} CVEs across {len(img_pkgs)} unique packages",
        f"- Severity breakdown: {dict(img_sev)}",
        f"- Patch availability: {img_fixed} with fix, {len(img_vulns) - img_fixed} unfixed",
        f"- SBOM: {sbom.get('bomFormat', 'unknown')} {sbom.get('specVersion', '')} ({len(sbom.get('components', []))} components)",
        "- Top 10 vulnerable packages:",
    ])
    for pkg, count in img_pkgs.most_common(10):
        lines.append(f"  - {pkg}: {count}")

    lines.extend([
        "",
        "## 3. Secret Scanning (gitleaks)",
        f"- Raw findings: {len(gitleaks)}",
    ])
    for item in gitleaks:
        lines.append(
            f"  - {item.get('RuleID')} | {item.get('File')}:{item.get('StartLine')} | commit {str(item.get('Commit', ''))[:7]}"
        )

    lines.extend([
        "",
        "## 4. Quality Gate (gate.py)",
        f"- Exit code: {gate_code}",
        "```text",
        gate_out,
        "```",
        "",
    ])

    summary_path = BEFORE_DIR / "SUMMARY.md"
    summary_path.write_text("\n".join(lines), encoding="utf-8")

    print("=== VERSIONS FOR TABLE 2.1 ===")
    print(f"Semgrep:  {semgrep_ver}")
    print(f"Trivy:    {trivy_ver}")
    print(f"gitleaks: {gitleaks_ver}")
    print(f"Python:   {python_ver}")
    print(f"Saved summary to: {summary_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())