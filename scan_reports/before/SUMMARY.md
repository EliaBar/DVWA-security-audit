# DVWA Automated Security Scan Summary (BEFORE Remediation)

- Generated: 2026-12-10 17:10:48
- Copied reports: semgrep.json, trivy-fs.json, trivy-image.json, sbom.json, gitleaks.json

## Tool Versions
- Semgrep: 1.187.0
- Trivy: 0.77.0
- gitleaks: v8.30.1
- Python (Quality Gate): 3.12.3

## 1. SAST (Semgrep)
- Total findings: 154
- By severity: {'WARNING': 100, 'ERROR': 54}
- Top rules:
  - dvwa-php-xss-taint: 44
  - dvwa-php-sqli-taint: 21
  - dvwa-php-weak-hash-md5: 20
  - tainted-exec: 17
  - tainted-sql-string: 14
  - github-actions-mutable-action-tag: 13
  - tainted-filename: 11
  - dvwa-php-cmdi-taint: 8
  - dvwa-php-unrestricted-upload: 3
  - run-shell-injection: 1
  - phpinfo-use: 1
  - echoed-request: 1

## 2. SCA and SBOM (Trivy)
- Filesystem scan (trivy fs): 0 vulnerabilities
- Image scan (ghcr.io/digininja/dvwa:latest): 2915 CVEs across 116 unique packages
- Severity breakdown: {'HIGH': 286, 'MEDIUM': 1454, 'LOW': 1152, 'UNKNOWN': 18, 'CRITICAL': 5}
- Patch availability: 1200 with fix, 1715 unfixed
- SBOM: CycloneDX 1.7 (229 components)
- Top 10 vulnerable packages:
  - linux-libc-dev: 1630
  - binutils: 70
  - binutils-common: 70
  - binutils-x86-64-linux-gnu: 70
  - libbinutils: 70
  - libctf-nobfd0: 70
  - libctf0: 70
  - libgprofng0: 70
  - libsframe1: 70
  - curl: 39

## 3. Secret Scanning (gitleaks)
- Raw findings: 2
  - generic-api-key | vulnerabilities/csrf/help/help.php:54 | commit b124bd7
  - generic-api-key | external/recaptcha/recaptchalib.php:41 | commit 5ce2b49

## 4. Quality Gate (gate.py)
- Exit code: 1
```text
Total Semgrep findings: 154 (ERROR severity: 54)
SQLi/XSS findings in audited target files: 10
  - [tainted-sql-string] vulnerabilities/sqli/source/low.php:10
  - [dvwa-php-sqli-taint] vulnerabilities/sqli/source/low.php:11
  - [dvwa-php-xss-taint] vulnerabilities/sqli/source/low.php:20
  - [tainted-sql-string] vulnerabilities/sqli/source/low.php:31
  - [dvwa-php-xss-taint] vulnerabilities/sqli/source/low.php:47
  - [tainted-sql-string] vulnerabilities/sqli_blind/source/low.php:11
  - [dvwa-php-sqli-taint] vulnerabilities/sqli_blind/source/low.php:13
  - [tainted-sql-string] vulnerabilities/sqli_blind/source/low.php:32
  - [dvwa-php-xss-taint] vulnerabilities/xss_r/source/low.php:8
  - [dvwa-php-sqli-taint] vulnerabilities/xss_s/source/low.php:17
::error::Quality gate: detected 10 SQLi/XSS findings in target modules (max allowed: 0)
```
