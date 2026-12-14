# DVWA Automated Security Scan Summary (AFTER Remediation)

- Generated: 2026-12-11 19:02:45

## 1. Semgrep Before vs After
- Total findings: 154 -> 144 (ERROR: 54 -> 44)
- Findings in 10 remediated Variant 2 files: 17 -> 0

### Per-File Breakdown (10 Remediated Files)
- vulnerabilities/sqli/source/low.php: 5 -> 0
- vulnerabilities/sqli/source/medium.php: 3 -> 0
- vulnerabilities/sqli/source/high.php: 0 -> 0
- vulnerabilities/sqli_blind/source/low.php: 3 -> 0
- vulnerabilities/sqli_blind/source/medium.php: 2 -> 0
- vulnerabilities/xss_r/source/low.php: 1 -> 0
- vulnerabilities/xss_r/source/medium.php: 1 -> 0
- vulnerabilities/xss_r/source/high.php: 1 -> 0
- vulnerabilities/xss_s/source/low.php: 1 -> 0
- vulnerabilities/xss_d/source/low.php: 0 -> 0

### Per-Rule Breakdown (10 Remediated Files)
- dvwa-php-sqli-taint: 5 -> 0
- dvwa-php-xss-taint: 7 -> 0
- tainted-sql-string: 5 -> 0

### Other Files Changed Between Scans
- .github/workflows/security.yml: 0 -> 7

## 2. Quality Gate (gate.py)
- Exit code: 0
```text
Total Semgrep findings: 144 (ERROR severity: 44)
SQLi/XSS findings in audited target files: 0
Gitleaks report verified: raw entries = 2
Quality gate: PASSED
```

## 3. Regression Tests (test_regression.py)
```text
[PASS] V1_SQLi_Low_Blocked: UNION hash dump blocked
[PASS] F1_SQLi_Low_Functional: Valid user_id=1 returns admin
[PASS] V4_BlindSQLi_Low_Blocked: Boolean injection returns MISSING
[PASS] F2_BlindSQLi_Low_Functional: Valid user_id=1 exists
[PASS] V6_ReflectedXSS_Low_Blocked: Script tag HTML-encoded
[PASS] F3_ReflectedXSS_Low_Functional: Normal greeting preserved
[PASS] V9_StoredXSS_Low_Blocked: Stored payload HTML-encoded in guestbook
[PASS] V10_DOMXSS_Low_Blocked: HTTP 302 redirect to ?default=English
[PASS] F4_DOMXSS_Low_Functional: Allowed language 'French' returns HTTP 200
[PASS] V2_SQLi_Medium_Blocked: Numeric POST UNION blocked
[PASS] V5_BlindSQLi_Medium_Blocked: No delay (0.08s) and returns MISSING
[PASS] V7_ReflectedXSS_Medium_Blocked: Mixed-case script tag HTML-encoded
[PASS] V3_SQLi_High_Blocked: Session SQLi blocked
[PASS] F5_SQLi_High_Functional: Valid session user_id=1 returns admin
[PASS] V8_ReflectedXSS_High_Blocked: Event-handler img tag HTML-encoded

Regression Summary: 15/15 PASSED
```
