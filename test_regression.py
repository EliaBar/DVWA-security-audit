from __future__ import annotations

import argparse
import http.cookiejar
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DvwaClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj)
        )
        self.no_redirect_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj),
            NoRedirect(),
        )

    def _request(self, path: str, data: dict | None = None, follow: bool = True) -> tuple[int, str, dict]:
        url = f"{self.base_url}{path}"
        encoded = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
        req = urllib.request.Request(url, data=encoded)
        opener = self.opener if follow else self.no_redirect_opener
        try:
            with opener.open(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, body, dict(resp.headers)
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            return err.code, body, dict(err.headers)

    def login(self, username: str, password: str) -> bool:
        _, body, _ = self._request("/login.php")
        m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", body)
        token = m.group(1) if m else ""
        _, post_body, _ = self._request(
            "/login.php",
            data={
                "username": username,
                "password": password,
                "Login": "Login",
                "user_token": token,
            },
        )
        return "Logout" in post_body or "Welcome to Damn Vulnerable Web Application" in post_body

    def set_security(self, level: str) -> None:
        _, body, _ = self._request("/security.php")
        m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", body)
        token = m.group(1) if m else ""
        self._request(
            "/security.php",
            data={
                "security": level,
                "seclev_submit": "Submit",
                "user_token": token,
            },
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="DVWA Variant 2 regression tests")
    parser.add_argument("--url", default="http://127.0.0.1:4280", help="DVWA base URL")
    parser.add_argument("--username", default="admin", help="DVWA username")
    parser.add_argument("--password", default="password", help="DVWA password")
    args = parser.parse_args()

    client = DvwaClient(args.url)
    if not client.login(args.username, args.password):
        print(
            f"ERROR: Login failed for user '{args.username}'. "
            "Pass your current DVWA password via --password YOUR_PASSWORD."
        )
        return 1

    results: list[tuple[str, bool, str]] = []

    def record(name: str, passed: bool, detail: str) -> None:
        status = "PASS" if passed else "FAIL"
        results.append((name, passed, detail))
        print(f"[{status}] {name}: {detail}")

    # --- LOW LEVEL TESTS ---
    client.set_security("low")

    # V1: SQLi Low (attack blocked + functional check)
    payload_v1 = urllib.parse.quote("' UNION SELECT user, password FROM users#")
    _, body, _ = client._request(f"/vulnerabilities/sqli/?id={payload_v1}&Submit=Submit")
    record("V1_SQLi_Low_Blocked", "5f4dcc3b5aa765d61d8327deb882cf99" not in body and "gordonb" not in body, "UNION hash dump blocked")

    _, body, _ = client._request("/vulnerabilities/sqli/?id=1&Submit=Submit")
    record("F1_SQLi_Low_Functional", "First name: admin" in body, "Valid user_id=1 returns admin")

    # V4: Blind SQLi Low (attack blocked + functional check)
    payload_v4 = urllib.parse.quote("1' AND length(database())=4#")
    _, body, _ = client._request(f"/vulnerabilities/sqli_blind/?id={payload_v4}&Submit=Submit")
    record("V4_BlindSQLi_Low_Blocked", "MISSING" in body, "Boolean injection returns MISSING")

    _, body, _ = client._request("/vulnerabilities/sqli_blind/?id=1&Submit=Submit")
    record("F2_BlindSQLi_Low_Functional", "exists in the database" in body, "Valid user_id=1 exists")

    # V6: Reflected XSS Low (attack encoded + functional check)
    payload_v6 = urllib.parse.quote("<script>alert(document.cookie)</script>")
    _, body, _ = client._request(f"/vulnerabilities/xss_r/?name={payload_v6}")
    record(
        "V6_ReflectedXSS_Low_Blocked",
        "<script>alert(document.cookie)</script>" not in body and "&lt;script&gt;" in body,
        "Script tag HTML-encoded",
    )

    _, body, _ = client._request("/vulnerabilities/xss_r/?name=Elina")
    record("F3_ReflectedXSS_Low_Functional", "Hello Elina" in body, "Normal greeting preserved")

    # V9: Stored XSS Low (attack encoded + functional check)
    marker = "REGR_SXSS_V9"
    client._request(
        "/vulnerabilities/xss_s/",
        data={
            "txtName": "tester",
            "mtxMessage": f"<script>alert('{marker}')</script>",
            "btnSign": "Sign Guestbook",
        },
    )
    _, body, _ = client._request("/vulnerabilities/xss_s/")
    record(
        "V9_StoredXSS_Low_Blocked",
        f"<script>alert('{marker}')</script>" not in body and f"&lt;script&gt;alert(&#039;{marker}&#039;)&lt;/script&gt;" in body,
        "Stored payload HTML-encoded in guestbook",
    )

    # V10: DOM XSS Low (server allowlist redirect + functional check)
    payload_v10 = urllib.parse.quote("English</option></select><img src=x onerror=alert('DOM_XSS')>")
    code, _, headers = client._request(f"/vulnerabilities/xss_d/?default={payload_v10}", follow=False)
    loc = headers.get("Location", headers.get("location", ""))
    record("V10_DOMXSS_Low_Blocked", code in (301, 302) and "default=English" in loc, f"HTTP {code} redirect to {loc}")

    code, body, _ = client._request("/vulnerabilities/xss_d/?default=French", follow=False)
    record("F4_DOMXSS_Low_Functional", code == 200, "Allowed language 'French' returns HTTP 200")

    # --- MEDIUM LEVEL TESTS ---
    client.set_security("medium")

    # V2: SQLi Medium
    _, body, _ = client._request(
        "/vulnerabilities/sqli/",
        data={"id": "1 UNION SELECT user, password FROM users", "Submit": "Submit"},
    )
    record("V2_SQLi_Medium_Blocked", "5f4dcc3b5aa765d61d8327deb882cf99" not in body and "gordonb" not in body, "Numeric POST UNION blocked")

    # V5: Blind SQLi Medium (SLEEP(5) must NOT delay)
    t0 = time.monotonic()
    _, body, _ = client._request(
        "/vulnerabilities/sqli_blind/",
        data={"id": "1 AND SLEEP(5)", "Submit": "Submit"},
    )
    elapsed = time.monotonic() - t0
    record("V5_BlindSQLi_Medium_Blocked", elapsed < 2.0 and "MISSING" in body, f"No delay ({elapsed:.2f}s) and returns MISSING")

    # V7: Reflected XSS Medium
    payload_v7 = urllib.parse.quote("<ScRiPt>alert('XSS_Medium')</ScRiPt>")
    _, body, _ = client._request(f"/vulnerabilities/xss_r/?name={payload_v7}")
    record(
        "V7_ReflectedXSS_Medium_Blocked",
        "<ScRiPt>" not in body and "&lt;ScRiPt&gt;" in body,
        "Mixed-case script tag HTML-encoded",
    )

    # --- HIGH LEVEL TESTS ---
    client.set_security("high")

    # V3: Session SQLi High
    client._request(
        "/vulnerabilities/sqli/session-input.php",
        data={"id": "' UNION SELECT user, password FROM users#", "Submit": "Submit"},
    )
    _, body, _ = client._request("/vulnerabilities/sqli/")
    record("V3_SQLi_High_Blocked", "5f4dcc3b5aa765d61d8327deb882cf99" not in body and "gordonb" not in body, "Session SQLi blocked")

    client._request("/vulnerabilities/sqli/session-input.php", data={"id": "1", "Submit": "Submit"})
    _, body, _ = client._request("/vulnerabilities/sqli/")
    record("F5_SQLi_High_Functional", "First name: admin" in body, "Valid session user_id=1 returns admin")

    # V8: Reflected XSS High
    payload_v8 = urllib.parse.quote("<img src=x onerror=alert('XSS_High')>")
    _, body, _ = client._request(f"/vulnerabilities/xss_r/?name={payload_v8}")
    record(
        "V8_ReflectedXSS_High_Blocked",
        "<img src=x onerror=" not in body and "&lt;img src=x onerror=" in body,
        "Event-handler img tag HTML-encoded",
    )

    passed_count = sum(1 for _, ok, _ in results if ok)
    total_count = len(results)
    summary_line = f"Regression Summary: {passed_count}/{total_count} PASSED"
    print("\n" + summary_line)

    out_dir = Path("scan_reports/after")
    out_dir.mkdir(parents=True, exist_ok=True)
    log_lines = [f"[{'PASS' if ok else 'FAIL'}] {n}: {d}" for n, ok, d in results]
    log_lines.append("")
    log_lines.append(summary_line)
    (out_dir / "regression_tests.txt").write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    return 0 if passed_count == total_count else 1


if __name__ == "__main__":
    sys.exit(main())