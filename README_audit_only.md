# Аудит захищеності DVWA — Варіант 2 (SQLi та XSS)

Розрахунково-графічна робота з дисципліни «Безпека програмного забезпечення» (НТУУ «КПІ ім. Ігоря Сікорського», ФІОТ, гр. ІП-34, Бараневич Е. В.).

## Важливо про авторство базового ПЗ

Цей репозиторій **не є готовим вебзастосунком** — він містить виключно результати аудиту захищеності, конфігурацію запуску стенда, патчі виправлень, автоматизовані тести та звіти сканування.

Базовий навчальний вебзастосунок **Damn Vulnerable Web Application (DVWA)** створено сторонніми розробниками та доступно в офіційному репозиторії:
👉 **[https://github.com/digininja/DVWA](https://github.com/digininja/DVWA)**

## Склад репозиторію

- `compose.yml` — конфігурація запуску ізольованого локального Docker-стенда DVWA (`ghcr.io/digininja/dvwa:latest` + MariaDB на `127.0.0.1:4280`).
- `fixes/` — Git-патчі виправлень для 10 підтверджених вразливостей профілю Варіанта 2 (`sqli_fixes.patch`, `xss_fixes.patch`, `all_variant2_fixes.patch`).
- `.github/workflows/security.yml` — CI/CD конвеєр автоматизованого аналізу (SAST, SCA, SBOM, Secrets).
- `scan_reports/custom_rules.yml` — 6 власних правил Semgrep для PHP.
- `scan_reports/before/` — повні JSON-звіти до виправлень (`semgrep.json`, `trivy-fs.json`, `trivy-image.json`, `sbom.json`, `gitleaks.json`, `SUMMARY.md`).
- `scan_reports/after/` — результати після виправлень (`semgrep.json`, `regression_tests.txt`, `SUMMARY.md`).
- `gate.py` — fail-closed скрипт критерію проходження (Quality Gate).
- `apply_fixes.py` — скрипт застосування виправлень до коду DVWA та синхронізації з контейнером.
- `test_regression.py` — набір із 15 регресійних HTTP-тестів (10 перевірок блокування атак `V1`–`V10` + 5 функціональних тестів).
- `collect_before.py`, `collect_after.py` — скрипти архівування звітів і формування зведених файлів `SUMMARY.md`.

## Відтворення стенда та перевірок

> **Примітка:** тестування проводиться виключно на ізольованому локальному Docker-стенді (`127.0.0.1:4280`).

1. **Запуск локального стенда DVWA:**
   ```powershell
   docker compose up -d
   ```

2. **Застосування виправлень до коду DVWA:**
   Клонуйте базовий репозиторій [digininja/DVWA](https://github.com/digininja/DVWA) та застосуйте зведений патч:
   ```powershell
   git apply fixes/all_variant2_fixes.patch
   ```
   або скористайтеся скриптом `python apply_fixes.py` у каталозі з кодом DVWA для автоматичного патчингу та копіювання файлів у контейнер `dvwa-dvwa-1`.

3. **Запуск регресійних тестів (`15/15 PASSED`):**
   ```powershell
   python test_regression.py --password password
   ```

4. **Перевірка критерію проходження Quality Gate (`Exit code: 0`):**
   ```powershell
   $env:SEMGREP_REPORT="scan_reports/after/semgrep.json"; python gate.py
   ```
