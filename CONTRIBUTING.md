# Contributing
New detection rules welcome. A rule PR needs: rule id, severity rationale, a failing example, a passing example, and a test in `test/scanner.test.mjs`.
```bash
npm install && npm test
```
Zero runtime dependencies is a hard constraint. Never print a full secret in findings, tests, or issues — redact.
