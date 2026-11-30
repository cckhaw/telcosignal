# Test and scan report (M5 release candidate)

> NOT APPROVED FOR LIVE DATA. Only checks that were actually run are listed. "CI" results are for the commit named; a later commit may differ.

## Re-run on Node 26 (2026-11-30, Node 26.13.1, Postgres 16, Redis 7; synthetic data)
The project moved from Node 22 to Node 26 after M12 (`package.json` engines `>=26 <27`, CI and deploy workflows, base image `node:26.13.0-bookworm-slim` pinned by digest). The sections below were produced on Node 22 and are kept as the record of those runs; this table is the current state.

| Check | Result |
|---|---|
| Type check, lint | clean |
| Test suite | 35 files, 455 tests, all pass |
| `npm audit` with signature verification (all and production-only) | 0 vulnerabilities |
| Semgrep (typescript, nodejs, OWASP top ten, secrets, project rules; 152 rules, 167 files) | 0 findings |
| Pin check | all dependency pins exact |
| Tracked files: private keys and cloud or VCS tokens | none |
| Installed tree (`npm ls`) | no invalid, missing or extraneous packages |
| CI on `main` at the Node 26 commit (all 10 checks including live DAST and the penetration test, image build and scan) and the production deploy | success |

Not covered: GitHub code-scanning, Dependabot and secret-scanning alert lists could not be read from here (Dependabot alerts are disabled on the repository; enabling them is an owner action). No independent test has been done (gates G1 and G2).

## Executed locally on Node 22 (2026-11-27, Node 22.23, Postgres 16, Redis 7; synthetic data)
| Check | Command | Result |
|---|---|---|
| Type check | `npx tsc --noEmit` | clean |
| Lint | `npx eslint .` | clean |
| Test suite | `TS_TEST_ADMIN_URL=… npx vitest run` | 21 files; last complete run 332 passed, 1 failed (a release-package test, fixed by adding the M5 report; the 14 unit tests then passed); full-suite result of the final commit is the CI `build-test` job below |
| Dependency audit | `npm audit` | 0 vulnerabilities |
| Pin check | `node scripts/check-pins.mjs` | all dependency pins exact |
| DAST, participant API | `npx tsx tests/dast/run.ts` against the running sandbox | 53/53 |
| Penetration test (live sandbox) | `npx tsx tests/pentest/run.ts` | 72/72 (68/71 before the M6 fixes) |
| DAST, admin portal | `npx tsx tests/dast/admin.ts` against the running sandbox | 72/72 |
| Load, baseline | `tests/load/run.ts` 200 rps x 60 s | 12 000/12 000 answered, overhead p95 16 ms |
| Load, 5 % faulty telco | same with `LOAD_FAULT_PCT=5` | 12 000/12 000 answered, overhead p95 19 ms, 595 UNAVAILABLE, no fabricated FALSE |
| Regression proof for the M5 fixes | `m5-adversarial.test.ts` with the fixes reverted | 3 tests fail (audit flood, consent quota, timing floor); pass with the fixes |

Not run locally (CI only): gitleaks, Semgrep, CodeQL, Trivy image/IaC scan, actionlint. They are not installed in this environment.

## CI (GitHub Actions `ci.yml`, job `gate` requires all)
Jobs: secret-scan (gitleaks), sast (Semgrep), codeql, dependency-scan, build-test (Postgres + Redis services), container-iac-scan (Trivy), workflow-lint, dast (starts the sandbox and runs both DAST runners), gate. Results for the M5 pull request are recorded in the PR and summarised here when it merges.

## Not done
No independent penetration test, code review, third-party DAST (ZAP/Nuclei with client certificates), SAST rule-set review, or signed build/attestation (SC-07). See `human-gates.md` and `residual-risks.md`.
